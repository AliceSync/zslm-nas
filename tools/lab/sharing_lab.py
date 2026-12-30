"""Protocol integration in a pinned private Debian VM, without LAN listeners."""
import copy
import json
import secrets
import shlex
import subprocess

HOST = "10.83.27.1"
CLIENT = "10.83.27.2"

INSTALL = r"""
test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01
test -f /etc/zslm-nas/appliance
dir=$(mktemp -d /var/tmp/zslm-apt.XXXXXXXX)
chmod 755 "$dir"
mkdir -p "$dir/lists/partial" "$dir/cache/archives/partial"
for suite in trixie trixie-security trixie-updates; do
 echo "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg by-hash=no] file:/var/tmp/zslm-nas-archive $suite main"
done >"$dir/debian.list"
apt_lab() {
 apt-get -o "Dir::Etc::sourcelist=$dir/debian.list" -o Dir::Etc::sourceparts=- \
  -o "Dir::State::lists=$dir/lists" -o "Dir::Cache=$dir/cache" \
  -o Acquire::Languages=none -o Acquire::Check-Valid-Until=true \
  -o Acquire::AllowInsecureRepositories=false -o Acquire::AllowDowngradeToInsecureRepositories=false "$@"
}
export DEBIAN_FRONTEND=noninteractive
apt_lab --error-on=any update
apt_lab -y --no-install-recommends --no-remove install samba samba-common-bin smbclient vsftpd nfs-common nfs-kernel-server python3 openssl
test -z "$(dpkg --audit)"
for unit in smbd nmbd nfs-server nfs-mountd vsftpd rpcbind rpcbind.socket; do
 if systemctl is-active --quiet "$unit"; then echo "unexpected listener: $unit" >&2; exit 1; fi
done
"""

NETWORK = """
ip netns add nas-client
ip link add hostlab type veth peer name clientlab
ip link set clientlab netns nas-client
ip addr add 10.83.27.1/24 dev hostlab
ip link set hostlab up
ip -n nas-client addr add 10.83.27.2/24 dev clientlab
ip -n nas-client addr add 10.83.27.9/24 dev clientlab
ip -n nas-client link set clientlab up
ip -n nas-client link set lo up
"""

def probe(g, protocol, cfg):
    # A one-time generated test key is sent on SSH stdin, never in argv,
    # process messages, journal text, or the developer's working tree.
    g.live()
    raw = json.dumps(cfg).encode()
    subprocess.run([*g.ssh, "umask 077; cat >.client-credentials"], input=raw, check=True, timeout=20)
    script = 'ip netns exec nas-client timeout 75 python3 -I -c '+shlex.quote(CLIENTS)+' '+protocol+' <.client-credentials'
    return g.sudo(script)


def portal(g, require):
    """Test accounts, file views, HTTPS quotas and DLNA on the same fresh guest."""
    profiles = lambda: g.api("policy")["revision"]

    def policy(action, **kw):
        return g.api("policy", dict(action=action, revision=profiles(), **kw))

    g.api("device",dict(name="海风小站"))
    policy("addGroup", name="family")
    person = copy.copy(g)
    person.user = "reader"
    person.password = secrets.token_urlsafe(24)
    person.cookie = person.csrf = ""
    policy("addUser",name=person.user,role="member",groups=["family"],newPassword=person.password,quota=10)
    logged = person.api("login",dict(user=person.user,password=person.password))
    person.csrf = logged["csrf"]
    require(logged["role"]=="member" and logged["home"]=="/local/reader" and logged["systemName"]=="海风小站","member setup")
    person.api("files?view=personal&path=/local/reader/one",b"12345")
    person.api("content?view=admin&path=/local/reader/one",expected=403)
    person.api("shares?protocol=webdav",expected=403)
    person.api("media",expected=403)
    person.api("logs?view=system",expected=403)
    g.api("content?view=personal&path=/local/reader/one",expected=403)
    require(g.api("content?view=admin&path=/local/reader/one",raw=True)==b"12345","management view")
    person.api("content?path=/local/demo/sample.txt",expected=403)
    policy("rule", rule=dict(subject="group:family",path="/local/demo",allow=3))
    require(person.api("content?path=/local/demo/sample.txt",raw=True)==b"hello-network","group read")
    person.api("files?path=/local/demo/denied",b"no",403)
    print("OK personal and administrator views, named directory, group allow and deny")

    def dav(action, **kw):
        return g.api("shares",dict(action=action,protocol="webdav",revision=profiles(),**kw))

    first = dav("add",name="exchange",root="/local/reader",mode="write",days=1)
    guest = dav("add",name="visitor",root="/local/demo",mode="read",clients=[CLIENT],guest=True)
    cfg = dict(first,pin=g.pin)
    require("client ok" in probe(g,"webdav",cfg),"WebDAV client")
    require(person.api("quota")["used"]==10,"wrong home quota")
    g.api("files?view=admin&path=/local/reader/extra",b"1",507)
    policy("quota",name="reader",quota=15)
    person.api("files?path=/local/reader/extra",b"1")
    require(person.api("quota")["used"]==11,"quota after change")
    dav("delete",id=first["id"])
    dav("delete",id=guest["id"])
    require("client ok" in probe(g,"revoked",cfg),"credential revocation")
    print("OK HTTPS/WebDAV dedicated credentials, trusted visitor, quota enforcement and immediate revocation")

    g.api("files?path=/local/demo/allowed.mp4",b"dlna-sample-range")
    g.api("files?path=/local/demo/restricted.mp4",b"private")
    policy("rule",rule=dict(subject="group:family",path="/local/demo/restricted.mp4",deny=2))
    settings = g.api("media",dict(share=dict(user="reader",host=HOST,clients=[CLIENT],root="/local/demo"),revision=profiles()))
    require(settings.get("running"),settings.get("warning","DLNA offline"))
    require("client ok" in probe(g,"dlna",{}),"DLNA client")
    g.api("media", dict(share=None,revision=profiles()))
    g.sudo("test -z \"$(ss -H -ltn 'sport = :8200')\"")
    print("OK DLNA controller identity, restricted client, SOAP listing, ACL, HTTP range and revoke")


def test(g, archive, manifest, require, wait_for):
    g.transfer_archive(archive, manifest)
    g.sudo(INSTALL)
    print("OK signed Debian file services and clients, stock listeners stayed closed")
    g.sudo(NETWORK)
    g.login()
    paths = {"library": ("/local/demo",b"hello-network"),"public": ("/local/share",b"visitor"),"other": ("/local/hidden",b"private-host")}
    for path, data in paths.values():
        g.api("files", dict(action="mkdir", path=path))
        g.api("files?path="+path+"/sample.txt", data)
    g.api("files?path=/local/private.txt", b"not-exported")
    def status(proto):
        return g.api("shares?protocol="+proto)

    def change(proto, action, **attrs):
        return g.api("shares", dict(protocol=proto, action=action, revision=status(proto)["revision"], **attrs))

    def sockets(proto):
        port = {"smb": "445", "ftp": "21", "nfs": "2049"}[proto]
        lines = g.sudo("ss -H -ltn 'sport = :"+port+"'").splitlines()
        require({s.split()[3] for s in lines} == {HOST+":"+port}, "unexpected binds for "+proto+" "+str(lines))
        if proto == "nfs":
            versions = g.sudo("cat /proc/fs/nfsd/versions").split()
            require("+4" in versions and "+3" not in versions and "+2" not in versions, "expected only NFSv4")
            require(not g.sudo("ss -H -lun 'sport = :2049'").strip(), "unexpected UDP server")

    portal(g, require)
    failures, active = [], {}
    for p in ("smb", "ftp", "nfs"):
        try:
            require(status(p)["engine"]["installed"], "not detected "+p)
            for name,(path,_) in paths.items():
                if name=="public" and p=="nfs":
                    continue
                entry = change(p,"add",name=name, root=path, host=HOST, mode="read",
                               clients=["10.83.27.3" if name=="other" else CLIENT],
                               guest=name!="library" or p=="nfs")
                engine = entry["engine"]
                require(engine["running"], engine.get("warning","inactive "+p))
                if name=="library":
                    cfg = entry
                    if p!="nfs":
                        cfg = change(p,"rotate",id=entry["id"])
                        cfg["old_key"] = entry["password"]
            print("OK active", p)
            sockets(p)
            result = probe(g, p, cfg)
            require("client ok" in result, "client failed "+p)
            active[p] = cfg
            print("PASS ",p,"real client, restricted directory, guest and IP boundaries, write protection")
        except (SystemExit, subprocess.CalledProcessError, AssertionError) as exc:
            print("FAIL ",p,str(exc)[:256] if isinstance(exc,SystemExit) else type(exc).__name__)
            failures.append(p)
            print(g.sudo(f"journalctl --no-pager -b -u zslm-nas-{p}.service -n 15 | tail -c 2200; "
                         "ss -ltn | grep -E ':(21|445|2049) ' || true"))
    require(not failures,"Protocol failures: "+",".join(failures))
    g.cold_boot()
    g.sudo(NETWORK)
    for p, cfg in active.items():
        wait_for(lambda: status(p)["engine"]["running"], "service after restart: "+p,155)
        sockets(p)
        if p=="ftp":
            require(cfg["engine"]["fingerprint"] == status(p)["engine"]["fingerprint"], "FTPS key changed")
        require("client ok" in probe(g,p,cfg), "cold boot authentication "+p)
        for entry in status(p)["shares"]:
            change(p,"delete",id=entry["id"])
        require(not status(p)["engine"]["running"] and not status(p)["shares"], "still accessible "+p)
        print("PASS ",p,"cold boot, original grant, revoke")
    g.sudo("test -z \"$(ss -H -ltn 'sport = :445 or sport = :21 or sport = :2049')\"; "
           "test -z \"$(find /run/zslm-nas-exports -mindepth 1 -maxdepth 1 -print)\"")
    for path, data in paths.values():
        require(g.api("content?path="+path+"/sample.txt",raw=True)==data, "file removed by share cleanup")

    # Removal with three live protocols must close listeners and release
    # every private bind. Only run after proving this is our generated VM.
    for p in active:
        started = change(p,"add",name="cleanup",root="/local/demo",host=HOST,mode="read",guest=True,clients=[CLIENT])
        require(started["engine"]["running"],"uninstall setup "+p)
    g.sudo(r"""
test "$(lsblk -dn -o SERIAL /dev/nvme0n1)" = ZSLMNAS-QEMU-01
test -f /etc/zslm-nas/appliance
grep -q ' /run/zslm-nas-exports/' /proc/self/mountinfo
dpkg --remove zslm-nas
test ! -e /run/zslm-nas-exports
if grep -q ' /run/zslm-nas-exports/' /proc/self/mountinfo; then exit 1; fi
test -z "$(ss -H -ltn 'sport = :445 or sport = :21 or sport = :2049')"
test "$(cat /srv/zslm-nas/local/data/demo/sample.txt)" = hello-network
""")
    print("PASS  package removal closed listeners and unbound shares without removing files")

CLIENTS = r"""
import ftplib
import hashlib
import io
import json
import os
import ssl
import subprocess
import sys
import tempfile

p = sys.argv[1]
cfg = json.load(sys.stdin)
host = '10.83.27.1'
user = cfg.get('login')
key = cfg.get('password')
if p in ('webdav','revoked','dlna'):
    import base64
    import http.client as http_client
    import urllib.parse
    import xml.etree.ElementTree as ET

    def request(method,path,data=None,headers=None,second=False):
        src=('10.83.27.9' if second else '10.83.27.2',0)
        if p=='dlna':
            http=http_client.HTTPConnection(host,8200,source_address=src,timeout=6)
        else:
            tls=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            tls.check_hostname=False
            tls.verify_mode=ssl.CERT_NONE
            http=http_client.HTTPSConnection(host,443,context=tls,source_address=src,timeout=6)
            http.connect()
            assert hashlib.sha256(http.sock.getpeercert(True)).hexdigest()==cfg['pin']
        try:
            http.request(method,path,data,headers or {})
            result=http.getresponse()
            return result.status,result.read(128*1024)
        finally: http.close()

    if p=='dlna':
        assert request("GET","/device.xml",second=True)[0]==403
        code,device=request("GET","/device.xml")
        assert code==200 and "海风小站 Media" in device.decode()
        urn="urn:schemas-upnp-org:service:ContentDirectory:1"
        soap=('<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
              '<u:Browse xmlns:u="'+urn+'"><ObjectID>0</ObjectID><BrowseFlag>BrowseDirectChildren</BrowseFlag>'
              '<Filter>*</Filter><StartingIndex>0</StartingIndex><RequestedCount>20</RequestedCount>'
              '<SortCriteria/></u:Browse></s:Body></s:Envelope>')
        code,listing=request("POST","/control/cd",soap,{"Content-Type":"text/xml","SOAPAction":'"'+urn+'#Browse"'})
        assert code==200 and b'allowed.mp4' in listing and b'restricted.mp4' not in listing
        tree=ET.fromstring(ET.fromstring(listing).find('.//{*}Result').text)
        url=urllib.parse.urlsplit(tree.find('.//{*}res').text)
        assert url.hostname==host and url.port==8200
        assert request('GET',url.path,headers={'Range':'bytes=5-10'})==(206,b'sample')
        assert request('GET',url.path,second=True)[0]==403
    else:
        path='/dav/exchange/two'
        shared={'Authorization':'Basic '+base64.b64encode((user+':'+key).encode()).decode()}
        if p=='webdav':
            assert request('PUT',path,b'12345',shared)[0]==201
            assert request('PUT',path+'-excess',b'6',shared)[0]==507
            assert request('GET',path,headers=shared)==(200,b'12345')
            assert request('GET','/dav/visitor/sample.txt')==(200,b'hello-network')
            assert request('GET','/dav/visitor/sample.txt',second=True)[0]==401
            assert request('GET','/dav/visitor/sample.txt',headers={'X-Forwarded-For':'10.83.27.2'})[0]==401
            assert request('PUT','/dav/visitor/no',b'x')[0]==403
        else:
            assert request('GET',path,headers=shared)[0]==401
            assert request('GET','/dav/visitor/sample.txt')[0]==401
elif p == 'smb':
    with tempfile.TemporaryDirectory() as folder:
        creds = folder+'/auth'
        def smb(password,cmd):
            with open(creds,'w') as f:
                f.write('username = '+user+'\npassword = '+password+'\n')
            return subprocess.run(['smbclient','//'+host+'/library','--client-protection=encrypt',
                                   '-m','SMB3','-A',creds,'-c',cmd],cwd=folder,
                                  stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=12)
        def guest(folder_name,cmd):
            return subprocess.run(['smbclient','//'+host+'/'+folder_name,'-N','-U','guest','-m','SMB3','-c',cmd],
                                  cwd=folder,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=12)
        assert guest('other','ls').returncode!=0
        assert guest('library','ls').returncode!=0
        v=guest('public','get sample.txt pub')
        if v.returncode: print(v.stdout.decode()[:300],file=sys.stderr)
        assert v.returncode==0 and open(folder+'/pub','rb').read()==b'visitor'
        assert smb(cfg['old_key'],'ls').returncode!=0
        r = smb(key,'get sample.txt sample')
        if r.returncode: print(r.stdout.decode()[:300],file=sys.stderr)
        assert r.returncode==0 and open(folder+'/sample','rb').read()==b'hello-network'
        assert smb(key,'put sample forbidden').returncode!=0
        assert smb(key,'get ../private.txt forbidden').returncode!=0
elif p=='ftp':
    class Client(ftplib.FTP_TLS):
        def ntransfercmd(self,cmd,rest=None):
            sock,size=ftplib.FTP.ntransfercmd(self,cmd,rest)
            return self.context.wrap_socket(sock,server_hostname=self.host,session=self.sock.session),size
    def connect():
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname=False
        tls.verify_mode=ssl.CERT_NONE
        f=Client(context=tls,timeout=10)
        f.connect(host,21)
        f.auth()
        assert hashlib.sha256(f.sock.getpeercert(True)).hexdigest().upper()==cfg["engine"]["fingerprint"].replace(':','').upper()
        return f
    for alias,secret in [(user,cfg['old_key']), ('zs_other','guest'), ('zslm-nas','invalid-test-key')]:
        with connect() as f:
            try: f.login(alias,secret)
            except ftplib.error_perm: pass
            else: raise AssertionError("out of scope login")
    with connect() as f:
        f.login('zs_public','guest')
        f.prot_p()
        buf=io.BytesIO()
        f.retrbinary('RETR sample.txt',buf.write)
        assert buf.getvalue()==b'visitor'
    with connect() as f:
        f.login(user,key)
        f.prot_p()
        buf=io.BytesIO()
        f.retrbinary('RETR sample.txt',buf.write)
        assert buf.getvalue()==b'hello-network'
        for attempt in [lambda:f.storbinary('STOR forbidden',io.BytesIO(b'blocked')),
                        lambda:f.retrbinary('RETR ../private.txt',buf.write)]:
            try: attempt()
            except ftplib.error_perm: pass
            else: raise AssertionError('out of scope')
elif p=='nfs':
    os.makedirs('/mnt/check',exist_ok=True)
    def mount(share):
        return subprocess.run(['mount','-t','nfs','-o','vers=4.1,proto=tcp,soft,timeo=20,retrans=2,retry=0,nosuid,nodev,noexec',
                    host+':/'+share,'/mnt/check'],capture_output=True,timeout=24)
    def forbidden(path):
        try:
            with open(path+'/sample.txt','rb') as f:
                f.read(1)
        except OSError:
            return
        raise AssertionError('unauthorized NFS content readable')
    if mount('other').returncode==0:
        try:
            forbidden('/mnt/check')
        finally: subprocess.run(['umount','/mnt/check'],check=True)
        raise AssertionError('unexpected empty mount for other client')
    mount('').check_returncode()
    try:
        assert set(os.listdir('/mnt/check'))=={'library'},'unexpected NFS directory entry'
        forbidden('/mnt/check/other')
    finally: subprocess.run(['umount','/mnt/check'],check=True)
    mount('library').check_returncode()
    try:
        assert open('/mnt/check/sample.txt','rb').read()==b'hello-network'
        assert not os.path.exists('/mnt/check/private.txt')
        try: open('/mnt/check/blocked','wb').close()
        except OSError: pass
        else: raise AssertionError('writable export')
    finally: subprocess.run(['umount','/mnt/check'],check=True)
print('client ok')
"""
