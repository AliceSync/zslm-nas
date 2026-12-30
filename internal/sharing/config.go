// Package sharing renders fixed Debian file services for typed NAS grants.
// No user-provided path is used in a daemon configuration or command line.
// The agent pins each directory separately at a generated mount point.
package sharing

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/model"
)

const Runtime = "/run/zslm-nas-exports"

func Validate(protocol string, list []model.Share) error {
	if !model.NativeShare(protocol) || len(list) == 0 {
		return errors.New("没有启用的本地共享")
	}
	if e := model.ValidateShares(list); e != nil {
		return e
	}
	for _, g := range list {
		if !g.Enabled || g.Protocol != protocol || g.Mode != "read" {
			return errors.New("共享服务类型或权限不一致")
		}
	}
	return nil
}

// Both the selected interface and clients must be on the same LAN.
func Network(list []model.Share) error {
	if len(list) == 0 {
		return errors.New("未选择网络")
	}
	ips, e := net.InterfaceAddrs()
	if e != nil {
		return e
	}
	for _, raw := range ips {
		p, e := netip.ParsePrefix(raw.String())
		if e != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() || p.Addr().String() != list[0].Host || p.Bits() < 8 || p.Bits() > 30 {
			continue
		}
		for _, g := range list {
			for _, client := range g.Clients {
				ip, e := netip.ParseAddr(client)
				if e != nil || !p.Contains(ip) || !p.Contains(ip.Next()) || ip == p.Masked().Addr() || ip == p.Addr() {
					return errors.New("仅允许同一内网中的客户端地址，请检查子网和广播地址")
				}
			}
		}
		return nil
	}
	return errors.New("所选内网地址不属于当前主机，请核对网卡配置")
}

// Each source address has exactly one NFSv4 root. A single union root
// would expose a directory entry for grants belonging to other clients.
// Peers with identical permissions can safely share the same bind tree.
type View struct {
	Dir    string
	Peers  []string
	Grants []model.Share
}

func Views(p string, list []model.Share) []View {
	if p != "nfs" {
		return []View{{Grants: list}}
	}
	masks := map[string]uint16{}
	var peers []string
	for i, g := range list {
		for _, ip := range g.Clients {
			if _, ok := masks[ip]; !ok {
				peers = append(peers, ip)
			}
			masks[ip] |= 1 << i
		}
	}
	slices.Sort(peers)
	var views []View
	index := map[uint16]int{}
	for _, ip := range peers {
		bits := masks[ip]
		n, ok := index[bits]
		if !ok {
			v := View{Dir: fmt.Sprintf("v%04x", bits)}
			for i, g := range list {
				if bits&(1<<i) != 0 {
					v.Grants = append(v.Grants, g)
				}
			}
			n = len(views)
			index[bits] = n
			views = append(views, v)
		}
		views[n].Peers = append(views[n].Peers, ip)
	}
	return views
}

func MountName(g model.Share) string {
	if g.Protocol == "nfs" {
		return g.Name
	}
	return g.Login()
}

// Only trusted IP literals, bounded account names and numeric IDs are
// interpolated below. Real home directories and OS hashes stay outside.
func Files(protocol string, list []model.Share, uid, gid int) (map[string]string, error) {
	if uid < 1 || gid < 1 {
		return nil, errors.New("受限服务身份不存在")
	}
	if e := Validate(protocol, list); e != nil {
		return nil, e
	}
	if protocol == "nfs" {
		return nfs(list, uid, gid)
	}
	passwd := fmt.Sprintf("root:x:0:0:root:/:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/:/usr/sbin/nologin\nzslm-nas:x:%d:%d:NAS:/:/usr/sbin/nologin\n", uid, gid)
	files := map[string]string{
		"etc/passwd":        passwd,
		"etc/group":         fmt.Sprintf("root:x:0:\nnogroup:x:65534:\nzslm-nas:x:%d:\n", gid),
		"etc/nsswitch.conf": "passwd: files\ngroup: files\nshadow: files\nhosts: files\nnetworks: files\nservices: files\n",
		"etc/hosts":         "127.0.0.1 localhost\n" + list[0].Host + " zslm-share\n",
		"etc/services":      "ftp 21/tcp\nmicrosoft-ds 445/tcp\n",
	}
	if protocol == "smb" {
		samba(files, list, gid)
	} else {
		ftps(files, list, gid)
	}
	return files, nil
}

func samba(files map[string]string, list []model.Share, gid int) {
	var conf, db strings.Builder
	guests := slices.ContainsFunc(list, func(g model.Share) bool { return g.Guest })
	mapping := "Never"
	if guests {
		mapping = "Bad User"
	}
	fmt.Fprintf(&conf, `[global]
    server role = standalone server
    workgroup = WORKGROUP
    netbios name = ZSLMNAS
    interfaces = %s
    bind interfaces only = yes
    smb ports = 445
    disable netbios = yes
    dns proxy = no
    server min protocol = SMB3_00
    server max protocol = SMB3
    restrict anonymous = 1
    map to guest = %s
    guest account = nobody
    security = user
    private dir = /state/samba/private
    state directory = /state/samba/state
    lock directory = /state/samba/lock
    cache directory = /state/samba/cache
    pid directory = /state/samba
    ncalrpc dir = /state/samba/ncalrpc
    passdb backend = smbpasswd:/state/samba/private/smbpasswd
    usershare max shares = 0
    registry shares = no
    load printers = no
    printing = bsd
    printcap name = /dev/null
    disable spoolss = yes
    log level = 1
    logging = file
    log file = /state/samba/service.log
    enable core files = no
    max log size = 512
    unix password sync = no
    pam password change = no
    obey pam restrictions = no
    access based share enum = yes
    max smbd processes = 32
    deadtime = 10
    hosts deny = ALL
`, list[0].Host, mapping)
	var peers []string
	for _, g := range list {
		for _, p := range g.Clients {
			if !slices.Contains(peers, p) {
				peers = append(peers, p)
			}
		}
	}
	fmt.Fprintf(&conf, "    hosts allow = %s\n", strings.Join(peers, " "))
	for i, g := range list {
		alias := g.Login()
		fmt.Fprintf(&conf, `
[%s]
    path = /srv/%s
    read only = yes
    browseable = yes
    hosts allow = %s
    hosts deny = ALL
    force user = zslm-nas
    follow symlinks = no
    wide links = no
    veto files = /.zslmnas-*/.zfs/
    hide unreadable = yes
    nt acl support = no
`, g.Name, alias, strings.Join(g.Clients, " "))
		if g.Guest {
			conf.WriteString("    guest ok = yes\n    guest only = yes\n")
			continue
		}
		virtual := 62000 + i
		files["etc/passwd"] += fmt.Sprintf("%s:x:%d:%d:Share:/:/usr/sbin/nologin\n", alias, virtual, gid)
		fmt.Fprintf(&db, "%s:%d:XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX:%s:[U          ]:LCT-%08X:\n", alias, virtual, strings.ToUpper(g.Digest), g.Created.Unix())
		fmt.Fprintf(&conf, "    guest ok = no\n    smb encrypt = required\n    valid users = %s\n", alias)
	}
	files["etc/samba/smb.conf"] = conf.String()
	files["state/samba/private/smbpasswd"] = db.String()
}

func ftps(files map[string]string, list []model.Share, gid int) {
	files["etc/vsftpd.conf"] = fmt.Sprintf(`listen=YES
listen_ipv6=NO
listen_address=%s
listen_port=21
background=NO
anonymous_enable=NO
local_enable=YES
write_enable=NO
guest_enable=YES
guest_username=zslm-nas
nopriv_user=nobody
pam_service_name=zslm-ftps
user_config_dir=/etc/ftps-users
user_sub_token=$USER
local_root=/empty
chroot_local_user=YES
secure_chroot_dir=/empty
virtual_use_local_privs=YES
hide_ids=YES
hide_file={.zslmnas-*,.zfs}
deny_file={.zslmnas-*,.zfs}
ssl_enable=YES
force_local_logins_ssl=YES
force_local_data_ssl=YES
ssl_sslv2=NO
ssl_sslv3=NO
ssl_tlsv1=NO
ssl_tlsv11=NO
ssl_tlsv12=YES
ssl_tlsv13=YES
rsa_cert_file=/etc/ftps-cert.pem
rsa_private_key_file=/etc/ftps-key.pem
ssl_ciphers=HIGH:!aNULL:!MD5:!3DES
require_ssl_reuse=YES
port_enable=NO
pasv_enable=YES
pasv_min_port=50000
pasv_max_port=50031
max_clients=24
max_per_ip=6
max_login_fails=3
idle_session_timeout=300
data_connection_timeout=180
syslog_enable=YES
xferlog_enable=YES
`, list[0].Host)
	ftpAccounts(files, list, gid)
}

func nfs(list []model.Share, uid, gid int) (map[string]string, error) {
	var table strings.Builder
	addr := list[0].Host
	conf := "[nfsd]\nhost=" + addr + "\nthreads=4\nvers3=n\nvers4=y\nudp=n\ntcp=y\n[mountd]\nmanage-gids=n\n"
	base := Runtime + "/nfs/box/srv"
	write := func(path string, fsid uint64, ips []string) {
		table.WriteString(path)
		for _, ip := range ips {
			fmt.Fprintf(&table, " %s(ro,sync,secure,sec=sys,all_squash,anonuid=%d,anongid=%d,subtree_check,fsid=%d)", ip, uid, gid, fsid)
		}
		table.WriteByte('\n')
	}
	for _, v := range Views("nfs", list) {
		root := base + "/" + v.Dir
		write(root, 0, v.Peers)
		seen := map[uint64]bool{0: true}
		for _, g := range v.Grants {
			// Client address ranges never overlap between trees. A new grant
			// must not reuse the file handle of the previous directory.
			id, e := strconv.ParseUint(g.ID[:8], 16, 32)
			if e != nil || seen[id] {
				return nil, errors.New("导出文件系统标识冲突，请重新授权")
			}
			seen[id] = true
			write(root+"/"+g.Name, id, v.Peers)
		}
	}
	return map[string]string{"etc/exports": table.String(), "etc/nfs.conf": conf}, nil
}
