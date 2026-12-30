package appliance

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
)

// Keep OS identities distinct from file, group and application identifiers.
// Reserve service accounts before the corresponding Debian packages exist.
var reservedLogins = func() map[string]bool {
	names := strings.Fields(`
 root toor user users sftp sftponly ftpusers gameserver sshusers tftp guest nobody nogroup anonymous daemon bin sys sync games man lp mail news uucp
 proxy www-data www ftp ftpuser list irc gnats backup operator ssh sshd ssh-agent sudo wheel adm staff
 shadow tty disk kmem dialout cdrom floppy tape audio video plugdev input render netdev systemd
 systemd-network systemd-resolve systemd-timesync messagebus polkitd apt dpkg ntp chrony dnsmasq dns
 bind named unbound avahi avahi-autoipd dhcp dhcpcd rpc rpcuser statd nfsnobody nfs
 rpcbind uuidd saned colord cups lpadmin scanner crontab mailman Debian-exim postfix postdrop dovecot
 dovenull exim rspamd clamav debian debian-tor tor privoxy squid haproxy nginx apache apache2 caddy
 lighttpd varnish memcache memcached proxyadmin tomcat jetty git gitea gitlab postgres postgresql
 mysql mariadb mongodb mongod redis valkey rabbitmq elasticsearch opensearch kibana influxdb couchdb
 prometheus grafana zabbix nagios rsync rsyslog syslog logcheck sshguard fail2ban samba smb smbd
 smbguest winbind minidlna mediatomb plex emby jellyfin dlna qbittorrent debian-transmission transmission
 aria2 aria2c deluge amule syncthing nextcloud docker containerd podman lxd lxc incus kvm qemu
 libvirt libvirt-qemu libvirt-dnsmasq swtpm ceph zfs mdadm smartd hddtemp nut vboxusers openvpn
 wireguard tailscale pi ubuntu cloud-init zslm-nas zslm-nas-admin zslm-nas-agent zslm-nas-link
 `)
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[strings.ToLower(n)] = true
	}
	return set
}()

func CheckName(user string) error {
	if !model.Name(user) {
		return errors.New("账户名须以小写英文字母开头，限 1 至 31 位小写字母、数字、下划线或短横线")
	}
	if reservedLogins[user] || strings.HasPrefix(user, "gn-") || strings.HasPrefix(user, "systemd-") || strings.HasPrefix(user, "zslm-") || strings.HasPrefix(user, "libvirt-") || strings.HasPrefix(user, "debian-") {
		return errors.New("该名称为系统、服务或用户组保留，请换一个账户名")
	}
	return nil
}

func Login(user string) string {
	if CheckName(user) != nil {
		return ""
	}
	return user
}

const getent = "/usr/bin/getent"

var errNameTaken = errors.New("该名称已由系统账户、用户组或主目录占用，请换一个账户名")
var errNoEntry = errors.New("name absent from NSS")

// Check NSS including external mappings, root-owned registration and home.
// Only a single-key getent exit status 2 denotes absence. useradd -U repeats
// the uniqueness check at creation. Never adopt an existing OS account.
func (m *Engine) vacant(ctx context.Context, name string) error {
	if err := CheckName(name); err != nil {
		return err
	}
	for _, p := range []string{m.path("/home/" + name), m.idFile(name), m.path("/etc/zslm-nas/keys/" + name)} {
		if _, e := os.Lstat(p); !errors.Is(e, os.ErrNotExist) {
			return errNameTaken
		}
	}
	for _, db := range []string{"passwd", "group"} {
		_, err := m.run(ctx, 4*time.Second, nil, getent, db, name)
		if err == nil {
			return errNameTaken
		}
		if !errors.Is(err, errNoEntry) {
			return errors.New("无法核对系统账户或用户组，请检查主机名称服务")
		}
	}
	return nil
}

func (m *Engine) preflight(ctx context.Context, user string, promote bool) error {
	if err := CheckName(user); err != nil {
		return err
	}
	if promote {
		id, err := m.lookup(user)
		if err != nil {
			return errNameTaken
		}
		if id.UID != 0 {
			return nil
		} // A disabled account previously owned by this very user.
	}
	return m.vacant(ctx, user)
}
