package sharing

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AliceSync/zslm-nas/internal/model"
)

func directory(p string) model.Share {
	g := model.Share{ID: strings.Repeat("a", 32), Name: "library", Root: "/data/旅行 [global] ;name", Protocol: p,
		Host: "10.82.32.2", Clients: []string{"10.82.32.7"}, Mode: "read", Enabled: true, Created: time.Unix(1700000000, 0)}
	switch p {
	case "ftp":
		g.Digest = "$6$" + strings.Repeat("X", 16) + "$" + strings.Repeat("Q", 86)
	case "smb":
		g.Digest = strings.Repeat("a", 32)
	case "nfs":
		g.Guest = true
	}
	return g
}

func TestPrivateRoots(t *testing.T) {
	for _, p := range []string{"ftp", "nfs", "smb"} {
		g := directory(p)
		guest := g
		guest.ID, guest.Guest, guest.Digest, guest.Name, guest.Root = strings.Repeat("b", 32), true, "", "visitor", "/data/music"
		guest.Clients = []string{"10.82.32.8"}
		files, e := Files(p, []model.Share{g, guest}, 203, 204)
		if e != nil {
			t.Fatal(p, e)
		}
		for name, body := range files {
			if strings.Contains(body, g.Root) || strings.Contains(body, guest.Root) || strings.Contains(name, "..") || strings.HasPrefix(name, "/") {
				t.Fatal("unsafe path", p, name)
			}
			if g.Digest != "" && strings.Contains(strings.ToLower(body), strings.ToLower(g.Digest)) && name != "etc/shadow" && name != "state/samba/private/smbpasswd" {
				t.Fatal("verifier leaked", name)
			}
		}
		if p == "smb" && !strings.Contains(files["etc/samba/smb.conf"], "max log size = 512\n") {
			t.Fatal("Samba must not fill its temporary storage with logs")
		}
		switch p {
		case "ftp":
			if got := files["etc/shadow"]; !strings.HasPrefix(got, "zs_library:"+g.Digest+":") || !strings.Contains(got, "\nzs_visitor:!:") || strings.Count(got, "\n") != 2 {
				t.Fatal("unexpected synthetic accounts")
			}
			if files["etc/ftps-allow"] != "+:zs_library:10.82.32.7\n+:zs_visitor:10.82.32.8\n-:ALL:ALL\n" || files["etc/ftps-guests"] != "zs_visitor\n" {
				t.Fatal("host and credential scoping")
			}
			if files["etc/ftps-users/zs_library"] != "local_root=/srv/zs_library\n" {
				t.Fatal("bad chroot")
			}
			for _, v := range []string{"force_local_logins_ssl=YES", "force_local_data_ssl=YES", "write_enable=NO", "chroot_local_user=YES", "anonymous_enable=NO", "listen_address=" + g.Host} {
				if !strings.Contains(files["etc/vsftpd.conf"], v+"\n") {
					t.Fatal("missing FTP setting", v)
				}
			}
		case "smb":
			for _, v := range []string{"server min protocol = SMB3_00", "bind interfaces only = yes", "force user = zslm-nas", "guest only = yes", "smb encrypt = required", "valid users = zs_library", "hosts deny = ALL", "follow symlinks = no", "wide links = no", "read only = yes"} {
				if !strings.Contains(files["etc/samba/smb.conf"], v+"\n") {
					t.Fatal("missing Samba setting", v)
				}
			}
			if db := files["state/samba/private/smbpasswd"]; !strings.HasPrefix(db, "zs_library:") || strings.Count(db, "\n") != 1 {
				t.Fatal("unexpected SMB account")
			}
		case "nfs":
			if strings.Count(files["etc/exports"], "(ro,sync,secure,sec=sys,all_squash,anonuid=203,anongid=204,subtree_check,fsid=") != 4 || !strings.Contains(files["etc/exports"], "/library 10.82.32.7(") {
				t.Fatal("unsafe NFS exports")
			}
			guest.Root = g.Root + "/photos"
			if Validate(p, []model.Share{g, guest}) == nil {
				t.Fatal("overlapping NFS export")
			}
		}
	}
}

func TestDenyMalformedShares(t *testing.T) {
	for _, p := range []string{"ftp", "nfs", "smb"} {
		for _, alter := range []func(*model.Share){
			func(g *model.Share) { g.Name = "name\n[public]" },
			func(g *model.Share) { g.Name = "global" },
			func(g *model.Share) { g.Host = "0.0.0.0" },
			func(g *model.Share) { g.Host = "127.0.0.1" },
			func(g *model.Share) { g.Root = "/local" },
			func(g *model.Share) { g.Root = "/local/data/../private" },
			func(g *model.Share) { g.Root = "/local/.zfs" },
			func(g *model.Share) { g.Root = "/local/.zslmnas-trash/test" },
			func(g *model.Share) { g.Mode = "write" },
			func(g *model.Share) { g.Enabled = false },
			func(g *model.Share) { g.Expires = g.Created.Add(time.Hour) },
			func(g *model.Share) { g.Clients = nil },
			func(g *model.Share) { g.Clients = []string{g.Host} },
			func(g *model.Share) { g.Clients = []string{"10.82.32.7", "10.82.32.7"} },
			func(g *model.Share) { g.Clients = []string{"10.82.32.0/24"} },
			func(g *model.Share) { g.Clients = []string{"192.168.0.9 rw"} },
			func(g *model.Share) { g.Clients = []string{"8.8.8.8"} },
			func(g *model.Share) { g.Digest += "\nzs_new:x" },
		} {
			g := directory(p)
			alter(&g)
			if _, err := Files(p, []model.Share{g}, 203, 204); err == nil {
				t.Fatalf("accepted unsafe %s share %+v", p, g)
			}
		}
	}
}

func TestNFSPeerDirectories(t *testing.T) {
	a := directory("nfs")
	b := a
	b.Name = "private"
	b.Root = "/data/private"
	b.ID = strings.Repeat("b", 32)
	a.Clients = []string{"10.82.32.7", "10.82.32.9", "10.82.32.8"}
	b.Clients = []string{"10.82.32.8", "10.82.32.9", "10.82.32.10"}
	grants := []model.Share{a, b}
	views := Views("nfs", grants)
	if len(views) != 3 {
		t.Fatal(views)
	}
	seen := map[string]int{}
	for _, v := range views {
		if len(v.Dir) != 5 || v.Dir[0] != 'v' || len(v.Peers) == 0 {
			t.Fatal("invalid scope")
		}
		for _, ip := range v.Peers {
			seen[ip]++
			for _, g := range grants {
				if g.Permits(ip) != slices.ContainsFunc(v.Grants, func(n model.Share) bool { return n.ID == g.ID }) {
					t.Fatalf("wrong scope for %s", ip)
				}
			}
		}
	}
	if len(seen) != 4 {
		t.Fatal("missing clients")
	}
	for _, n := range seen {
		if n != 1 {
			t.Fatal("duplicate NFS root")
		}
	}
	if _, err := Files("nfs", grants, 100, 101); err != nil {
		t.Fatal(err)
	}
}
