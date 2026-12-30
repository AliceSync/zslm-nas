package sharing

import (
	"fmt"
	"strings"

	"github.com/AliceSync/zslm-nas/internal/model"
)

// vsftpd runs inside a private RootDirectory. passwd, shadow, PAM policy and
// per-login chroot locations are generated here, with no host account files
// mounted. The reserved names have no matching shadow entry or allow rule.
func ftpAccounts(files map[string]string, list []model.Share, gid int) {
	files["etc/pam.d/other"] = "auth required pam_deny.so\naccount required pam_deny.so\nsession required pam_deny.so\npassword required pam_deny.so\n"
	files["etc/pam.d/zslm-ftps"] = `auth requisite pam_access.so nodefgroup nodns accessfile=/etc/ftps-allow
auth sufficient pam_listfile.so item=user sense=allow onerr=fail file=/etc/ftps-guests
auth required pam_unix.so
account required pam_access.so nodefgroup nodns accessfile=/etc/ftps-allow
session required pam_permit.so
password required pam_deny.so
`
	var shadow, allow, guests strings.Builder
	for i, g := range list {
		alias := g.Login()
		files["etc/passwd"] += fmt.Sprintf("%s:x:%d:%d:Share:/:/usr/sbin/nologin\n", alias, 62000+i, gid)
		files["etc/ftps-users/"+alias] = "local_root=/srv/" + alias + "\n"
		fmt.Fprintf(&allow, "+:%s:%s\n", alias, strings.Join(g.Clients, " "))
		value := g.Digest
		if g.Guest {
			guests.WriteString(alias + "\n")
			value = "!"
		}
		fmt.Fprintf(&shadow, "%s:%s:::::::\n", alias, value)
	}
	files["etc/shadow"] = shadow.String()
	files["etc/ftps-allow"] = allow.String() + "-:ALL:ALL\n"
	files["etc/ftps-guests"] = guests.String()
}
