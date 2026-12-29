package vault

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/AliceSync/zslm-nas/internal/model"
)

func TestSiblingDirectoriesRemainPrivate(t *testing.T) {
	fs := setup(t)
	const homes = "/one/family"
	for _, p := range []string{homes, homes + "/bob", homes + "/mei", homes + "/mei/photos", homes + "/bob/documents", "/one/reports"} {
		ok(t, fs.Mkdir("admin", p))
	}
	ok(t, fs.store.Update(func(s *model.State) error {
		s.Users["mei"] = s.Users["bob"]
		s.Rules = []model.Rule{
			{Subject: "*", Path: "/one", Allow: model.Browse, SelfOnly: true},
			{Subject: "*", Path: homes, Allow: model.Browse, SelfOnly: true},
			{Subject: "user:bob", Path: homes + "/bob", Allow: model.All},
			{Subject: "user:mei", Path: homes + "/mei", Allow: model.All},
		}
		return nil
	}))
	for user, other := range map[string]string{"mei": "bob", "bob": "mei"} {
		for p, visible := range map[string]string{"/one": "family", homes: user} {
			page, e := fs.Page(context.Background(), user, p, "", 10)
			ok(t, e)
			if len(page.Items) != 1 || page.Items[0].Name != visible || page.Next != "" {
				t.Fatal("sibling leaked", user, p, page)
			}
		}
		if _, e := fs.Stat(user, homes+"/"+other); !errors.Is(e, os.ErrPermission) {
			t.Fatalf("%s saw %s", user, other)
		}
		ok(t, fs.Mkdir(user, homes+"/"+user+"/ok"))
		if e := fs.Mkdir(user, homes+"/"+other+"/unexpected"); !errors.Is(e, os.ErrPermission) {
			t.Fatal("cross-home create", e)
		}
	}
}
