package main

import (
	"github.com/AliceSync/zslm-nas/internal/web"
	"testing"
)

func TestSeparateServiceIDs(t *testing.T) {
	users := map[string]int{"zslm-nas-link": 2, "zslm-nas-net": 3, "zslm-nas-fetch": 4, "zslm-nas-sftp": 5, "zslm-nas-sftp-key": 6, "gn-index": 7, "gn-dedup": 8, "gn-verify": 9}
	makeConfig := func() web.Config {
		c := web.Config{Managed: true, Workers: map[string]int{}}
		peers(&c, 1, func(n string) (int, int, error) { return users[n], users[n], nil })
		return c
	}
	full := makeConfig()
	if full.SFTP == nil || full.Link == nil || full.WorkersUnavailable || full.FetchUID != 4 {
		t.Fatal("healthy service disabled")
	}
	for uid := 0; uid <= 9; uid++ {
		if uid == 4 {
			continue
		}
		users["zslm-nas-fetch"] = uid
		c := makeConfig()
		if c.FetchUID != 0 || c.LinkUnavailable != (uid == 2) || (c.SFTP == nil) != (uid == 5 || uid == 6) || c.WorkersUnavailable != (uid >= 7) {
			t.Errorf("failed to isolate overlapping UID %d", uid)
		}
	}
}
