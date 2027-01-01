// Command payload is the entire filesystem of the disposable Docker fixture.
package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	if os.Getuid() != 1801 || os.Getenv("TESTING") != "local" || len(os.Args) != 2 || os.Args[1] != "verify" {
		os.Exit(10)
	}
	if os.WriteFile("/escape", []byte("blocked"), 0600) == nil {
		os.Exit(11)
	}
	if _, e := os.Stat("/run/docker.sock"); !os.IsNotExist(e) {
		os.Exit(12)
	}
	old, _ := os.ReadFile("/work/item")
	if os.WriteFile("/work/item", append(old, 'x'), 0600) != nil {
		os.Exit(13)
	}
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGTERM, syscall.SIGINT)
	fmt.Printf("isolated uid=%d persisted=%d\n", os.Getuid(), len(old))
	<-c
}
