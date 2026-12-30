// Command linkprobe runs only in the isolated network smoke ISO. It never
// opens files on a disk or accepts tasks, credentials or paths.
package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	cmd, err := os.ReadFile("/proc/cmdline")
	if err != nil || !bytes.Contains(cmd, []byte("zslm_link_probe=1")) {
		return
	}
	tcp, err := net.Listen("tcp4", ":8080")
	if err != nil {
		panic(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", ":8081")
	if err != nil {
		panic(err)
	}
	defer udp.Close()
	go func() {
		for {
			c, e := tcp.Accept()
			if e != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(time.Second))
			_, _ = c.Write([]byte("zslm-tcp\n"))
			_ = c.Close()
		}
	}()
	go func() {
		var data [32]byte
		for {
			n, src, e := udp.ReadFrom(data[:])
			if e != nil {
				return
			}
			if string(data[:n]) == "zslm-udp\n" {
				_, _ = udp.WriteTo(data[:n], src)
			}
		}
	}()
	for i := 0; i < 60; i++ {
		ips, _ := net.InterfaceAddrs()
		fmt.Println("ZSLM-LINK-READY", ips)
		time.Sleep(2 * time.Second)
	}
}
