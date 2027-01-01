// Command taskproxy is a non-forwarding fixture for a disposable guest.
// It accepts a single simulated HTTP origin over loopback CONNECT, without
// resolving names or connecting to any actual outside address.
package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"time"
)

func main() {
	server := http.Server{Addr: "127.0.0.1:16789", ReadHeaderTimeout: 3 * time.Second, MaxHeaderBytes: 4096, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.Host != "93.184.216.34:80" || r.Header.Get("Proxy-Authorization") != "" {
			w.WriteHeader(403)
			return
		}
		c, b, e := w.(http.Hijacker).Hijack()
		if e != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		q, e := http.ReadRequest(b.Reader)
		if e != nil || q.Host != "task.example.org" || q.Method != "GET" || q.RequestURI != "/lab-test" {
			return
		}
		text := "local-only-content"
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\nContent-Type: text/plain\r\n\r\n%s", len(text), text)
		log.Print("accepted one local request")
	})}
	log.Fatal(server.ListenAndServe())
}
