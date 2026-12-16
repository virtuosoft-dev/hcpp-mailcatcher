// hcpp-mailcatcher-proxy: a small SMTP front door that routes captured mail to
// the Hestia user who submitted it. Identity comes from the kernel (the peer
// uid of a unix socket, or the owner of the loopback TCP socket), never from
// SMTP credentials, so applications need no mailcatcher-specific config.
package main

import (
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	smtp "github.com/emersion/go-smtp"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:25", "TCP SMTP listen address (empty to disable)")
	unixSock := flag.String("unix", "/run/hcpp-mailcatcher/proxy.sock", "unix socket for the sendmail wrapper")
	runDir := flag.String("run-dir", "/run/hcpp-mailcatcher", "directory holding per-user Mailpit sockets")
	adminFile := flag.String("admin-file", "/usr/local/hestia/data/hcpp/mailcatcher/admin", "file holding the Hestia admin username")
	flag.Parse()

	log.SetPrefix("hcpp-mailcatcher-proxy: ")
	log.SetFlags(log.LstdFlags)

	res := NewResolver(*runDir, *adminFile)
	var servers []*smtp.Server

	if *unixSock != "" {
		if err := os.MkdirAll(filepath.Dir(*unixSock), 0755); err != nil {
			log.Fatalf("cannot create socket directory: %v", err)
		}
		_ = os.Remove(*unixSock)
		ul, err := net.Listen("unix", *unixSock)
		if err != nil {
			log.Fatalf("cannot listen on %s: %v", *unixSock, err)
		}
		_ = os.Chmod(*unixSock, 0666)
		srv := newServer(&Backend{Resolver: res, RunDir: *runDir, Source: "unix"})
		servers = append(servers, srv)
		go func() {
			log.Printf("listening on unix:%s", *unixSock)
			if err := srv.Serve(ul); err != nil {
				log.Printf("unix listener: %v", err)
			}
		}()
	}

	if *listen != "" {
		srv := newServer(&Backend{Resolver: res, RunDir: *runDir, Source: "tcp"})
		servers = append(servers, srv)
		go serveTCP(srv, *listen)
	}

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
	for _, s := range servers {
		_ = s.Close()
	}
	_ = os.Remove(*unixSock)
}

func newServer(be smtp.Backend) *smtp.Server {
	s := smtp.NewServer(be)
	s.Domain = "localhost"
	s.MaxRecipients = 200
	s.MaxMessageBytes = 64 << 20
	s.AllowInsecureAuth = true
	s.ReadTimeout = 3 * time.Minute
	s.WriteTimeout = 3 * time.Minute
	s.ErrorLog = log.Default()
	return s
}

// serveTCP keeps retrying the bind so the proxy survives another MTA holding
// the port at boot (e.g. exim briefly starting before being masked).
func serveTCP(srv *smtp.Server, addr string) {
	for {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			log.Printf("cannot listen on %s yet: %v", addr, err)
			time.Sleep(10 * time.Second)
			continue
		}
		log.Printf("listening on %s", addr)
		if err := srv.Serve(l); err != nil {
			log.Printf("tcp listener: %v", err)
		}
		time.Sleep(2 * time.Second)
	}
}
