package main

import (
	"net"
	"os"
	"testing"
)

func TestUIDFromLoopbackTCP(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan struct{})
	go func() {
		c, err := l.Accept()
		if err == nil {
			buf := make([]byte, 1)
			_, _ = c.Read(buf)
			_ = c.Close()
		}
		close(done)
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client, _ := c.LocalAddr().(*net.TCPAddr)
	server, _ := c.RemoteAddr().(*net.TCPAddr)
	uid, err := UIDFromLoopbackTCP(client, server)
	if err != nil {
		t.Fatalf("lookup failed: %v", err)
	}
	if uid != os.Getuid() {
		t.Fatalf("uid = %d, want %d (server local %v client local %v)", uid, os.Getuid(), server, client)
	}
	_, _ = c.Write([]byte{0})
	_ = c.Close()
	<-done
}

func TestHexPort(t *testing.T) {
	p, err := hexPort("0100007F:0019")
	if err != nil || p != 25 {
		t.Fatalf("hexPort = %d, %v", p, err)
	}
	if _, err := hexPort("bad"); err == nil {
		t.Fatal("expected error")
	}
}
