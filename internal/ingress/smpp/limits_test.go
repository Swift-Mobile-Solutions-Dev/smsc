package smpp

import (
	"net"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
)

func limitedServer(t *testing.T, mod func(*Config)) (*Server, string) {
	t.Helper()
	cfg := Config{
		Sink:     &capture{},
		Accounts: func(string) (Account, bool) { return Account{}, false },
	}
	mod(&cfg)
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(srv.Close)
	return srv, ln.Addr().String()
}

func TestConnCapDropsOverLimit(t *testing.T) {
	srv, addr := limitedServer(t, func(c *Config) { c.MaxConns = 2 })
	var held []net.Conn
	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
		defer c.Close()
	}
	deadline := time.Now().Add(3 * time.Second)
	for srv.cfg.Drops.Count(ingress.ProtoSMPP, "conn_limit") == 0 && time.Now().Before(deadline) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		c.Read(make([]byte, 1)) // server closes an over-limit connection
		c.Close()
	}
	if srv.cfg.Drops.Count(ingress.ProtoSMPP, "conn_limit") == 0 {
		t.Fatal("over-limit connection not dropped")
	}
	_ = held
}

func TestBindTimeoutClosesSilentConn(t *testing.T) {
	srv, addr := limitedServer(t, func(c *Config) { c.BindTimeout = 150 * time.Millisecond })
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected close")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("server did not enforce bind timeout")
	}
	deadline := time.Now().Add(2 * time.Second)
	for srv.cfg.Drops.Count(ingress.ProtoSMPP, "bind_timeout") == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.cfg.Drops.Count(ingress.ProtoSMPP, "bind_timeout") == 0 {
		t.Fatal("no bind_timeout drop")
	}
}
