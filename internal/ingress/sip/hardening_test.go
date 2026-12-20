package sip

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/policy"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
)

func TestUDPRetransmissionQueuedOnce(t *testing.T) {
	pol := &policy.Policy{Sponsors: []policy.Sponsor{{Name: "ims", Ingress: "sip", CLIPolicy: policy.AnyCLI}}}
	q := queue.New(queue.NewMemory(), queue.Options{})
	sink := ingress.NewQueueSink(q, ingress.QueueSinkOptions{Policy: func() *policy.Policy { return pol }})
	srv, _ := newServer(t, func(c *Config) { c.Sink = sink })
	req := msg("tel:+15550101", "text/plain", []byte("once"))
	if got := status(udpExchange(t, srv, req)); !strings.Contains(got, "202") {
		t.Fatalf("first: %s", got)
	}
	if got := status(udpExchange(t, srv, req)); !strings.Contains(got, "200") {
		t.Fatalf("retransmission: %s", got)
	}
	// A new CSeq is a new request.
	next := strings.Replace(string(req), "CSeq: 1 MESSAGE", "CSeq: 2 MESSAGE", 1)
	if got := status(udpExchange(t, srv, []byte(next))); !strings.Contains(got, "202") {
		t.Fatalf("new cseq: %s", got)
	}
	c, _ := q.Store().CountByState(context.Background())
	if c[queue.StateQueued] != 2 {
		t.Fatalf("queued %v", c)
	}
}

func TestStreamConnCap(t *testing.T) {
	srv, _ := newServer(t, func(c *Config) { c.MaxConns = 1 })
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go srv.ServeTCP(ln)
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	deadline := time.Now().Add(3 * time.Second)
	for srv.cfg.Drops.Count(ingress.ProtoSIP, "conn_limit") == 0 && time.Now().Before(deadline) {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		c.Read(make([]byte, 1))
		c.Close()
	}
	if srv.cfg.Drops.Count(ingress.ProtoSIP, "conn_limit") == 0 {
		t.Fatal("over-limit connection not dropped")
	}
}

func TestDigestReplayAndURIBinding(t *testing.T) {
	srv, sink := newServer(t, func(c *Config) {
		c.Peers = nil
		c.Users = map[string]Credential{"sponsor1": {Password: "s3cret", Sponsor: "sipco"}}
	})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go srv.ServeTCP(ln)
	c, _ := net.Dial("tcp", ln.Addr().String())
	defer c.Close()
	br := bufio.NewReader(c)
	read := func() (string, string) {
		first, _ := br.ReadString('\n')
		hdr := ""
		for l, _ := br.ReadString('\n'); l != "\r\n"; l, _ = br.ReadString('\n') {
			hdr += l
		}
		return first, hdr
	}
	uri := "tel:+15550101"
	c.Write(msg(uri, "text/plain", []byte("hi")))
	_, hdr := read()
	nonce := between(hdr, `nonce="`, `"`)
	auth := func(authURI, nc string) string {
		resp := DigestResponse("sponsor1", "smsc", "s3cret", "MESSAGE", authURI, nonce, nc, "cn1")
		return fmt.Sprintf(`Authorization: Digest username="sponsor1", realm="smsc", nonce="%s", uri="%s", response="%s", algorithm=SHA-256, qop=auth, nc=%s, cnonce="cn1"`, nonce, authURI, resp, nc)
	}
	// uri in the header must match the Request-URI.
	c.Write(msg(uri, "text/plain", []byte("hi"), auth("tel:+15550199", "00000001")))
	if first, _ := read(); !strings.Contains(first, "403") {
		t.Fatalf("uri mismatch accepted: %q", first)
	}
	good := auth(uri, "00000001")
	c.Write(msg(uri, "text/plain", []byte("hi"), good))
	if first, _ := read(); !strings.Contains(first, "202") {
		t.Fatalf("first use: %q", first)
	}
	// Replaying the captured header gets a fresh challenge, not a message.
	c.Write(msg(uri, "text/plain", []byte("hi"), good))
	first, hdr2 := read()
	if !strings.Contains(first, "401") || between(hdr2, `nonce="`, `"`) == "" {
		t.Fatalf("replay not re-challenged: %q", first)
	}
	// A higher nc on the same nonce is still fine.
	c.Write(msg(uri, "text/plain", []byte("hi"), auth(uri, "00000002")))
	if first, _ := read(); !strings.Contains(first, "202") {
		t.Fatalf("nc 2: %q", first)
	}
	sink.mu.Lock()
	n := len(sink.msg)
	sink.mu.Unlock()
	if n != 2 {
		t.Fatalf("enqueued %d, want 2", n)
	}
}
