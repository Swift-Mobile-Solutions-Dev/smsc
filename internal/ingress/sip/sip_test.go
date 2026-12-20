package sip

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress/tlstest"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/pkg/sms"
)

type capture struct {
	mu  sync.Mutex
	msg []*ingress.Message
	err error
}

func (c *capture) Accept(_ context.Context, m *ingress.Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	c.msg = append(c.msg, m)
	return nil
}

func (c *capture) setErr(err error) {
	c.mu.Lock()
	c.err = err
	c.mu.Unlock()
}

func (c *capture) first() *ingress.Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.msg) == 0 {
		return nil
	}
	return c.msg[0]
}

func newServer(t *testing.T, mod func(*Config)) (*Server, *capture) {
	t.Helper()
	peers, _ := ingress.ParsePeers("127.0.0.1")
	sink := &capture{}
	cfg := Config{Sink: sink, Peers: map[string]ingress.Peers{"ims": peers}}
	if mod != nil {
		mod(&cfg)
	}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, sink
}

func msg(uri, ctype string, body []byte, extra ...string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "MESSAGE %s SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK1\r\n", uri)
	b.WriteString("From: <sip:+15550100@ims.example.test>;tag=a1\r\nTo: <" + uri + ">\r\nCall-ID: c1@192.0.2.10\r\nCSeq: 1 MESSAGE\r\n")
	b.WriteString("P-Asserted-Identity: <tel:+15550100>\r\n")
	for _, e := range extra {
		b.WriteString(e + "\r\n")
	}
	fmt.Fprintf(&b, "Content-Type: %s\r\nContent-Length: %d\r\n\r\n", ctype, len(body))
	b.Write(body)
	return b.Bytes()
}

func status(resp []byte) string {
	line, _, _ := strings.Cut(string(resp), "\r\n")
	return line
}

func udpExchange(t *testing.T, srv *Server, req []byte) []byte {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeUDP(pc)
	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write(req)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("no response: %v", err)
	}
	return buf[:n]
}

func submitTPDU(t *testing.T, udhi bool) []byte {
	b, err := ingress.BuildSubmit(ingress.SubmitParams{
		Dest: sms.Address{TON: 1, NPI: 1, Digits: "15550101"}, PID: 0x7F, DCS: 0xF6, UDHI: udhi,
		Payload: []byte{0x02, 0x70, 0x00, 0xDE, 0xAD},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestUDPRPDataPreservesTPDU(t *testing.T) {
	srv, sink := newServer(t, nil)
	tp := submitTPDU(t, true)
	rp := MarshalRPData(7, nil, []byte{0x91, 0x51, 0x55, 0x00}, tp)
	resp := udpExchange(t, srv, msg("sip:+15550101@ims.example.test", "application/vnd.3gpp.sms", rp))
	if status(resp) != "SIP/2.0 202 Accepted" {
		t.Fatalf("got %s", resp)
	}
	m := sink.first()
	if m == nil || !bytes.Equal(m.TPDU, tp) || m.Originator != "15550100" || m.Destination != "15550101" || m.Sponsor != "ims" {
		t.Fatalf("bad message %+v", m)
	}
	if !bytes.Equal(m.RPDA, []byte{0x91, 0x51, 0x55, 0x00}) {
		t.Fatalf("RP-DA lost: %x", m.RPDA)
	}
	if !strings.Contains(string(resp), "Call-ID: c1@192.0.2.10") || !strings.Contains(string(resp), ";tag=") {
		t.Fatalf("response headers: %s", resp)
	}
}

func TestTCPTextPlain(t *testing.T) {
	srv, sink := newServer(t, nil)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go srv.ServeTCP(ln)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	br := bufio.NewReader(c)
	for i := 0; i < 2; i++ { // two requests on one connection
		c.Write(msg("tel:+15550101", "text/plain; charset=UTF-8", []byte("hello")))
		line, err := br.ReadString('\n')
		if err != nil || !strings.Contains(line, "202") {
			t.Fatalf("req %d: %q %v", i, line, err)
		}
		for l, _ := br.ReadString('\n'); l != "\r\n"; l, _ = br.ReadString('\n') {
		}
	}
	m := sink.first()
	s, err := sms.UnmarshalSubmit(m.TPDU)
	if err != nil || s.DA.Digits != "15550101" || s.DA.TON != 1 {
		t.Fatalf("tpdu: %+v %v", s, err)
	}
}

func TestTLS(t *testing.T) {
	pair := tlstest.New(t, "ims-cert")
	srv, sink := newServer(t, func(c *Config) {
		c.Peers = nil // authenticate by certificate only
		c.CertSponsors = map[string]string{"ims-cert": "ims"}
		c.TLS = pair.Server
	})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go srv.ServeTLS(ln)
	c, err := tls.Dial("tcp", ln.Addr().String(), pair.Client)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write(msg("tel:+15550101", "text/plain", []byte("secure")))
	line, _ := bufio.NewReader(c).ReadString('\n')
	if !strings.Contains(line, "202") || sink.first() == nil {
		t.Fatalf("got %q", line)
	}
}

func TestRejections(t *testing.T) {
	srv, sink := newServer(t, nil)
	cases := []struct {
		name string
		req  []byte
		want string
		mod  func()
	}{
		{"media", msg("tel:+15550101", "image/png", []byte("x")), "415", nil},
		{"method", bytes.Replace(msg("tel:+15550101", "text/plain", []byte("x")), []byte("MESSAGE tel"), []byte("INVITE tel"), 1), "405", nil},
		{"bad rp", msg("tel:+15550101", "application/vnd.3gpp.sms", []byte{0, 1, 200}), "400", nil},
		{"not submit", msg("tel:+15550101", "application/vnd.3gpp.sms", MarshalRPData(1, nil, []byte{1}, []byte{0x00, 0x00})), "400", nil},
		{"bad dest", msg("sip:abc@x.test", "text/plain", []byte("x")), "400", nil},
		{"empty text", msg("tel:+15550101", "text/plain", nil), "400", nil},
		{"backpressure", msg("tel:+15550101", "text/plain", []byte("x")), "503", func() { sink.setErr(ingress.ErrBackpressure) }},
		{"rate", msg("tel:+15550101", "text/plain", []byte("x")), "429", func() { sink.setErr(ingress.ErrRateLimited) }},
		{"forbidden", msg("tel:+15550101", "text/plain", []byte("x")), "403", func() { sink.setErr(ingress.ErrForbidden) }},
		{"overloaded", msg("tel:+15550101", "text/plain", []byte("x")), "429", func() { sink.setErr(ingress.ErrOverloaded) }},
		{"draining", msg("tel:+15550101", "text/plain", []byte("x")), "503", func() { sink.setErr(ingress.ErrDraining) }},
	}
	for _, tc := range cases {
		sink.setErr(nil)
		if tc.mod != nil {
			tc.mod()
		}
		if got := status(udpExchange(t, srv, tc.req)); !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q want %s", tc.name, got, tc.want)
		}
	}
	if srv.cfg.Drops.Total(ingress.ProtoSIP) == 0 {
		t.Error("no drop telemetry")
	}
}

func TestMalformedDatagramsIgnored(t *testing.T) {
	srv, _ := newServer(t, nil)
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	go srv.ServeUDP(pc)
	c, _ := net.Dial("udp", pc.LocalAddr().String())
	defer c.Close()
	for _, junk := range []string{"", "garbage", "MESSAGE\r\n\r\n", "MESSAGE x SIP/2.0\r\nContent-Length: -1\r\n\r\n", "MESSAGE x SIP/2.0\r\nContent-Length: 99999999\r\n\r\n"} {
		c.Write([]byte(junk))
	}
	time.Sleep(100 * time.Millisecond)
	// Server still answers a good request afterwards.
	if got := status(udpExchange(t, srv, msg("tel:+15550101", "text/plain", []byte("ok")))); !strings.Contains(got, "202") {
		t.Fatalf("server unhealthy: %s", got)
	}
}

func TestUnknownPeerAndDigest(t *testing.T) {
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
	c.Write(msg("tel:+15550101", "text/plain", []byte("hi")))
	first, hdr := read()
	if !strings.Contains(first, "401") {
		t.Fatalf("want 401 got %q", first)
	}
	nonce := between(hdr, `nonce="`, `"`)
	uri := "tel:+15550101"
	resp := DigestResponse("sponsor1", "smsc", "s3cret", "MESSAGE", uri, nonce, "00000001", "cn1")
	auth := fmt.Sprintf(`Authorization: Digest username="sponsor1", realm="smsc", nonce="%s", uri="%s", response="%s", algorithm=SHA-256, qop=auth, nc=00000001, cnonce="cn1"`, nonce, uri, resp)
	c.Write(msg(uri, "text/plain", []byte("hi"), auth))
	if first, _ = read(); !strings.Contains(first, "202") {
		t.Fatalf("digest auth failed: %q", first)
	}
	if m := sink.first(); m == nil || m.Sponsor != "sipco" {
		t.Fatalf("sponsor not set: %+v", m)
	}
	bad := strings.Replace(auth, resp, strings.Repeat("0", 64), 1)
	c.Write(msg(uri, "text/plain", []byte("hi"), bad))
	if first, _ = read(); !strings.Contains(first, "403") {
		t.Fatalf("bad digest: %q", first)
	}
}

func between(s, a, b string) string {
	_, r, _ := strings.Cut(s, a)
	v, _, _ := strings.Cut(r, b)
	return v
}

func TestRPAckReported(t *testing.T) {
	got := make(chan string, 1)
	srv, _ := newServer(t, func(c *Config) { c.OnReport = func(_ string, rp *RP) { got <- rp.KindName() } })
	resp := udpExchange(t, srv, msg("sip:smsc@ims.example.test", "application/vnd.3gpp.sms", []byte{rpAckMSN, 9}))
	if !strings.Contains(status(resp), "200") || <-got != "RP-ACK" {
		t.Fatalf("got %s", resp)
	}
	if rp, err := ParseRP([]byte{rpErrorMSN, 1, 1, 0x16}); err != nil || rp.KindName() != "RP-ERROR" {
		t.Fatalf("rp-error: %v", err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(msg("tel:+15550101", "text/plain", []byte("x")))
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseRequest(b)
		ParseRP(b)
		userPart(string(b))
		parseAuth(string(b))
	})
}
