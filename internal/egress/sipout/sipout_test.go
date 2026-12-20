package sipout

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"

	"context"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress/sip"
)

// serve answers one MESSAGE with the given status and returns the request.
func serve(t *testing.T, status string) (addr string, got chan *sip.Request) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got = make(chan *sip.Request, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		var head bytes.Buffer
		cl := 0
		for {
			l, err := br.ReadString('\n')
			if err != nil {
				return
			}
			head.WriteString(l)
			if strings.HasPrefix(strings.ToLower(l), "content-length:") {
				cl, _ = strconv.Atoi(strings.TrimSpace(l[15:]))
			}
			if l == "\r\n" {
				break
			}
		}
		body := make([]byte, cl)
		_, _ = io.ReadFull(br, body)
		req, err := sip.ParseRequest(append(head.Bytes(), body...))
		if err == nil {
			got <- req
		}
		fmt.Fprintf(c, "SIP/2.0 100 Trying\r\nContent-Length: 0\r\n\r\nSIP/2.0 %s\r\nContent-Length: 0\r\n\r\n", status)
	}()
	return ln.Addr().String(), got
}

func newSender(t *testing.T, addr string) *Sender {
	t.Helper()
	s, err := New(Config{Addr: addr, Domain: "ims.example.net", ServiceCentre: "15550199"})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDeliversRPDataWithTPDU(t *testing.T) {
	addr, got := serve(t, "200 OK")
	tpdu := []byte{0x40, 0x0B, 0x91, 0x51, 0x55, 0x10, 0x01, 0xF1, 0x7F, 0xF6, 0x02, 0xAA, 0xBB}
	res, err := newSender(t, addr).Send(context.Background(), &egress.Delivery{Destination: "15550101", TPDU: tpdu})
	if err != nil || !res.Delivered {
		t.Fatal(res, err)
	}
	req := <-got
	if req.Method != "MESSAGE" || req.URI != "sip:+15550101@ims.example.net" || req.Get("content-type") != "application/vnd.3gpp.sms" {
		t.Fatalf("%s %s %s", req.Method, req.URI, req.Get("content-type"))
	}
	rp := req.Body
	// MTI 1, MR 0, OA LV, empty DA, UD LV carrying the unmodified TPDU.
	if rp[0] != 0x01 || !bytes.HasSuffix(rp, append([]byte{0, byte(len(tpdu))}, tpdu...)) {
		t.Fatalf("rp-data % x", rp)
	}
	if rp[2] != 5 || rp[3] != 0x91 { // international ISDN SC address, 8 digits -> 4 octets + TOA
		t.Fatalf("rp-oa % x", rp[:9])
	}
}

func TestViaTransportAndNoConnectionHeader(t *testing.T) {
	addr, got := serve(t, "200 OK")
	if _, err := newSender(t, addr).Send(context.Background(), &egress.Delivery{Destination: "15550101", TPDU: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	req := <-got
	if v := req.Get("via"); !strings.HasPrefix(v, "SIP/2.0/TCP ") {
		t.Fatalf("via %q", v)
	}
	if c := req.Get("connection"); c != "" {
		t.Fatalf("non-SIP Connection header sent: %q", c)
	}
	tlsSender := &Sender{cfg: Config{TLS: &tls.Config{MinVersion: tls.VersionTLS12}}}
	if tlsSender.transport() != "TLS" {
		t.Fatal("TLS sender must advertise SIP/2.0/TLS")
	}
}

func TestStatusClassification(t *testing.T) {
	for status, perm := range map[string]bool{"404 Not Found": true, "480 Temporarily Unavailable": false, "503 Service Unavailable": false, "486 Busy Here": false, "400 Bad Request": true,
		"600 Busy Everywhere": false, "603 Decline": true, "604 Does Not Exist Anywhere": true} {
		addr, _ := serve(t, status)
		_, err := newSender(t, addr).Send(context.Background(), &egress.Delivery{Destination: "15550101", TPDU: []byte{1}})
		if err == nil || egress.IsPermanent(err) != perm {
			t.Errorf("%s: err=%v", status, err)
		}
	}
}

func TestRejectsBadInputAndConnectFailure(t *testing.T) {
	s := newSender(t, "127.0.0.1:1")
	if _, err := s.Send(context.Background(), &egress.Delivery{Destination: "1555;x", TPDU: []byte{1}}); !egress.IsPermanent(err) {
		t.Fatal("injection-shaped destination must be rejected")
	}
	if _, err := s.Send(context.Background(), &egress.Delivery{Destination: "15550101"}); !egress.IsPermanent(err) {
		t.Fatal("missing tpdu")
	}
	if _, err := s.Send(context.Background(), &egress.Delivery{Destination: "15550101", TPDU: []byte{1}}); err == nil || egress.IsPermanent(err) {
		t.Fatalf("connect failure should be transient: %v", err)
	}
	if _, err := New(Config{}); err == nil {
		t.Fatal("want config error")
	}
}

func TestServiceCentreValidated(t *testing.T) {
	for _, sc := range []string{"", "1555x199", "+15550199", strings.Repeat("1", 21)} {
		if _, err := New(Config{Addr: "127.0.0.1:1", Domain: "ims.example.net", ServiceCentre: sc}); err == nil {
			t.Errorf("ServiceCentre %q accepted", sc)
		}
	}
	if _, err := New(Config{Addr: "127.0.0.1:1", Domain: "ims.example.net", ServiceCentre: strings.Repeat("1", 20)}); err != nil {
		t.Fatal(err)
	}
}

func TestOversizedResponseBounded(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Read(make([]byte, 4096))
		// An endless header line with no newline.
		_, _ = c.Write([]byte("SIP/2.0 200 OK\r\nX: "))
		junk := bytes.Repeat([]byte("a"), 8192)
		for i := 0; i < 64; i++ {
			if _, err := c.Write(junk); err != nil {
				return
			}
		}
	}()
	_, err = newSender(t, ln.Addr().String()).Send(context.Background(), &egress.Delivery{Destination: "15550101", TPDU: []byte{1}})
	if err == nil || egress.IsPermanent(err) {
		t.Fatalf("want transient error, got %v", err)
	}
}
