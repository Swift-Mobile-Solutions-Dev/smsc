package e2e

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress/mapout"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress/mapin"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress/sip"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/pkg/sms"
)

var loopback = func() ingress.Peers {
	p, err := ingress.ParsePeers("127.0.0.1")
	if err != nil {
		panic(err)
	}
	return p
}()

// addrString encodes a MAP AddressString (international / ISDN).
func addrString(digits string) []byte {
	out := []byte{0x91}
	for i := 0; i < len(digits); i += 2 {
		lo := digits[i] - '0'
		hi := byte(0x0F)
		if i+1 < len(digits) {
			hi = digits[i+1] - '0'
		}
		out = append(out, hi<<4|lo)
	}
	return out
}

// sipMessage sends an RP-DATA SIP MESSAGE from asserted identity pai on the
// sponsor's SIP ingress and returns the status line.
func sipMessage(t *testing.T, sink ingress.Sink, sponsor, pai string, tpdu []byte) string {
	t.Helper()
	srv, err := sip.NewServer(sip.Config{Sink: sink, Peers: map[string]ingress.Peers{sponsor: loopback}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeUDP(pc)
	body := sip.MarshalRPData(0x01, nil, addrString("15550199"), tpdu)
	var b bytes.Buffer
	uri := "sip:+15550123@ims.example.test"
	fmt.Fprintf(&b, "MESSAGE %s SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK1\r\n", uri)
	fmt.Fprintf(&b, "From: <sip:%s@ims.example.test>;tag=a1\r\nTo: <%s>\r\nCall-ID: c-%d@192.0.2.10\r\nCSeq: 1 MESSAGE\r\n", pai, uri, time.Now().UnixNano())
	fmt.Fprintf(&b, "P-Asserted-Identity: <tel:%s>\r\n", pai)
	fmt.Fprintf(&b, "Content-Type: application/vnd.3gpp.sms\r\nContent-Length: %d\r\n\r\n", len(body))
	b.Write(body)

	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write(b.Bytes())
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("no SIP response: %v", err)
	}
	line, _, _ := strings.Cut(string(buf[:n]), "\r\n")
	return line
}

func TestMOSIPRPDataToSMPPAnyCLI(t *testing.T) {
	smppPeer := &recorder{tag: "smpp"}
	s := newStack(t, route(t, "1555", "smpp-term"), map[string]egress.Sender{"smpp-term": smppPeer}, "", time.Hour, nil)
	text := []byte{'h', 'i'}
	tp := moSubmit(t, "15550123", 0, 0, false, text)
	if st := sipMessage(t, s.Sink, "ims-open", "+15550177", tp); !strings.Contains(st, "202") {
		t.Fatalf("status %q", st)
	}
	got := smppPeer.waitN(t, 1)[0]
	if got.Originator != "15550177" || got.Destination != "15550123" || got.Ingress != "" && got.Ingress != ingress.ProtoSIP {
		t.Fatalf("delivery %+v", got)
	}
	s.waitState(s.first(), queue.StateDelivered)
}

func TestMOSIPSponsorDIDsOnly(t *testing.T) {
	cases := []struct {
		name, sponsor, pai string
		status             string
		wantOrig           string // "" = rejected
		audit              string
	}{
		{"pass", "ims-strict", "+15550100", "202", "15550100", "pass"},
		{"reject", "ims-strict", "+15550177", "403", "", "reject"},
		{"rewrite", "ims-rewrite", "+15550177", "202", "15550101", "rewrite"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			peer := &recorder{tag: "smpp"}
			s := newStack(t, route(t, "1555", "smpp-term"), map[string]egress.Sender{"smpp-term": peer}, "", time.Hour, nil)
			tp := moSubmit(t, "15550123", 0, 0, false, []byte("x"))
			if st := sipMessage(t, s.Sink, tc.sponsor, tc.pai, tp); !strings.Contains(st, tc.status) {
				t.Fatalf("status %q want %s", st, tc.status)
			}
			if tc.wantOrig == "" {
				time.Sleep(50 * time.Millisecond)
				if n := len(peer.all()); n != 0 || len(s.ids()) != 0 {
					t.Fatalf("rejected MO reached the queue/egress: %d/%d", n, len(s.ids()))
				}
				if s.Drops.Count(ingress.ProtoSIP, "forbidden") != 1 {
					t.Fatalf("forbidden drop not counted: %v", s.Drops.Reasons())
				}
				return
			}
			d := peer.waitN(t, 1)[0]
			if d.Originator != tc.wantOrig {
				t.Fatalf("originator %q want %q", d.Originator, tc.wantOrig)
			}
			if tc.audit == "rewrite" && (d.OrigTON != sms.TONInternat || d.OrigNPI != sms.NPIISDN) {
				t.Fatalf("rewritten CLI TON/NPI = %d/%d", d.OrigTON, d.OrigNPI)
			}
		})
	}
}

func TestMOMAPForwardSMToSMPP(t *testing.T) {
	peer := &recorder{tag: "smpp"}
	s := newStack(t, route(t, "1555", "smpp-term"), map[string]egress.Sender{"smpp-term": peer}, "", time.Hour, nil)
	srv, err := mapin.NewServer(mapin.Config{Sink: s.Sink, Sponsor: "stp", Peers: loopback})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(srv.Close)

	tp := moSubmit(t, "15550123", 0x00, 0xF6, true, []byte{0x02, 0x70, 0x00, 0xDE, 0xAD})
	req, _ := json.Marshal(mapin.Request{
		InvokeID: 7, Version: 3, SMRPDA: hex.EncodeToString(addrString("15550199")),
		SMRPOA: hex.EncodeToString(addrString("15550142")), SMRPUI: hex.EncodeToString(tp), IMSI: "001010000000001",
	})
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := mapin.WriteFrame(c, req); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	frame, err := mapin.ReadFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	var resp mapin.Response
	if err := json.Unmarshal(frame, &resp); err != nil || resp.Result != "ok" || resp.InvokeID != 7 {
		t.Fatalf("resp %s err=%v", frame, err)
	}
	d := peer.waitN(t, 1)[0]
	if d.Originator != "15550142" || d.IMSI != "001010000000001" || d.DCS != 0xF6 || !d.UDHI {
		t.Fatalf("delivery %+v", d)
	}
	// A retransmitted invoke is deduplicated, not queued twice.
	if err := mapin.WriteFrame(c, req); err != nil {
		t.Fatal(err)
	}
	if _, err := mapin.ReadFrame(c); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if len(s.ids()) != 1 || len(peer.all()) != 1 {
		t.Fatalf("duplicate invoke accepted: ids=%d deliveries=%d", len(s.ids()), len(peer.all()))
	}
}

// fakeMAP stands in for ss7-stp: it records the MAP operation order.
type fakeMAP struct {
	mu      sync.Mutex
	ops     []string
	mtTPDU  []byte
	sriErr  error
	reports []mapout.Outcome
}

func (f *fakeMAP) SRIForSM(_ context.Context, _, _ string) (mapout.Routing, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, "SRI-for-SM")
	if f.sriErr != nil {
		return mapout.Routing{}, f.sriErr
	}
	return mapout.Routing{IMSI: "001010000000002", NodeGT: "19995550001", NodeTyp: "MSC"}, nil
}

func (f *fakeMAP) MTForwardSM(_ context.Context, _ mapout.Routing, _, _ string, tpdu []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, "MT-ForwardSM")
	f.mtTPDU = append([]byte(nil), tpdu...)
	return nil
}

func (f *fakeMAP) ReportSMDeliveryStatus(_ context.Context, _, _ string, o mapout.Outcome) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, "ReportSM-DeliveryStatus")
	f.reports = append(f.reports, o)
	return nil
}

func (f *fakeMAP) opList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ops...)
}

func TestMOSIPToMAPP2P(t *testing.T) {
	hlr := &fakeMAP{}
	peers := map[string]egress.Sender{"map-p2p": &mapout.Sender{Client: hlr, ServiceCentre: "19995550100"}}
	s := newStack(t, route(t, "447700900", "map-p2p"), peers, "", time.Hour, nil)
	tp := moSubmit(t, "447700900123", 0, 0, false, []byte("p2p"))
	if st := sipMessage(t, s.Sink, "ims-open", "+15550177", tp); !strings.Contains(st, "202") {
		t.Fatalf("status %q", st)
	}
	s.waitState(s.first(), queue.StateDelivered)
	if ops := hlr.opList(); strings.Join(ops, ",") != "SRI-for-SM,MT-ForwardSM" {
		t.Fatalf("MAP ops %v", ops)
	}
	dl, err := sms.UnmarshalDeliver(hlr.mtTPDU)
	if err != nil || dl.OA.Digits != "15550177" || dl.UDL != 3 {
		t.Fatalf("MT TPDU %x err=%v", hlr.mtTPDU, err)
	}
}
