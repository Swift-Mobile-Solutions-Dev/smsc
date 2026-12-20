package smpp

import (
	"bytes"
	"context"
	"errors"
	"net"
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

func start(t *testing.T, tc *tlstest.Pair) (*Server, *capture, string) {
	t.Helper()
	peers, _ := ingress.ParsePeers("127.0.0.0/8")
	sink := &capture{}
	cfg := Config{
		Sink: sink,
		Accounts: func(id string) (Account, bool) {
			switch id {
			case "esme1":
				return Account{Password: "pw", Sponsor: "acme", Peers: peers}, true
			case "nopeer": // fail closed: no allowed peers
				return Account{Password: "pw", Sponsor: "acme"}, true
			}
			return Account{}, false
		},
	}
	if tc != nil {
		cfg.TLS = tc.Server
	}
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
	return srv, sink, ln.Addr().String()
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestSubmitBinaryUDHIPreserved(t *testing.T) {
	_, sink, addr := start(t, nil)
	c, err := Dial(ctx(t), addr, nil, BindTransceiver, Bind{SystemID: "esme1", Password: "pw", InterfaceVersion: 0x50})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ud := []byte{0x02, 0x70, 0x00, 0xAA, 0xBB} // UDH (SIM toolkit IE 0x70) + payload
	id, err := c.Submit(ctx(t), &SM{
		SrcTON: 1, SrcNPI: 1, SrcAddr: "15550100", DstTON: 1, DstNPI: 1, DstAddr: "+15550101",
		ESMClass: 0x40, ProtocolID: 0x7F, DataCoding: 0xF6, RegisteredDelivery: 1,
		TLVs: map[uint16][]byte{TagMessagePayload: ud},
	})
	if err != nil || id == "" {
		t.Fatalf("submit: %q %v", id, err)
	}
	m := sink.msg[0]
	if m.Sponsor != "acme" || m.Destination != "15550101" || m.Originator != "15550100" || m.ID != id {
		t.Fatalf("bad message %+v", m)
	}
	s, err := sms.UnmarshalSubmit(m.TPDU)
	if err != nil {
		t.Fatal(err)
	}
	if !s.UDHI || !s.SRR || s.PID != 0x7F || s.DCS != 0xF6 || s.DA.TON != 1 || s.DA.NPI != 1 || !bytes.Equal(s.UD, ud) {
		t.Fatalf("TPDU metadata lost: %+v", s)
	}
}

func TestSubmitGSM7ShortMessage(t *testing.T) {
	_, sink, addr := start(t, nil)
	c, _ := Dial(ctx(t), addr, nil, BindTransmitter, Bind{SystemID: "esme1", Password: "pw"})
	defer c.Close()
	if _, err := c.Submit(ctx(t), &SM{SrcAddr: "15550100", DstAddr: "15550101", ShortMessage: []byte("hello")}); err != nil {
		t.Fatal(err)
	}
	s, _ := sms.UnmarshalSubmit(sink.msg[0].TPDU)
	txt, _ := sms.DecodeGSM7(mustUnpack(t, s))
	if txt != "hello" {
		t.Fatalf("got %q", txt)
	}
}

func mustUnpack(t *testing.T, s *sms.Submit) []byte {
	b, err := sms.UnpackSeptets(s.UD, int(s.UDL), 0)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBindFailures(t *testing.T) {
	_, _, addr := start(t, nil)
	for _, b := range []Bind{
		{SystemID: "esme1", Password: "wrong"},
		{SystemID: "ghost", Password: "pw"},
		{SystemID: "nopeer", Password: "pw"},
	} {
		if _, err := Dial(ctx(t), addr, nil, BindTransceiver, b); err == nil {
			t.Fatalf("bind %s should fail", b.SystemID)
		}
	}
}

func TestStateMachine(t *testing.T) {
	_, _, addr := start(t, nil)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rt := func(p *PDU) *PDU {
		conn.Write(p.Marshal())
		r, err := ReadPDU(conn)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	sm := (&SM{SrcAddr: "1", DstAddr: "15550101", ShortMessage: []byte("x")}).marshal()
	if r := rt(&PDU{Command: CmdSubmitSM, Sequence: 1, Body: sm}); r.Status != StatusInvBndSts {
		t.Fatalf("submit before bind: %x", r.Status)
	}
	if r := rt(&PDU{Command: CmdEnquireLink, Sequence: 2}); r.Status != StatusOK || r.Command != CmdEnquireLink|respBit {
		t.Fatalf("enquire: %+v", r)
	}
	if r := rt(&PDU{Command: 0x00000077, Sequence: 3}); r.Command != CmdGenericNack || r.Status != StatusInvCmdID {
		t.Fatalf("unknown cmd: %+v", r)
	}
	bind := Bind{SystemID: "esme1", Password: "pw", InterfaceVersion: 0x34}
	if r := rt(&PDU{Command: CmdBindReceiver, Sequence: 4, Body: bind.marshal()}); r.Status != StatusOK {
		t.Fatalf("bind: %x", r.Status)
	}
	if r := rt(&PDU{Command: CmdSubmitSM, Sequence: 5, Body: sm}); r.Status != StatusInvBndSts {
		t.Fatalf("submit on receiver bind: %x", r.Status)
	}
	if r := rt(&PDU{Command: CmdBindTransmit, Sequence: 6, Body: bind.marshal()}); r.Status != StatusAlreadyBnd {
		t.Fatalf("rebind: %x", r.Status)
	}
	if r := rt(&PDU{Command: CmdUnbind, Sequence: 7}); r.Status != StatusOK {
		t.Fatalf("unbind: %x", r.Status)
	}
}

func TestMalformedPDUsDoNotPanic(t *testing.T) {
	srv, _, addr := start(t, nil)
	c, _ := Dial(ctx(t), addr, nil, BindTransceiver, Bind{SystemID: "esme1", Password: "pw"})
	defer c.Close()
	for _, body := range [][]byte{nil, {0}, {'a', 'b'}, bytes.Repeat([]byte{'x'}, 100), {0, 1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 200}} {
		r, err := c.Raw(ctx(t), CmdSubmitSM, body)
		if err != nil {
			t.Fatal(err)
		}
		if r.Status == StatusOK {
			t.Fatalf("malformed body %v accepted", body)
		}
	}
	// Both short_message and message_payload is invalid.
	if _, err := c.Submit(ctx(t), &SM{DstAddr: "15550101", ShortMessage: []byte("a"), TLVs: map[uint16][]byte{TagMessagePayload: []byte("b")}}); err == nil {
		t.Fatal("dual payload accepted")
	}
	if srv.cfg.Drops.Total(ingress.ProtoSMPP) == 0 {
		t.Fatal("no drop telemetry")
	}
	// Bad command_length closes the session with a generic_nack.
	conn, _ := net.Dial("tcp", addr)
	defer conn.Close()
	conn.Write([]byte{0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 9})
	r, err := ReadPDU(conn)
	if err != nil || r.Command != CmdGenericNack || r.Status != StatusInvCmdLen {
		t.Fatalf("got %+v %v", r, err)
	}
}

func TestBackpressureAndForbiddenMapping(t *testing.T) {
	_, sink, addr := start(t, nil)
	c, _ := Dial(ctx(t), addr, nil, BindTransceiver, Bind{SystemID: "esme1", Password: "pw"})
	defer c.Close()
	sm := &SM{SrcAddr: "1", DstAddr: "15550101", ShortMessage: []byte("x")}
	for err, want := range map[error]uint32{
		ingress.ErrOverloaded: StatusThrottled, ingress.ErrDraining: StatusThrottled,
		ingress.ErrBackpressure: StatusThrottled, ingress.ErrForbidden: StatusInvSrcAdr, errors.New("boom"): StatusSysErr,
	} {
		sink.mu.Lock()
		sink.err = err
		sink.mu.Unlock()
		_, got := c.Submit(ctx(t), sm)
		var se StatusError
		if !errors.As(got, &se) || se.Status != want {
			t.Fatalf("%v: got %v want %x", err, got, want)
		}
	}
}

func TestDeliverSM(t *testing.T) {
	srv, _, addr := start(t, nil)
	got := make(chan *SM, 1)
	c, err := DialWith(ctx(t), addr, nil, BindReceiver, Bind{SystemID: "esme1", Password: "pw"}, func(sm *SM) uint32 {
		got <- sm
		return StatusOK
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := srv.Deliver(ctx(t), "esme1", &SM{SrcAddr: "15550101", DstAddr: "15550100", ESMClass: 0x40, ShortMessage: []byte{1, 2, 3}}); err != nil {
		t.Fatal(err)
	}
	if sm := <-got; sm.ESMClass != 0x40 || !bytes.Equal(sm.ShortMessage, []byte{1, 2, 3}) {
		t.Fatalf("bad deliver %+v", sm)
	}
	if err := srv.Deliver(ctx(t), "nobody", &SM{}); err == nil {
		t.Fatal("expected no-session error")
	}
}

func TestMutualTLS(t *testing.T) {
	pair := tlstest.New(t, "esme1")
	_, sink, addr := start(t, &pair)
	c, err := Dial(ctx(t), addr, pair.Client, BindTransceiver, Bind{SystemID: "esme1", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.EnquireLink(ctx(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Submit(ctx(t), &SM{SrcAddr: "1", DstAddr: "15550101", ShortMessage: []byte("tls")}); err != nil || len(sink.msg) != 1 {
		t.Fatalf("tls submit: %v", err)
	}
	// A client without a certificate is refused.
	noCert := pair.Client.Clone()
	noCert.Certificates = nil
	if c2, err := Dial(ctx(t), addr, noCert, BindTransceiver, Bind{SystemID: "esme1", Password: "pw"}); err == nil {
		c2.Close()
		t.Fatal("mTLS accepted client without certificate")
	}
}

func FuzzParseSM(f *testing.F) {
	f.Add((&SM{SrcAddr: "1", DstAddr: "2", ShortMessage: []byte("x")}).marshal())
	f.Fuzz(func(t *testing.T, b []byte) {
		parseSM(b)
		parseBind(b)
	})
}
