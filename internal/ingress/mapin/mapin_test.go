package mapin

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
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

func setup(t *testing.T, peers ...string) (*capture, net.Conn, *Server) {
	t.Helper()
	p, _ := ingress.ParsePeers(peers...)
	sink := &capture{}
	srv, err := NewServer(Config{Sink: sink, Sponsor: "stp", Peers: p})
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go srv.Serve(ln)
	t.Cleanup(srv.Close)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	return sink, c, srv
}

func call(t *testing.T, c net.Conn, payload []byte) Response {
	t.Helper()
	if err := WriteFrame(c, payload); err != nil {
		t.Fatal(err)
	}
	b, err := ReadFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	var r Response
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func goodRequest(t *testing.T) (Request, []byte) {
	tp, err := ingress.BuildSubmit(ingress.SubmitParams{
		Dest: sms.Address{TON: 1, NPI: 1, Digits: "15550101"}, PID: 0x7F, DCS: 0xF6, UDHI: true,
		Payload: []byte{0x02, 0x70, 0x00, 0x01},
	})
	if err != nil {
		t.Fatal(err)
	}
	return Request{
		InvokeID: 5, Version: 3, IMSI: "001010000000001",
		SMRPDA: "91" + "5155550000f0"[:10], // SC address (+15550000 style) TOA 0x91
		SMRPOA: "91" + "5155550010"[:8] + "f0", SMRPUI: hex.EncodeToString(tp),
	}, tp
}

func TestMOForwardSMPreservesRawFields(t *testing.T) {
	sink, c, _ := setup(t, "127.0.0.1")
	req, tp := goodRequest(t)
	b, _ := json.Marshal(req)
	r := call(t, c, b)
	if r.Result != "ok" || r.InvokeID != 5 {
		t.Fatalf("got %+v", r)
	}
	m := sink.msg[0]
	if !bytes.Equal(m.TPDU, tp) || m.IMSI != "001010000000001" || m.Sponsor != "stp" || m.Destination != "15550101" {
		t.Fatalf("bad message %+v", m)
	}
	if m.OriginatorTON != 1 || m.OriginatorNPI != 1 || m.Originator == "" || len(m.RPDA) == 0 || len(m.RPOA) == 0 {
		t.Fatalf("RP addressing lost: %+v", m)
	}
	// All three MAP versions work on the same connection.
	for v := 1; v <= 3; v++ {
		req.Version = v
		b, _ = json.Marshal(req)
		if r := call(t, c, b); r.Result != "ok" {
			t.Fatalf("v%d: %+v", v, r)
		}
	}
}

func TestMAPErrors(t *testing.T) {
	sink, c, _ := setup(t, "127.0.0.1")
	good, _ := goodRequest(t)
	mut := func(f func(*Request)) []byte {
		r := good
		f(&r)
		b, _ := json.Marshal(r)
		return b
	}
	cases := []struct {
		name    string
		payload []byte
		want    int
		sinkErr error
	}{
		{"version", mut(func(r *Request) { r.Version = 4 }), ErrFacilityNotSupp, nil},
		{"missing ui", mut(func(r *Request) { r.SMRPUI = "" }), ErrDataMissing, nil},
		{"bad hex", mut(func(r *Request) { r.SMRPUI = "zz" }), ErrUnexpectedDataValue, nil},
		{"not submit", mut(func(r *Request) { r.SMRPUI = "0000" }), ErrUnexpectedDataValue, nil},
		{"bad sc", mut(func(r *Request) { r.SMRPDA = "11" }), ErrUnexpectedDataValue, nil},
		{"not json", []byte("{{{"), ErrUnexpectedDataValue, nil},
		{"backpressure", mut(func(*Request) {}), ErrSystemFailure, ingress.ErrBackpressure},
		{"forbidden", mut(func(*Request) {}), ErrCallBarred, ingress.ErrForbidden},
		{"malformed", mut(func(*Request) {}), ErrUnexpectedDataValue, ingress.ErrMalformed},
		{"other", mut(func(*Request) {}), ErrSystemFailure, errors.New("db down")},
	}
	for _, tc := range cases {
		sink.setErr(tc.sinkErr)
		r := call(t, c, tc.payload)
		if r.Result != "error" || r.ErrorCode != tc.want || r.Error == "" {
			t.Errorf("%s: got %+v want code %d", tc.name, r, tc.want)
		}
	}
}

func TestPeerAllowlistFailsClosed(t *testing.T) {
	_, c, srv := setup(t) // no peers
	if _, err := ReadFrame(c); err == nil {
		t.Fatal("connection from unlisted peer was served")
	}
	if srv.cfg.Drops.Count(ingress.ProtoMAP, "peer_not_allowed") == 0 {
		t.Fatal("no drop telemetry")
	}
}

func TestOversizedFrameClosed(t *testing.T) {
	_, c, srv := setup(t, "127.0.0.1")
	c.Write([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	if _, err := ReadFrame(c); err == nil {
		t.Fatal("expected close")
	}
	time.Sleep(50 * time.Millisecond)
	if srv.cfg.Drops.Count(ingress.ProtoMAP, "bad_frame") == 0 {
		t.Fatal("no drop telemetry")
	}
}

func FuzzProcess(f *testing.F) {
	srv, _ := NewServer(Config{Sink: &capture{}, Sponsor: "stp"})
	f.Add([]byte(`{"version":3,"sm_rp_da":"91","sm_rp_ui":"01"}`))
	f.Fuzz(func(t *testing.T, b []byte) { srv.process(b) })
}
