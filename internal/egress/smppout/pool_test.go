package smppout

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress/smpp"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/policy"
)

// fakeSMSC accepts binds and records submit_sm bodies. submitStatus is the
// command_status for submit_sm_resp.
type fakeSMSC struct {
	ln           net.Listener
	submitStatus atomic.Uint32
	binds        atomic.Int32
	enquires     atomic.Int32
	mu           sync.Mutex
	subs         [][]byte
	conns        []net.Conn
}

func newFake(t *testing.T) *fakeSMSC {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMSC{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.conns = append(f.conns, c)
			f.mu.Unlock()
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeSMSC) dropAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.conns {
		c.Close()
	}
	f.conns = nil
}

func (f *fakeSMSC) serve(c net.Conn) {
	defer c.Close()
	for {
		p, err := smpp.ReadPDU(c)
		if err != nil {
			return
		}
		resp := &smpp.PDU{Command: p.Command | 0x80000000, Sequence: p.Sequence}
		switch p.Command {
		case smpp.CmdBindTransceive, smpp.CmdBindTransmit:
			f.binds.Add(1)
			resp.Body = append([]byte("fake"), 0)
		case smpp.CmdEnquireLink:
			f.enquires.Add(1)
		case smpp.CmdSubmitSM:
			f.mu.Lock()
			f.subs = append(f.subs, p.Body)
			n := len(f.subs)
			f.mu.Unlock()
			resp.Status = f.submitStatus.Load()
			resp.Body = append([]byte("msg"+string(rune('0'+n))), 0)
		}
		if _, err := c.Write(resp.Marshal()); err != nil {
			return
		}
	}
}

// deliver pushes a deliver_sm (receipt) down every open connection.
func (f *fakeSMSC) deliver(body []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.conns {
		_, _ = c.Write((&smpp.PDU{Command: smpp.CmdDeliverSM, Sequence: 99, Body: body}).Marshal())
	}
}

func cstr(s string) []byte { return append([]byte(s), 0) }

// receiptBody builds a deliver_sm body with esm_class 0x04 and short_message text.
func receiptBody(text string) []byte {
	b := cstr("")
	b = append(b, 1, 1)
	b = append(b, cstr("447700900123")...)
	b = append(b, 1, 1)
	b = append(b, cstr("15550100")...)
	b = append(b, 0x04, 0, 0)
	b = append(b, cstr("")...)
	b = append(b, cstr("")...)
	b = append(b, 0, 0, 0, 0, byte(len(text)))
	return append(b, text...)
}

func sponsors() func(string) (policy.Sponsor, bool) {
	m := map[string]policy.Sponsor{
		"any":      {Name: "any", CLIPolicy: policy.AnyCLI},
		"strict":   {Name: "strict", CLIPolicy: policy.SponsorDIDsOnly, DIDs: []string{"+15550101", "15550102"}},
		"rewriter": {Name: "rewriter", CLIPolicy: policy.SponsorDIDsOnly, DIDs: []string{"15550101"}, OnCLIMismatch: policy.MismatchRewrite, FallbackDID: "+15550101"},
	}
	return func(n string) (policy.Sponsor, bool) { s, ok := m[n]; return s, ok }
}

func newPool(t *testing.T, f *fakeSMSC, mod func(*Config)) *Pool {
	t.Helper()
	cfg := Config{Addr: f.ln.Addr().String(), Bind: smpp.Bind{SystemID: "esme"}, Sponsor: sponsors(),
		ReconnectMin: 10 * time.Millisecond, ReconnectMax: 20 * time.Millisecond, EnquireInterval: 20 * time.Millisecond}
	if mod != nil {
		mod(&cfg)
	}
	p, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	waitFor(t, func() bool { return p.Ready() > 0 })
	return p
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timeout waiting for condition")
}

func delivery(sponsor, orig string) *egress.Delivery {
	return &egress.Delivery{ID: "d1", Sponsor: sponsor, Originator: orig, OrigTON: 1, OrigNPI: 1,
		Destination: "447700900123", DestTON: 1, DestNPI: 1, ESMClass: 0x00, PID: 0x7F, DCS: 0xF6,
		UDHI: true, Payload: []byte{0x02, 0x70, 0x00, 0xAA}}
}

func parse(t *testing.T, body []byte) (src string, ton, npi, esm, pid, dcs byte) {
	t.Helper()
	i := 1 // service_type ""
	ton, npi = body[i], body[i+1]
	i += 2
	end := i
	for body[end] != 0 {
		end++
	}
	src = string(body[i:end])
	i = end + 1 + 2 // skip dst ton/npi
	for body[i] != 0 {
		i++
	}
	i++ // esm_class, protocol_id, priority, 2 empty time cstrs, 3 flag octets, dcs
	return src, ton, npi, body[i], body[i+1], body[i+7]
}

func TestAnyCLIPassThroughAndOTAFields(t *testing.T) {
	f := newFake(t)
	p := newPool(t, f, nil)
	res, err := p.Send(context.Background(), delivery("any", "+15550999"))
	if err != nil || res.RemoteID == "" {
		t.Fatal(res, err)
	}
	f.mu.Lock()
	body := f.subs[0]
	f.mu.Unlock()
	src, ton, npi, esm, pid, dcs := parse(t, body)
	if src != "+15550999" || ton != 1 || npi != 1 || esm != 0x40 || pid != 0x7F || dcs != 0xF6 {
		t.Fatalf("src=%q ton=%d npi=%d esm=%#x pid=%#x dcs=%#x", src, ton, npi, esm, pid, dcs)
	}
}

func TestSponsorDIDsPassRewriteReject(t *testing.T) {
	f := newFake(t)
	p := newPool(t, f, nil)
	ctx := context.Background()

	if _, err := p.Send(ctx, delivery("strict", "15550102")); err != nil {
		t.Fatalf("pass: %v", err)
	}
	if _, err := p.Send(ctx, delivery("strict", "15550999")); !egress.IsPermanent(err) {
		t.Fatalf("reject: %v", err)
	}
	f.mu.Lock()
	n := len(f.subs)
	f.mu.Unlock()
	if n != 1 {
		t.Fatalf("rejected message must not reach the wire, subs=%d", n)
	}
	if _, err := p.Send(ctx, delivery("rewriter", "15550999")); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	f.mu.Lock()
	src, _, _, _, _, _ := parse(t, f.subs[1])
	f.mu.Unlock()
	if src != "15550101" {
		t.Fatalf("rewritten to %q", src)
	}
	if _, err := p.Send(ctx, delivery("nobody", "15550101")); !egress.IsPermanent(err) {
		t.Fatalf("unknown sponsor must fail closed: %v", err)
	}
}

func TestStatusClassification(t *testing.T) {
	f := newFake(t)
	p := newPool(t, f, nil)
	for status, perm := range map[uint32]bool{smpp.StatusInvDstAdr: true, smpp.StatusThrottled: false, smpp.StatusSysErr: false} {
		f.submitStatus.Store(status)
		_, err := p.Send(context.Background(), delivery("any", "15550100"))
		if err == nil || egress.IsPermanent(err) != perm {
			t.Errorf("status %#x: err=%v", status, err)
		}
	}
}

func TestReconnectAndKeepalive(t *testing.T) {
	f := newFake(t)
	p := newPool(t, f, nil)
	waitFor(t, func() bool { return f.enquires.Load() >= 2 })
	f.dropAll()
	waitFor(t, func() bool { return f.binds.Load() >= 2 && p.Ready() > 0 })
	if _, err := p.Send(context.Background(), delivery("any", "15550100")); err != nil {
		t.Fatal(err)
	}
}

func TestNoSessionIsTransient(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	p, err := New(context.Background(), Config{Addr: addr, Sponsor: sponsors(), ReconnectMin: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, err := p.Send(context.Background(), delivery("any", "1")); err == nil || egress.IsPermanent(err) {
		t.Fatalf("err=%v", err)
	}
}

func TestDLRCorrelation(t *testing.T) {
	f := newFake(t)
	got := make(chan DLR, 4)
	p := newPool(t, f, func(c *Config) {
		c.OnDLR = func(d DLR) { got <- d }
		c.ReceiptGrace = 20 * time.Millisecond
	})
	res, err := p.Send(context.Background(), delivery("any", "15550100"))
	if err != nil {
		t.Fatal(err)
	}
	f.deliver(receiptBody("id:" + res.RemoteID + " sub:001 dlvrd:001 submit date:2601011200 done date:2601011201 stat:DELIVRD err:000 text:hi"))
	select {
	case d := <-got:
		if d.DeliveryID != "d1" || !d.Delivered() || !d.Final() {
			t.Fatalf("%+v", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no DLR")
	}
	// Correlation entry is consumed by the final receipt.
	f.deliver(receiptBody("id:" + res.RemoteID + " stat:DELIVRD"))
	if d := <-got; d.DeliveryID != "" {
		t.Fatalf("stale correlation %+v", d)
	}
}

func TestParseReceiptMalformed(t *testing.T) {
	for _, in := range []string{"", "garbage", "id:", "stat:", "xid:1 stat:"} {
		ParseReceipt([]byte(in)) // must not panic
	}
	if id, st := ParseReceipt([]byte("id:abc stat:UNDELIV err:001")); id != "abc" || st != "UNDELIV" {
		t.Fatal(id, st)
	}
}

func TestWindowLimitsInFlight(t *testing.T) {
	f := newFake(t)
	p := newPool(t, f, func(c *Config) { c.Window = 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := p.Send(ctx, delivery("any", "15550100")); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}
