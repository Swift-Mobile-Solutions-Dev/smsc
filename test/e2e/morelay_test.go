package e2e

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress/httpout"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress/mapout"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress/mapin"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/pkg/sms"
)

// fakeRelayMAP stands in for ss7-stp's outbound MO-ForwardSM bridge.
type fakeRelayMAP struct {
	mu             sync.Mutex
	sc, orig, imsi string
	tpdu           []byte
	calls          int
}

func (f *fakeRelayMAP) MOForwardSM(_ context.Context, sc, orig, imsi string, tpdu []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.sc, f.orig, f.imsi, f.tpdu = sc, orig, imsi, append([]byte(nil), tpdu...)
	return nil
}

// TestMOMAPZeroGTHairpin: inbound MAP MO-ForwardSM is forked to the HTTPS app
// webhook and relayed to the sponsor SMSC over outbound MO-ForwardSM, with no
// SRI-for-SM or MT-ForwardSM.
func TestMOMAPZeroGTHairpin(t *testing.T) {
	app := &appEndpoint{}
	srvApp := httptest.NewServer(app)
	t.Cleanup(srvApp.Close)
	appSender, err := httpout.New(httpout.Config{URL: srvApp.URL, Secret: []byte("app-secret"), AllowInsecure: true})
	if err != nil {
		t.Fatal(err)
	}
	hlr := &fakeMAP{} // must stay untouched: no SRI-for-SM / MT-ForwardSM
	relay := &fakeRelayMAP{}
	peers := map[string]egress.Sender{"sponsor-smsc": &mapout.MORelaySender{Client: relay, ServiceCentre: "15550199"}}
	build := func(s *stack, m *queue.Message) (*egress.Delivery, error) {
		sub, err := sms.UnmarshalSubmit(m.TPDU)
		if err != nil {
			return nil, err
		}
		return &egress.Delivery{
			ID: m.ID, Sponsor: s.sponsor(m.ID), Ingress: ingress.ProtoMAP, Originator: m.Originator,
			OrigTON: sms.TONInternat, OrigNPI: sms.NPIISDN, Destination: m.MSISDN, IMSI: m.IMSI,
			TPDU: m.TPDU, PID: sub.PID, DCS: sub.DCS, UDHI: sub.UDHI, Payload: sub.UD,
			Mode: egress.ModeBoth, MORelay: true,
		}, nil
	}
	s := newStackBuild(t, route(t, "1555", "sponsor-smsc"), peers, egress.ModeBoth, time.Hour, appSender, build)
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
		InvokeID: 9, Version: 3, SMRPDA: hex.EncodeToString(addrString("15550199")),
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
	if _, err := mapin.ReadFrame(c); err != nil {
		t.Fatal(err)
	}
	s.waitState(s.first(), queue.StateDelivered)

	relay.mu.Lock()
	if relay.calls != 1 || relay.sc != "15550199" || relay.orig != "15550142" || relay.imsi != "001010000000001" || !bytes.Equal(relay.tpdu, tp) {
		t.Fatalf("relay calls=%d sc=%q orig=%q imsi=%q tpdu=%x want %x", relay.calls, relay.sc, relay.orig, relay.imsi, relay.tpdu, tp)
	}
	relay.mu.Unlock()
	if ops := hlr.opList(); len(ops) != 0 {
		t.Fatalf("SRI-for-SM / MT-ForwardSM invoked: %v", ops)
	}
	waitFor(t, "app copy", func() bool { return len(app.got()) == 1 })
	b := app.got()[0]
	got, _ := base64.StdEncoding.DecodeString(b.TPDUBase64)
	if !b.ForkedCopy || b.From != "15550142" || !bytes.Equal(got, tp) || b.DCS != 0xF6 || !b.UDHI {
		t.Fatalf("app copy %+v", b)
	}
}
