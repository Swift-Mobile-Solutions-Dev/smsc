package e2e

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress/httpout"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress/mapout"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress/smpp"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress/webhook"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/pkg/sms"
)

func (f *fakeMAP) setSRIErr(err error) {
	f.mu.Lock()
	f.sriErr = err
	f.mu.Unlock()
}

func (f *fakeMAP) lastReports() []mapout.Outcome {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]mapout.Outcome(nil), f.reports...)
}

// TestOfflineSIMStoreAndForwardAlertServiceCentre covers an unreachable SIM:
// AbsentSubscriberSM keeps the message queued (the backoff is an hour, so only
// the wake can redeliver it) and AlertServiceCentre completes the DLR.
func TestOfflineSIMStoreAndForwardAlertServiceCentre(t *testing.T) {
	hlr := &fakeMAP{sriErr: &mapout.Error{Code: mapout.ErrAbsentSubscriberSM}}
	peers := map[string]egress.Sender{"map-p2p": &mapout.Sender{Client: hlr, ServiceCentre: "19995550100"}}
	s := newStack(t, route(t, "447700900", "map-p2p"), peers, "", time.Hour, nil)

	tp := moSubmit(t, "447700900123", 0, 0, false, []byte("wake"))
	err := s.Sink.Accept(context.Background(), &ingress.Message{
		Protocol: ingress.ProtoHTTP, Sponsor: "api", Originator: "15550100", Destination: "447700900123",
		IMSI: "001010000000002", TPDU: tp,
	})
	if err != nil {
		t.Fatal(err)
	}
	id := s.first()

	waitFor(t, "absent-subscriber attempt", func() bool {
		m, err := s.Q.Store().Get(context.Background(), id)
		return err == nil && m.State == queue.StateQueued && m.Attempts == 1 && len(hlr.lastReports()) == 1
	})
	if r := hlr.lastReports(); r[0] != mapout.AbsentSubscriber {
		t.Fatalf("reported %v, want AbsentSubscriber", r)
	}
	m, _ := s.Q.Store().Get(context.Background(), id)
	if !m.NextAttempt.After(time.Now().Add(30 * time.Minute)) {
		t.Fatalf("message not backed off: next=%v", m.NextAttempt)
	}
	time.Sleep(100 * time.Millisecond) // no spontaneous retry while backed off
	if s.state(id) != queue.StateQueued {
		t.Fatalf("state %s before alert", s.state(id))
	}

	hlr.setSRIErr(nil) // the SIM is back on the network
	n, err := mapout.HandleAlertServiceCentre(context.Background(), s.Q, "447700900123", "")
	if err != nil || n != 1 {
		t.Fatalf("alert woke %d messages, err=%v", n, err)
	}
	s.waitState(id, queue.StateDelivered)
	if got := strings.Join(hlr.opList(), ","); !strings.HasSuffix(got, "SRI-for-SM,MT-ForwardSM") {
		t.Fatalf("MAP ops %s", got)
	}
}

// otaPayload is a TS 23.048 style command packet: UDH (CPI 0x70) + body.
var otaPayload = []byte{0x02, 0x70, 0x00, 0x15, 0x06, 0x0A, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF}

func postWebhook(t *testing.T, url, token string, body any) *http.Response {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func checkOTA(t *testing.T, d *egress.Delivery, destTON, destNPI byte) {
	t.Helper()
	if d.PID != 0x7F || d.DCS != 0xF6 || !d.UDHI || d.ESMClass&0x40 == 0 || !d.OTA {
		t.Fatalf("PID/DCS/UDHI/OTA not preserved: %+v", d)
	}
	if d.DestTON != destTON || d.DestNPI != destNPI {
		t.Fatalf("destination TON/NPI %d/%d, want %d/%d", d.DestTON, d.DestNPI, destTON, destNPI)
	}
	if !bytes.Equal(d.Payload, otaPayload) {
		t.Fatalf("payload %x, want %x", d.Payload, otaPayload)
	}
	dl, err := sms.UnmarshalDeliver(d.TPDU)
	if err != nil || dl.PID != 0x7F || dl.DCS != 0xF6 || !dl.UDHI || !bytes.Equal(dl.UD, otaPayload) || int(dl.UDL) != len(otaPayload) {
		t.Fatalf("egress TPDU %x err=%v", d.TPDU, err)
	}
}

func TestBinaryOTAViaHTTPSWebhook(t *testing.T) {
	peer := &recorder{tag: "smpp"}
	s := newStack(t, route(t, "1555", "smpp-term"), map[string]egress.Sender{"smpp-term": peer}, "", time.Hour, nil)
	h, err := webhook.New(webhook.Config{Sink: s.Sink, Clients: []webhook.Client{{Sponsor: "api", BearerHash: webhook.HashToken("tok")}}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	dcs, npi := uint8(0xF6), uint8(1)
	resp := postWebhook(t, srv.URL, "tok", webhook.Submission{
		From: "+15550100", To: "15550123", ToTON: 2, ToNPI: &npi, PID: 0x7F, DCS: &dcs, UDHI: true,
		BinaryBase64: base64.StdEncoding.EncodeToString(otaPayload),
	})
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("webhook: %d %s", resp.StatusCode, b)
	}
	checkOTA(t, peer.waitN(t, 1)[0], 2, 1)
	s.waitState(s.first(), queue.StateDelivered)
}

func TestBinaryOTAViaSMPP(t *testing.T) {
	peer := &recorder{tag: "smpp"}
	s := newStack(t, route(t, "1555", "smpp-term"), map[string]egress.Sender{"smpp-term": peer}, "", time.Hour, nil)
	srv, err := smpp.NewServer(smpp.Config{
		Sink: s.Sink,
		Accounts: func(id string) (smpp.Account, bool) {
			return smpp.Account{Password: "pw", Sponsor: "open", Peers: loopback}, id == "esme1"
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := smpp.Dial(ctx, ln.Addr().String(), nil, smpp.BindTransceiver, smpp.Bind{SystemID: "esme1", Password: "pw", InterfaceVersion: 0x34})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.Submit(ctx, &smpp.SM{
		SrcTON: 1, SrcNPI: 1, SrcAddr: "15550100", DstTON: 2, DstNPI: 1, DstAddr: "15550123",
		ESMClass: 0x40, ProtocolID: 0x7F, DataCoding: 0xF6, ShortMessage: otaPayload,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkOTA(t, peer.waitN(t, 1)[0], 2, 1)
}

// appEndpoint is a signed-webhook application core that records deliveries.
type appEndpoint struct {
	mu     sync.Mutex
	bodies []httpout.Body
	badSig int
}

func (a *appEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	m := hmac.New(sha256.New, []byte("app-secret"))
	m.Write(b)
	a.mu.Lock()
	defer a.mu.Unlock()
	if r.Header.Get(httpout.SignatureHeader) != "sha256="+hex.EncodeToString(m.Sum(nil)) {
		a.badSig++
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var body httpout.Body
	_ = json.Unmarshal(b, &body)
	a.bodies = append(a.bodies, body)
	w.WriteHeader(http.StatusNoContent)
}

func (a *appEndpoint) got() []httpout.Body {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]httpout.Body(nil), a.bodies...)
}

// TestBinaryOTAMTFork delivers an OTA SMS to the SIM and forks a copy to the app.
func TestBinaryOTAMTFork(t *testing.T) {
	app := &appEndpoint{}
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)
	appSender, err := httpout.New(httpout.Config{URL: srv.URL, Secret: []byte("app-secret"), AllowInsecure: true})
	if err != nil {
		t.Fatal(err)
	}
	hlr := &fakeMAP{}
	peers := map[string]egress.Sender{"map-p2p": &mapout.Sender{Client: hlr, ServiceCentre: "19995550100"}}
	s := newStack(t, route(t, "447700900", "map-p2p"), peers, egress.ModeBoth, time.Hour, appSender)

	tp := moSubmit(t, "447700900123", 0x7F, 0xF6, true, otaPayload)
	err = s.Sink.Accept(context.Background(), &ingress.Message{
		Protocol: ingress.ProtoHTTP, Sponsor: "api", Originator: "15550100", Destination: "447700900123", TPDU: tp,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.waitState(s.first(), queue.StateDelivered)

	dl, err := sms.UnmarshalDeliver(hlr.mtTPDU)
	if err != nil || dl.PID != 0x7F || dl.DCS != 0xF6 || !dl.UDHI || !bytes.Equal(dl.UD, otaPayload) {
		t.Fatalf("SIM TPDU %x err=%v", hlr.mtTPDU, err)
	}
	waitFor(t, "app fork", func() bool { return len(app.got()) == 1 })
	b := app.got()[0]
	pl, _ := base64.StdEncoding.DecodeString(b.PayloadB64)
	if !b.ForkedCopy || !b.OTA || b.PID != 0x7F || b.DCS != 0xF6 || !b.UDHI || !bytes.Equal(pl, otaPayload) {
		t.Fatalf("app copy %+v", b)
	}
	if app.badSig != 0 {
		t.Fatalf("%d app requests failed signature verification", app.badSig)
	}
}
