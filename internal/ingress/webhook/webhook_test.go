package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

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

func (c *capture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.msg)
}

func newHandler(t *testing.T, mod func(*Config)) (*Handler, *capture) {
	t.Helper()
	sink := &capture{}
	cfg := Config{Sink: sink, Clients: []Client{
		{Sponsor: "acme", BearerHash: HashToken("tok-123")},
		{Sponsor: "hmacco", HMACSecret: []byte("shared")},
		{Sponsor: "certco", CertCN: "certco"},
	}}
	if mod != nil {
		mod(&cfg)
	}
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h, sink
}

func post(h http.Handler, body string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/sms", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

var bearer = map[string]string{"Authorization": "Bearer tok-123"}

func TestTextSubmit(t *testing.T) {
	h, sink := newHandler(t, nil)
	w := post(h, `{"from":"+15550100","to":"+15550101","text":"hi","status_report":true}`, bearer)
	if w.Code != 202 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	m := sink.msg[0]
	s, err := sms.UnmarshalSubmit(m.TPDU)
	if err != nil || !s.SRR || s.DA.Digits != "15550101" || s.DA.TON != 1 || m.Sponsor != "acme" || m.Protocol != "http" {
		t.Fatalf("bad %+v %+v %v", m, s, err)
	}
}

func TestBinaryOTAAndRawTPDU(t *testing.T) {
	h, sink := newHandler(t, nil)
	ud := []byte{0x02, 0x70, 0x00, 0xC0, 0xFF}
	body, _ := json.Marshal(map[string]any{
		"from": "15550100", "to": "15550101", "binary_base64": base64.StdEncoding.EncodeToString(ud),
		"pid": 0x7F, "dcs": 0xF6, "udhi": true, "to_ton": 1, "to_npi": 1,
	})
	if w := post(h, string(body), bearer); w.Code != 202 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	s, _ := sms.UnmarshalSubmit(sink.msg[0].TPDU)
	if !s.UDHI || s.PID != 0x7F || s.DCS != 0xF6 || !bytes.Equal(s.UD, ud) {
		t.Fatalf("metadata lost %+v", s)
	}
	raw := sink.msg[0].TPDU
	body, _ = json.Marshal(map[string]any{"from": "15550100", "tpdu_base64": base64.StdEncoding.EncodeToString(raw)})
	if w := post(h, string(body), bearer); w.Code != 202 || !bytes.Equal(sink.msg[1].TPDU, raw) {
		t.Fatalf("raw TPDU path: %d %s", w.Code, w.Body)
	}
}

func TestAuthMethods(t *testing.T) {
	h, sink := newHandler(t, nil)
	body := `{"from":"15550100","to":"15550101","text":"x"}`
	mac := hmac.New(sha256.New, []byte("shared"))
	mac.Write([]byte(body))
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	for name, tc := range map[string]struct {
		hdr  map[string]string
		want int
	}{
		"none":         {nil, 401},
		"bad bearer":   {map[string]string{"Authorization": "Bearer nope"}, 401},
		"empty":        {map[string]string{"Authorization": "Bearer "}, 401},
		"hmac":         {map[string]string{"X-Sponsor": "hmacco", "X-Signature": sig}, 202},
		"hmac wrong":   {map[string]string{"X-Sponsor": "hmacco", "X-Signature": "sha256=" + strings.Repeat("0", 64)}, 401},
		"hmac sponsor": {map[string]string{"X-Sponsor": "acme", "X-Signature": sig}, 401},
		"hmac nohex":   {map[string]string{"X-Sponsor": "hmacco", "X-Signature": "sha256=zz"}, 401},
	} {
		if w := post(h, body, tc.hdr); w.Code != tc.want {
			t.Errorf("%s: got %d want %d", name, w.Code, tc.want)
		}
	}
	if sink.count() != 1 {
		t.Fatalf("accepted %d", sink.count())
	}
}

func TestMutualTLS(t *testing.T) {
	pair := tlstest.New(t, "certco")
	h, sink := newHandler(t, nil)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = pair.Server
	srv.StartTLS()
	defer srv.Close()
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: pair.Client}}
	resp, err := cl.Post(srv.URL, "application/json", strings.NewReader(`{"from":"1","to":"15550101","text":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 202 || sink.msg[0].Sponsor != "certco" {
		t.Fatalf("status %d", resp.StatusCode)
	}
	noCert := pair.Client.Clone()
	noCert.Certificates = nil
	cl2 := &http.Client{Transport: &http.Transport{TLSClientConfig: noCert}}
	if r, err := cl2.Post(srv.URL, "application/json", strings.NewReader("{}")); err == nil {
		r.Body.Close()
		// TLS 1.3 may surface the handshake failure on first read instead.
		t.Fatalf("client without certificate was served: %d", r.StatusCode)
	}
	_ = tls.VersionTLS12
}

func TestIdempotency(t *testing.T) {
	h, sink := newHandler(t, nil)
	body := `{"from":"15550100","to":"15550101","text":"x"}`
	w1 := post(h, body, map[string]string{"Authorization": "Bearer tok-123", "Idempotency-Key": "k1"})
	w2 := post(h, body, map[string]string{"Authorization": "Bearer tok-123", "Idempotency-Key": "k1"})
	var r1, r2 result
	json.Unmarshal(w1.Body.Bytes(), &r1)
	json.Unmarshal(w2.Body.Bytes(), &r2)
	if w1.Code != 202 || w2.Code != 200 || !r2.Duplicate || r1.MessageID != r2.MessageID || sink.count() != 1 {
		t.Fatalf("%d %d %+v %+v n=%d", w1.Code, w2.Code, r1, r2, sink.count())
	}
	// Body field works too; different key is a new message.
	post(h, `{"from":"1","to":"15550101","text":"x","idempotency_key":"k2"}`, bearer)
	post(h, `{"from":"1","to":"15550101","text":"x","idempotency_key":"k2"}`, bearer)
	if sink.count() != 2 {
		t.Fatalf("count %d", sink.count())
	}
	// Failed submissions release the key so the retry can succeed.
	sink.setErr(ingress.ErrBackpressure)
	if w := post(h, `{"from":"1","to":"15550101","text":"x","idempotency_key":"k3"}`, bearer); w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("backpressure: %d", w.Code)
	}
	sink.setErr(nil)
	if w := post(h, `{"from":"1","to":"15550101","text":"x","idempotency_key":"k3"}`, bearer); w.Code != 202 {
		t.Fatalf("retry: %d", w.Code)
	}
}

func TestRejectionsAndSinkErrors(t *testing.T) {
	h, sink := newHandler(t, nil)
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"not json":      {"{{", 400},
		"unknown":       {`{"from":"1","to":"15550101","text":"x","bogus":1}`, 400},
		"trailing":      {`{"from":"1","to":"15550101","text":"x"} {}`, 400},
		"no from":       {`{"to":"15550101","text":"x"}`, 400},
		"two modes":     {`{"from":"1","to":"15550101","text":"x","binary_base64":"AA=="}`, 400},
		"none":          {`{"from":"1","to":"15550101"}`, 400},
		"bad b64":       {`{"from":"1","to":"15550101","binary_base64":"@@"}`, 400},
		"bad tpdu":      {`{"from":"1","tpdu_base64":"AAAA"}`, 400},
		"bad to":        {`{"from":"1","to":"abc","text":"x"}`, 400},
		"dcs mismatch":  {`{"from":"1","to":"15550101","text":"x","dcs":8}`, 400},
		"long binary":   {`{"from":"1","to":"15550101","binary_base64":"` + base64.StdEncoding.EncodeToString(make([]byte, 200)) + `"}`, 400},
		"http callback": {`{"from":"1","to":"15550101","text":"x","dlr_callback_url":"http://198.51.100.7/cb"}`, 400},
		"private cb":    {`{"from":"1","to":"15550101","text":"x","dlr_callback_url":"https://10.0.0.1/cb"}`, 400},
		"good cb":       {`{"from":"1","to":"15550101","text":"x","dlr_callback_url":"https://198.51.100.7/cb"}`, 202},
	} {
		if w := post(h, tc.body, bearer); w.Code != tc.want {
			t.Errorf("%s: got %d (%s) want %d", name, w.Code, w.Body, tc.want)
		}
	}
	if got := sink.msg[len(sink.msg)-1].DLRCallbackURL; got != "https://198.51.100.7/cb" {
		t.Errorf("callback not preserved: %q", got)
	}
	for err, want := range map[error]int{
		ingress.ErrOverloaded: 429, ingress.ErrDraining: 503,
		ingress.ErrRateLimited: 429, ingress.ErrForbidden: 403, ingress.ErrMalformed: 400, errors.New("x"): 503,
	} {
		sink.setErr(err)
		if w := post(h, `{"from":"1","to":"15550101","text":"x"}`, bearer); w.Code != want {
			t.Errorf("%v: got %d want %d", err, w.Code, want)
		}
	}
	r := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 405 {
		t.Errorf("GET: %d", w.Code)
	}
	if w := post(h, `{}`, map[string]string{"Authorization": "Bearer tok-123", "Content-Type": "text/plain"}); w.Code != 415 {
		t.Errorf("content type: %d", w.Code)
	}
	if w := post(h, strings.Repeat("x", maxBody+1), bearer); w.Code != 413 {
		t.Errorf("oversize: %d", w.Code)
	}
	if h.cfg.Drops.Total(ingress.ProtoHTTP) == 0 {
		t.Error("no drop telemetry")
	}
}

func FuzzBody(f *testing.F) {
	h, _ := New(Config{Sink: ingress.SinkFunc(func(context.Context, *ingress.Message) error { return nil }),
		Clients: []Client{{Sponsor: "a", BearerHash: HashToken("t")}}})
	f.Add(`{"from":"1","to":"2","text":"x"}`)
	f.Fuzz(func(t *testing.T, s string) { post(h, s, map[string]string{"Authorization": "Bearer t"}) })
}
