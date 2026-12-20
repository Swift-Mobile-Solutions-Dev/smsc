package sim

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/auth"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/telemetry"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/policy"
)

const cfgYAML = `
peers:
  - {name: peer-a, address: "192.0.2.10:2775"}
  - {name: peer-b, address: "198.51.100.20:2775"}
routes:
  gt:
    - {match: "1555", peer: peer-a, name: us-generic}
    - {match: "+1555010", peer: peer-b, name: us-test-block}
    - {match: "44770090", peer: peer-a, name: uk-test}
allowlist:
  cidrs: ["192.0.2.0/24"]
`

const polYAML = `
sponsors:
  - {name: open, ingress: smpp, cli_policy: any_cli}
  - {name: strict, ingress: sip, cli_policy: sponsor_dids_only, dids: ["+15550100", "447700900001"]}
egress:
  - {peer: peer-a, protocol: smpp}
  - {peer: peer-b, protocol: sip}
`

func stores(t *testing.T) (*config.Store[*config.Config], *config.Store[*policy.Policy]) {
	t.Helper()
	c, err := config.Parse([]byte(cfgYAML))
	if err != nil {
		t.Fatal(err)
	}
	cs := config.NewStore[*config.Config]()
	if _, err := cs.Update(c, []byte(cfgYAML)); err != nil {
		t.Fatal(err)
	}
	p, err := policy.Parse([]byte(polYAML))
	if err != nil {
		t.Fatal(err)
	}
	ps := config.NewStore[*policy.Policy]()
	if _, err := ps.Update(p, []byte(polYAML)); err != nil {
		t.Fatal(err)
	}
	return cs, ps
}

func TestSimulate(t *testing.T) {
	cs, ps := stores(t)
	reg := prometheus.NewRegistry()
	m, err := telemetry.New(reg, "smsc_test")
	if err != nil {
		t.Fatal(err)
	}
	s := New(cs, ps, m)
	cases := []struct {
		name    string
		req     Request
		allowed bool
		peer    string
		proto   string
		reason  string
	}{
		{"longest prefix wins", Request{"+15550100", "+15550100", "strict", "sip"}, true, "peer-b", "sip", ""},
		{"shorter prefix", Request{"+15559999", "anything", "open", ""}, true, "peer-a", "smpp", ""},
		{"uk route", Request{"447700900123", "447700900001", "strict", ""}, true, "peer-a", "smpp", ""},
		{"cli denied", Request{"+15550100", "+15550177", "strict", ""}, false, "peer-b", "sip", "CLI"},
		{"no route", Request{"+33123456789", "x", "open", ""}, false, "", "", "no route"},
		{"unknown sponsor fails closed", Request{"+15550100", "x", "ghost", ""}, false, "", "", "unknown sponsor"},
		{"ingress mismatch", Request{"+15550100", "x", "open", "sip"}, false, "", "", "ingress"},
		{"bad destination", Request{"abc", "x", "open", ""}, false, "", "", "E.164"},
		{"empty destination", Request{"", "x", "open", ""}, false, "", "", "E.164"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := s.Simulate(c.req)
			if r.Allowed != c.allowed || r.EgressPeer != c.peer || r.EgressProto != c.proto {
				t.Fatalf("got %+v", r)
			}
			if c.reason != "" && !strings.Contains(r.Reason, c.reason) {
				t.Fatalf("reason %q lacks %q", r.Reason, c.reason)
			}
		})
	}
	r := s.Simulate(Request{"+15550100", "+15550100", "strict", ""})
	if len(r.Candidates) != 2 || !r.Candidates[1].Selected || r.Candidates[0].Selected || r.ConfigVersion != 1 {
		t.Fatalf("trace wrong: %+v", r)
	}
}

func TestSimulateFailsClosedWithoutConfig(t *testing.T) {
	s := New(config.NewStore[*config.Config](), config.NewStore[*policy.Policy](), nil)
	if r := s.Simulate(Request{Destination: "+15550100", Sponsor: "open"}); r.Allowed {
		t.Fatal("must deny without configuration")
	}
}

func TestHotReloadRebuildsTable(t *testing.T) {
	cs, ps := stores(t)
	s := New(cs, ps, nil)
	req := Request{"+15550100", "x", "open", ""}
	if r := s.Simulate(req); r.EgressPeer != "peer-b" {
		t.Fatalf("before reload: %+v", r)
	}
	next := strings.Replace(cfgYAML, `{match: "+1555010", peer: peer-b, name: us-test-block}`,
		`{match: "+1555010", peer: peer-a, name: us-test-block}`, 1)
	c, err := config.Parse([]byte(next))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Update(c, []byte(next)); err != nil {
		t.Fatal(err)
	}
	r := s.Simulate(req)
	if r.EgressPeer != "peer-a" || r.ConfigVersion != 2 {
		t.Fatalf("after reload: %+v", r)
	}
	// An invalid update is rejected and the last-known-good table keeps serving.
	bad := &config.Config{Routes: config.Routes{GT: []config.Route{{Match: "1", Peer: "missing"}}}}
	if _, err := cs.Update(bad, []byte("bad")); err == nil {
		t.Fatal("invalid config must be rejected")
	}
	if r := s.Simulate(req); r.EgressPeer != "peer-a" || r.ConfigVersion != 2 {
		t.Fatalf("last-known-good lost: %+v", r)
	}
}

func TestConcurrentSimulateAndReload(t *testing.T) {
	cs, ps := stores(t)
	s := New(cs, ps, nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			c, _ := config.Parse([]byte(cfgYAML))
			_, _ = cs.Update(c, []byte(cfgYAML))
		}
	}()
	for i := 0; i < 500; i++ {
		s.Simulate(Request{"+15550100", "x", "open", ""})
	}
	<-done
}

func TestHandler(t *testing.T) {
	cs, ps := stores(t)
	h := New(cs, ps, nil).Handler(auth.Disabled{})
	do := func(method, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/sms/simulate", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Authorization", "Bearer x") // exempts the CSRF check like an API client
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := do(http.MethodPost, `{"destination":"+15550100","originator":"+15550100","sponsor":"strict"}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"egress_peer":"peer-b"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := do(http.MethodPost, `{"destination":`); w.Code != 400 {
		t.Fatalf("bad json: %d", w.Code)
	}
	if w := do(http.MethodPost, `{"nope":1}`); w.Code != 400 {
		t.Fatalf("unknown field: %d", w.Code)
	}
	if w := do(http.MethodGet, ``); w.Code != 405 {
		t.Fatalf("method: %d", w.Code)
	}
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{}"))
	r.RemoteAddr = "203.0.113.5:1"
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r)
	if w2.Code != 401 && w2.Code != 403 {
		t.Fatalf("remote unauthenticated must be rejected, got %d", w2.Code)
	}
}
