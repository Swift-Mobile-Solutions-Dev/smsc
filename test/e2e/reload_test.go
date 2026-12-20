package e2e

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/httpprovider"
	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config/yamlprovider"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/app"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/policy"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/sim"
)

const cfgTmpl = `
peers:
  - {name: peer-a, address: "192.0.2.10:2775"}
  - {name: peer-b, address: "198.51.100.20:2775"}
routes:
  gt:
    - {match: "1555", peer: PEER}
allowlist:
  cidrs: ["192.0.2.0/24"]
`

const reloadPolicy = `
sponsors:
  - {name: open, ingress: smpp, cli_policy: any_cli}
egress:
  - {peer: peer-a, protocol: smpp}
  - {peer: peer-b, protocol: sip}
`

func cfgFor(peer string) string { return strings.ReplaceAll(cfgTmpl, "PEER", peer) }

// writeAtomic replaces path like a real config push (write + rename).
func writeAtomic(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path+".tmp", []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		t.Fatal(err)
	}
}

func simulateRoute(t *testing.T, base string) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, base+"/api/sms/simulate",
		strings.NewReader(`{"destination":"+15550100","originator":"+15550100","sponsor":"open"}`))
	req.Header.Set("Authorization", "Bearer dev") // API-client style; skips CSRF
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var r sim.Result
	if resp.StatusCode != 200 || json.Unmarshal(b, &r) != nil {
		t.Fatalf("simulate: %d %s", resp.StatusCode, b)
	}
	return r.EgressPeer
}

func startApp(t *testing.T, o *app.Options) *httptest.Server {
	t.Helper()
	a, err := app.New(o, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(func() { srv.Close(); a.Close() })
	return srv
}

func baseOptions(dir string) *app.Options {
	return &app.Options{
		ConfigFile: filepath.Join(dir, "config.yaml"), PolicyFile: filepath.Join(dir, "policy.yaml"),
		QueueDriver: "memory", RetryInitial: time.Minute, RetryMax: time.Hour, RetryMaxAttempts: 5,
		Validity: time.Hour, AdminAddr: "127.0.0.1:0", LogLevel: "error", AuthMode: "disabled",
	}
}

// TestHotReloadYAMLRouteSwitch rewrites the YAML config at runtime while the
// daemon's health endpoint is hammered: the route flips and readiness never
// drops.
func TestHotReloadYAMLRouteSwitch(t *testing.T) {
	dir := t.TempDir()
	o := baseOptions(dir)
	writeAtomic(t, o.ConfigFile, cfgFor("peer-a"))
	writeAtomic(t, o.PolicyFile, reloadPolicy)
	srv := startApp(t, o)
	if p := simulateRoute(t, srv.URL); p != "peer-a" {
		t.Fatalf("initial route %q", p)
	}

	var failures atomic.Int32
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			resp, err := http.Get(srv.URL + "/readyz")
			if err != nil || resp.StatusCode != 200 {
				failures.Add(1)
			}
			if resp != nil {
				resp.Body.Close()
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()

	writeAtomic(t, o.ConfigFile, cfgFor("peer-b"))
	waitFor(t, "route switch to peer-b", func() bool { return simulateRoute(t, srv.URL) == "peer-b" })
	// An invalid push is rejected and the last good snapshot keeps serving.
	writeAtomic(t, o.ConfigFile, "peers: [this is not valid")
	time.Sleep(300 * time.Millisecond)
	if p := simulateRoute(t, srv.URL); p != "peer-b" {
		t.Fatalf("route after bad config push = %q, want last good peer-b", p)
	}
	close(stop)
	wg.Wait()
	if n := failures.Load(); n != 0 {
		t.Fatalf("%d readiness failures during reload", n)
	}
}

// TestHotReloadHTTPConfigPull flips a config served over HTTP and expects the
// poller to pick it up without a restart.
func TestHotReloadHTTPConfigPull(t *testing.T) {
	var body atomic.Value
	body.Store(cfgFor("peer-a"))
	cfgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = io.WriteString(w, body.Load().(string))
	}))
	t.Cleanup(cfgSrv.Close)

	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.yaml")
	writeAtomic(t, polPath, reloadPolicy)
	cfg, pol := config.NewStore[*config.Config](), config.NewStore[*policy.Policy]()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	for _, p := range []interface {
		Start(context.Context) error
		Close() error
	}{
		yamlprovider.New(polPath, pol, policy.Parse),
		must(httpprovider.NewConfig(cfgSrv.URL, cfg, httpprovider.WithInterval(25*time.Millisecond))),
	} {
		if err := p.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
	}
	sm := sim.New(cfg, pol, nil)
	peer := func() string {
		return sm.Simulate(sim.Request{Destination: "+15550100", Originator: "+15550100", Sponsor: "open"}).EgressPeer
	}
	if p := peer(); p != "peer-a" {
		t.Fatalf("initial route %q", p)
	}
	body.Store(cfgFor("peer-b"))
	waitFor(t, "http config pull to switch route", func() bool { return peer() == "peer-b" })
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// TestHotReloadLCRSwitchDropsNothing swaps the live LCR table while messages
// are flowing: every accepted message is delivered exactly once and traffic
// moves to the new peer.
func TestHotReloadLCRSwitchDropsNothing(t *testing.T) {
	a, b := &recorder{tag: "a"}, &recorder{tag: "b"}
	// A slow peer A keeps deliveries in flight across the switch.
	slow := egress.SenderFunc(func(ctx context.Context, d *egress.Delivery) (egress.Result, error) {
		time.Sleep(2 * time.Millisecond)
		return a.Send(ctx, d)
	})
	s := newStack(t, route(t, "1555", "peer-a"), map[string]egress.Sender{"peer-a": slow, "peer-b": b}, "", time.Hour, nil)

	const total = 300
	tp := moSubmit(t, "15550123", 0, 0, false, []byte("x"))
	var switched atomic.Bool
	for i := 0; i < total; i++ {
		if i == total/2 {
			s.Table.Store(route(t, "1555", "peer-b"))
			switched.Store(true)
		}
		err := s.Sink.Accept(context.Background(), &ingress.Message{
			Protocol: ingress.ProtoHTTP, Sponsor: "api", Originator: "15550100", Destination: "15550123", TPDU: tp,
		})
		if err != nil {
			t.Fatalf("message %d rejected during reload: %v", i, err)
		}
	}
	waitFor(t, "all messages delivered", func() bool { return len(a.all())+len(b.all()) >= total })
	for _, id := range s.ids() {
		s.waitState(id, queue.StateDelivered)
	}
	if got := len(a.all()) + len(b.all()); got != total || len(s.ids()) != total {
		t.Fatalf("delivered %d of %d (accepted %d)", got, total, len(s.ids()))
	}
	if !switched.Load() || len(b.all()) == 0 {
		t.Fatal("no traffic moved to the new peer after the reload")
	}
	if n := s.Drops.Total(ingress.ProtoHTTP); n != 0 {
		t.Fatalf("%d drops during reload", n)
	}
}

// TestExampleConfigsStart makes sure the shipped example configuration loads.
func TestExampleConfigsStart(t *testing.T) {
	o := baseOptions(t.TempDir())
	o.ConfigFile = filepath.Join("..", "..", "configs", "smsc.example.yaml")
	o.PolicyFile = filepath.Join("..", "..", "configs", "policy.example.yaml")
	srv := startApp(t, o)
	resp, err := http.Get(srv.URL + "/readyz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("readyz: %v %v", resp, err)
	}
	resp.Body.Close()
}
