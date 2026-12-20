package app

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testCfg = `
peers:
  - {name: peer-a, address: "192.0.2.10:2775"}
  - {name: peer-b, address: "198.51.100.20:2775"}
routes:
  gt:
    - {match: "1555", peer: peer-a}
allowlist:
  cidrs: ["192.0.2.0/24"]
`

const testPol = `
sponsors:
  - {name: open, ingress: smpp, cli_policy: any_cli}
egress:
  - {peer: peer-a, protocol: smpp}
  - {peer: peer-b, protocol: sip}
`

func write(t *testing.T, path, s string) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil { // atomic, like a real config push
		t.Fatal(err)
	}
}

func setup(t *testing.T, mut func(*Options)) (*App, *Options, string) {
	t.Helper()
	dir := t.TempDir()
	o := &Options{
		ConfigFile: filepath.Join(dir, "config.yaml"), PolicyFile: filepath.Join(dir, "policy.yaml"),
		QueueDriver: "sqlite", RetryInitial: time.Minute, RetryMax: time.Hour, RetryMaxAttempts: 5,
		Validity: time.Hour, AdminAddr: "127.0.0.1:0", LogLevel: "error", AuthMode: "disabled",
		Env: func(k string) string {
			if k == "SMSC_QUEUE_DSN" {
				return filepath.Join(dir, "queue.db")
			}
			return ""
		},
	}
	if mut != nil {
		mut(o)
	}
	write(t, o.ConfigFile, testCfg)
	write(t, o.PolicyFile, testPol)
	a, err := New(o, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return a, o, dir
}

func serve(t *testing.T, a *App) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- a.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil && err != http.ErrServerClosed {
				t.Errorf("serve: %v", err)
			}
		case <-time.After(15 * time.Second):
			t.Error("graceful shutdown timed out")
		}
		a.Close()
	})
	return "http://" + ln.Addr().String()
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func simulate(t *testing.T, base string) string {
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
	if resp.StatusCode != 200 {
		t.Fatalf("simulate: %d %s", resp.StatusCode, b)
	}
	return string(b)
}

func TestLifecycleHealthAndHotReload(t *testing.T) {
	a, o, _ := setup(t, nil)
	if err := a.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	base := serve(t, a)

	if c, _ := get(t, base+"/healthz"); c != 200 {
		t.Fatalf("healthz %d", c)
	}
	if c, b := get(t, base+"/readyz"); c != 200 {
		t.Fatalf("readyz %d %s", c, b)
	}
	if c, b := get(t, base+"/metrics"); c != 200 || !strings.Contains(b, `smsc_queue_messages{state="QUEUED"} 0`) {
		t.Fatalf("metrics %d %.300s", c, b)
	}
	if c, _ := get(t, base+"/ui/"); c != 200 {
		t.Fatalf("ui %d", c)
	}
	if b := simulate(t, base); !strings.Contains(b, `"egress_peer":"peer-a"`) || !strings.Contains(b, `"allowed":true`) {
		t.Fatalf("before reload: %s", b)
	}

	// Hot reload: route 1555 now points at peer-b (sip).
	write(t, o.ConfigFile, strings.Replace(testCfg, "peer: peer-a", "peer: peer-b", 1))
	deadline := time.Now().Add(10 * time.Second)
	for {
		if b := simulate(t, base); strings.Contains(b, `"egress_peer":"peer-b"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("config change was not hot-reloaded")
		}
		time.Sleep(50 * time.Millisecond)
	}

	// An invalid reload keeps the last-known-good routing.
	write(t, o.ConfigFile, "routes: {gt: [{match: '1', peer: missing}]}")
	time.Sleep(600 * time.Millisecond)
	if b := simulate(t, base); !strings.Contains(b, `"egress_peer":"peer-b"`) {
		t.Fatalf("last-known-good lost: %s", b)
	}
	if c, _ := get(t, base+"/readyz"); c != 200 {
		t.Fatalf("readyz after bad reload %d", c)
	}
}

func TestQueueUsableThroughApp(t *testing.T) {
	a, _, _ := setup(t, func(o *Options) { o.QueueDriver = "memory" })
	if err := a.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if a.Queue() == nil || a.Handler() == nil {
		t.Fatal("queue/handler not initialised")
	}
}

func TestStartFailsClosedOnBadConfig(t *testing.T) {
	a, o, _ := setup(t, nil)
	write(t, o.ConfigFile, "peers: [{name: '', address: x}]")
	if err := a.Start(context.Background()); err == nil {
		t.Fatal("invalid initial config must fail startup")
	}
	a2, o2, _ := setup(t, nil)
	write(t, o2.PolicyFile, "sponsors: [{name: x, ingress: smpp, cli_policy: bogus}]")
	if err := a2.Start(context.Background()); err == nil {
		t.Fatal("invalid policy must fail startup")
	}
	a3, _, _ := setup(t, func(o *Options) { o.Env = func(string) string { return "" } })
	if err := a3.Start(context.Background()); err == nil {
		t.Fatal("sqlite queue without DSN must fail")
	}
}

func TestAuthModes(t *testing.T) {
	a, _, _ := setup(t, func(o *Options) {
		o.AuthMode = "token"
		o.QueueDriver = "memory"
		o.Env = func(k string) string {
			if k == "SMSC_ADMIN_TOKEN" {
				return "0123456789abcdef-test-token"
			}
			return ""
		}
	})
	if err := a.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	base := serve(t, a)
	req, _ := http.NewRequest(http.MethodPost, base+"/api/sms/simulate", strings.NewReader(`{}`))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 && resp.StatusCode != 403 {
		t.Fatalf("unauthenticated simulate: %d", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodPost, base+"/api/sms/simulate",
		strings.NewReader(`{"destination":"+15550100","originator":"x","sponsor":"open"}`))
	req.Header.Set("Authorization", "Bearer 0123456789abcdef-test-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("token simulate: %d", resp.StatusCode)
	}

	if _, err := buildAuth(&Options{AuthMode: "token", Env: func(string) string { return "" }}); err == nil {
		t.Fatal("token mode without token must fail")
	}
	if _, err := buildAuth(&Options{AuthMode: "oidc", OIDCRoleMap: "bad"}); err == nil {
		t.Fatal("malformed role map must fail")
	}
	if _, err := buildAuth(&Options{AuthMode: "oidc", OIDCRoleMap: "g=wizard"}); err == nil {
		t.Fatal("unknown role must fail")
	}
}

func TestParseFlags(t *testing.T) {
	o, err := ParseFlags([]string{"-config", "c.yaml", "-policy", "p.yaml", "-queue-driver", "sqlite"}, io.Discard)
	if err != nil || o.AdminAddr != "127.0.0.1:9090" || o.QueueDriver != "sqlite" {
		t.Fatalf("%+v %v", o, err)
	}
	for _, args := range [][]string{
		{},
		{"-config", "c", "-config-url", "http://192.0.2.1/c", "-policy", "p"},
		{"-config", "c"},
		{"-config", "c", "-policy", "p", "-queue-driver", "oracle"},
		{"-config", "c", "-policy", "p", "-auth", "magic"},
		{"-bogus"},
	} {
		if _, err := ParseFlags(args, io.Discard); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}
