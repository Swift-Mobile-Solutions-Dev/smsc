package smppout

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress/smpp"
)

// idlePool has no reachable peer; only the correlation logic is exercised.
func idlePool(t *testing.T, mod func(*Config)) (*Pool, *[]DLR, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	var got []DLR
	cfg := Config{Addr: "127.0.0.1:1", Sponsor: sponsors(), ReconnectMin: time.Hour,
		OnDLR: func(d DLR) { mu.Lock(); got = append(got, d); mu.Unlock() }}
	if mod != nil {
		mod(&cfg)
	}
	p, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p, &got, &mu
}

func receipt(id, stat string) []byte {
	return []byte("id:" + id + " sub:001 dlvrd:001 stat:" + stat + " err:000")
}

func deliverSM(text []byte) *smpp.SM {
	return &smpp.SM{ESMClass: 0x04, ShortMessage: text}
}

func TestCorrelationEvictsOldestWhenFull(t *testing.T) {
	p, _, _ := idlePool(t, func(c *Config) { c.MaxCorrelations = 3 })
	for i := 0; i < 10; i++ {
		p.remember(fmt.Sprintf("r%d", i), fmt.Sprintf("d%d", i))
	}
	p.cmu.Lock()
	defer p.cmu.Unlock()
	if len(p.corr) > 3 {
		t.Fatalf("table grew to %d", len(p.corr))
	}
	if p.lookupLocked("r9") != "d9" || p.lookupLocked("r0") != "" {
		t.Fatal("newest must be kept and oldest evicted; recording must not stop when full")
	}
}

func TestCorrelationExpiresAfterTTL(t *testing.T) {
	p, _, _ := idlePool(t, func(c *Config) { c.CorrelationTTL = time.Minute })
	now := time.Now()
	p.now = func() time.Time { return now }
	p.remember("old", "d-old")
	now = now.Add(2 * time.Minute)
	p.cmu.Lock()
	if p.lookupLocked("old") != "" {
		t.Fatal("expired entry still correlates")
	}
	p.cmu.Unlock()
	p.remember("new", "d-new") // insert sweeps the expired entry
	p.cmu.Lock()
	defer p.cmu.Unlock()
	if _, ok := p.corr["old"]; ok || len(p.corr) != 1 {
		t.Fatalf("expired entry not evicted: %v", p.corr)
	}
}

func TestNonFinalReceiptsDoNotLeakForever(t *testing.T) {
	p, _, _ := idlePool(t, func(c *Config) { c.MaxCorrelations = 5 })
	for i := 0; i < 50; i++ {
		id := fmt.Sprintf("m%d", i)
		p.remember(id, "d"+id)
		p.onDeliver(deliverSM(receipt(id, "ENROUTE"))) // non-final: entry stays
	}
	p.cmu.Lock()
	defer p.cmu.Unlock()
	if len(p.corr) > 5 || len(p.order) > 10 {
		t.Fatalf("corr=%d order=%d", len(p.corr), len(p.order))
	}
}

// A deliver_sm that wins the race against remember is buffered and then
// correlated rather than surfacing uncorrelated.
func TestReceiptBeforeRememberIsCorrelated(t *testing.T) {
	p, got, mu := idlePool(t, func(c *Config) { c.ReceiptGrace = time.Minute })
	p.onDeliver(deliverSM(receipt("fast", "DELIVRD")))
	mu.Lock()
	if len(*got) != 0 {
		t.Fatal("receipt should be held for correlation")
	}
	mu.Unlock()
	p.remember("fast", "d-fast")
	mu.Lock()
	defer mu.Unlock()
	if len(*got) != 1 || (*got)[0].DeliveryID != "d-fast" || !(*got)[0].Delivered() {
		t.Fatalf("%+v", *got)
	}
	p.cmu.Lock()
	defer p.cmu.Unlock()
	if len(p.corr) != 0 || len(p.pending) != 0 {
		t.Fatal("final receipt must not leave a correlation behind")
	}
}

func TestUnclaimedReceiptEmittedUncorrelatedAfterGrace(t *testing.T) {
	p, got, mu := idlePool(t, func(c *Config) { c.ReceiptGrace = 20 * time.Millisecond })
	p.onDeliver(deliverSM(receipt("ghost", "UNDELIV")))
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(*got) == 1 })
	if (*got)[0].DeliveryID != "" || (*got)[0].RemoteID != "ghost" {
		t.Fatalf("%+v", *got)
	}
}
