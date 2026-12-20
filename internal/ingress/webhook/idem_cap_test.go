package webhook

import (
	"net/http"
	"testing"
	"time"
)

func TestIdempotencyCapFailsClosed(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	h, sink := newHandler(t, func(c *Config) {
		c.MaxIdempotencyKeys = 2
		c.IdempotencyTTL = time.Hour
		c.Now = func() time.Time { return now }
	})
	body := `{"from":"15550100","to":"15550101","text":"hi"}`
	hdr := func(k string) map[string]string {
		return map[string]string{"Authorization": "Bearer tok-123", "Idempotency-Key": k}
	}
	for _, k := range []string{"a", "b"} {
		if w := post(h, body, hdr(k)); w.Code != http.StatusAccepted {
			t.Fatalf("%s: %d %s", k, w.Code, w.Body)
		}
	}
	if w := post(h, body, hdr("c")); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("over cap: %d", w.Code)
	}
	if w := post(h, body, hdr("a")); w.Code != http.StatusOK {
		t.Fatalf("existing key still dedupes: %d", w.Code)
	}
	if sink.count() != 2 {
		t.Fatalf("accepted %d", sink.count())
	}
	now = now.Add(2 * time.Hour) // entries expire; sweep frees room
	if w := post(h, body, hdr("c")); w.Code != http.StatusAccepted {
		t.Fatalf("after expiry: %d", w.Code)
	}
}
