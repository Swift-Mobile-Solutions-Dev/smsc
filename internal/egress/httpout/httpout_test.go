package httpout

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress"
)

var secret = []byte("test-secret")

func send(t *testing.T, h http.HandlerFunc, mod func(*Config)) (egress.Result, error) {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	cfg := Config{URL: srv.URL, Secret: secret, AllowInsecure: true, RetryBase: time.Millisecond}
	if mod != nil {
		mod(&cfg)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s.Send(context.Background(), &egress.Delivery{ID: "m1", Originator: "15550100", Destination: "15550101",
		TPDU: []byte{1, 2, 3}, PID: 0x7F, DCS: 0xF6, UDHI: true, OTA: true, Forked: true})
}

func TestSignedBody(t *testing.T) {
	var got Body
	res, err := send(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get(SignatureHeader) != Sign(secret, b) {
			t.Error("bad signature")
		}
		if r.Header.Get("Idempotency-Key") != "m1" {
			t.Error("missing idempotency key")
		}
		_ = json.Unmarshal(b, &got)
		w.WriteHeader(204)
	}, nil)
	if err != nil || !res.Delivered {
		t.Fatal(res, err)
	}
	raw, _ := base64.StdEncoding.DecodeString(got.TPDUBase64)
	if string(raw) != "\x01\x02\x03" || got.PID != 0x7F || got.DCS != 0xF6 || !got.UDHI || !got.OTA || !got.ForkedCopy {
		t.Fatalf("%+v", got)
	}
}

func TestRetryThenSuccess(t *testing.T) {
	var n atomic.Int32
	_, err := send(t, func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) < 3 {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(200)
	}, nil)
	if err != nil || n.Load() != 3 {
		t.Fatalf("n=%d err=%v", n.Load(), err)
	}
}

func TestRetryExhaustedIsTransient(t *testing.T) {
	var n atomic.Int32
	_, err := send(t, func(w http.ResponseWriter, r *http.Request) { n.Add(1); w.WriteHeader(500) }, nil)
	if err == nil || egress.IsPermanent(err) || n.Load() != 3 {
		t.Fatalf("n=%d err=%v", n.Load(), err)
	}
}

func TestClientErrorIsPermanentNoRetry(t *testing.T) {
	var n atomic.Int32
	_, err := send(t, func(w http.ResponseWriter, r *http.Request) { n.Add(1); w.WriteHeader(400) }, nil)
	if !egress.IsPermanent(err) || n.Load() != 1 {
		t.Fatalf("n=%d err=%v", n.Load(), err)
	}
	n.Store(0)
	_, err = send(t, func(w http.ResponseWriter, r *http.Request) { n.Add(1); w.WriteHeader(429) }, func(c *Config) { c.Attempts = 2 })
	if err == nil || egress.IsPermanent(err) || n.Load() != 2 {
		t.Fatalf("429 n=%d err=%v", n.Load(), err)
	}
}

func TestConfigValidation(t *testing.T) {
	for _, c := range []Config{
		{URL: "http://app.example.net/x", Secret: secret},
		{URL: "https://app.example.net/x"},
		{URL: "not a url", Secret: secret},
		{URL: "https:///x", Secret: secret},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("expected error for %+v", c)
		}
	}
}
