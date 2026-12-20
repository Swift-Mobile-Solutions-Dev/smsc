// Package httpout is the HTTPS webhook egress into an application core:
// JSON POST with an HMAC-SHA256 body signature and bounded retry.
package httpout

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress"
)

// SignatureHeader carries "sha256=<hex hmac of the raw body>".
const SignatureHeader = "X-Signature"

// Config configures a Sender.
type Config struct {
	URL    string
	Secret []byte // HMAC key; required
	// Client defaults to a client with a 10s timeout; set Transport for mTLS.
	Client *http.Client
	// Attempts per call including the first (default 3); backoff doubles from
	// RetryBase (default 200ms).
	Attempts  int
	RetryBase time.Duration
	// AllowInsecure permits http:// endpoints (tests only).
	AllowInsecure bool
}

// Sender implements egress.Sender.
type Sender struct{ cfg Config }

var _ egress.Sender = (*Sender)(nil)

// New validates cfg.
func New(cfg Config) (*Sender, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(cfg.AllowInsecure && u.Scheme == "http")) {
		return nil, errors.New("httpout: URL must be an https URL")
	}
	if len(cfg.Secret) == 0 {
		return nil, errors.New("httpout: Secret is required")
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Attempts <= 0 {
		cfg.Attempts = 3
	}
	if cfg.RetryBase <= 0 {
		cfg.RetryBase = 200 * time.Millisecond
	}
	return &Sender{cfg: cfg}, nil
}

// Body is the JSON document delivered to the application.
type Body struct {
	ID         string `json:"id"`
	Sponsor    string `json:"sponsor,omitempty"`
	From       string `json:"from"`
	FromTON    uint8  `json:"from_ton"`
	FromNPI    uint8  `json:"from_npi"`
	To         string `json:"to"`
	ToTON      uint8  `json:"to_ton"`
	ToNPI      uint8  `json:"to_npi"`
	TPDUBase64 string `json:"tpdu_base64"`
	PayloadB64 string `json:"payload_base64,omitempty"`
	PID        uint8  `json:"pid"`
	DCS        uint8  `json:"dcs"`
	ESMClass   uint8  `json:"esm_class"`
	UDHI       bool   `json:"udhi"`
	OTA        bool   `json:"ota"`
	ForkedCopy bool   `json:"forked_copy,omitempty"`
}

// Sign returns the signature header value for body.
func Sign(secret, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

// Send posts d. 2xx succeeds; 408, 429 and 5xx and network errors retry and
// finally fail transiently; other 4xx are permanent.
func (s *Sender) Send(ctx context.Context, d *egress.Delivery) (egress.Result, error) {
	b, err := json.Marshal(Body{
		ID: d.ID, Sponsor: d.Sponsor, From: d.Originator, FromTON: d.OrigTON, FromNPI: d.OrigNPI,
		To: d.Destination, ToTON: d.DestTON, ToNPI: d.DestNPI,
		TPDUBase64: base64.StdEncoding.EncodeToString(d.TPDU), PayloadB64: base64.StdEncoding.EncodeToString(d.Payload),
		PID: d.PID, DCS: d.DCS, ESMClass: d.ESMClass, UDHI: d.UDHI, OTA: d.OTA,
		ForkedCopy: d.Forked,
	})
	if err != nil {
		return egress.Result{}, egress.Permanentf(err, "encode")
	}
	sig := Sign(s.cfg.Secret, b)
	var last error
	delay := s.cfg.RetryBase
	for i := 0; i < s.cfg.Attempts; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return egress.Result{}, egress.Transientf(ctx.Err(), "cancelled")
			case <-time.After(delay):
			}
			delay *= 2
		}
		retry, err := s.once(ctx, b, sig, d.ID)
		if err == nil {
			return egress.Result{Delivered: true, RemoteID: d.ID}, nil
		}
		if !retry {
			return egress.Result{}, err
		}
		last = err
	}
	return egress.Result{}, last
}

func (s *Sender) once(ctx context.Context, body []byte, sig, id string) (retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return false, egress.Permanentf(err, "request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(SignatureHeader, sig)
	req.Header.Set("Idempotency-Key", id)
	resp, err := s.cfg.Client.Do(req)
	if err != nil {
		return true, egress.Transientf(err, "http post")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return false, nil
	case resp.StatusCode == 408 || resp.StatusCode == 429 || resp.StatusCode >= 500:
		return true, egress.Transientf(nil, "http status "+strconv.Itoa(resp.StatusCode))
	}
	return false, egress.Permanentf(nil, "http status "+strconv.Itoa(resp.StatusCode))
}
