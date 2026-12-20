// Package webhook implements the authenticated HTTPS JSON SMS submission
// endpoint (Bearer token, HMAC-SHA256 body signature or mTLS) with
// Idempotency-Key deduplication and optional DLR callback registration.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/pkg/sms"
)

const maxBody = 64 * 1024

// Client is one authorised webhook sponsor. Any combination of credentials may
// be set; a request must satisfy one of them.
type Client struct {
	Sponsor    string
	BearerHash [32]byte // SHA-256 of the bearer token (zero = none)
	HMACSecret []byte   // signs the raw body: X-Signature: sha256=<hex>
	CertCN     string   // mTLS client certificate common name
}

// HashToken returns the SHA-256 digest to store for a bearer token.
func HashToken(token string) [32]byte { return sha256.Sum256([]byte(token)) }

// Config configures a Handler.
type Config struct {
	Sink    ingress.Sink
	Clients []Client
	// IdempotencyTTL is how long an Idempotency-Key is remembered (default 24h).
	IdempotencyTTL time.Duration
	// AllowInsecureCallbacks permits http:// and private-address DLR
	// callback URLs (tests only).
	AllowInsecureCallbacks bool
	// MaxIdempotencyKeys caps tracked keys (default 100000); beyond it
	// keyed requests get 503 until entries expire.
	MaxIdempotencyKeys int
	RetryAfter         int // seconds, default 30
	Logger             *slog.Logger
	Drops              *ingress.Drops
	Now                func() time.Time
}

// Handler is the HTTP handler for POST submissions.
type Handler struct {
	cfg Config

	mu        sync.Mutex
	seen      map[string]seenEntry
	nextSweep time.Time
}

const (
	sweepInterval         = time.Minute
	defaultMaxIdempotency = 100000
)

type seenEntry struct {
	id      string
	expires time.Time
}

// New builds a Handler.
func New(cfg Config) (*Handler, error) {
	if cfg.Sink == nil {
		return nil, errors.New("webhook: Sink is required")
	}
	if cfg.IdempotencyTTL <= 0 {
		cfg.IdempotencyTTL = 24 * time.Hour
	}
	if cfg.MaxIdempotencyKeys <= 0 {
		cfg.MaxIdempotencyKeys = defaultMaxIdempotency
	}
	if cfg.RetryAfter <= 0 {
		cfg.RetryAfter = 30
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Drops == nil {
		cfg.Drops = &ingress.Drops{}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Handler{cfg: cfg, seen: map[string]seenEntry{}}, nil
}

// Submission is the JSON request body.
type Submission struct {
	From           string `json:"from"`
	FromTON        uint8  `json:"from_ton"`
	FromNPI        uint8  `json:"from_npi"`
	To             string `json:"to"`
	ToTON          uint8  `json:"to_ton"`
	ToNPI          *uint8 `json:"to_npi"` // default 1 (E.164)
	Text           string `json:"text"`
	BinaryBase64   string `json:"binary_base64"` // user data octets (OTA payload)
	TPDUBase64     string `json:"tpdu_base64"`   // complete raw SMS-SUBMIT TPDU
	DCS            *uint8 `json:"dcs"`
	PID            uint8  `json:"pid"`
	UDHI           bool   `json:"udhi"`
	StatusReport   bool   `json:"status_report"`
	IMSI           string `json:"imsi"`
	IdempotencyKey string `json:"idempotency_key"`
	DLRCallbackURL string `json:"dlr_callback_url"`
}

type result struct {
	MessageID string `json:"message_id,omitempty"`
	Duplicate bool   `json:"duplicate,omitempty"`
	Error     string `json:"error,omitempty"`
}

func (h *Handler) reply(w http.ResponseWriter, code int, r result, hdr ...string) {
	w.Header().Set("Content-Type", "application/json")
	for i := 0; i+1 < len(hdr); i += 2 {
		w.Header().Set(hdr[i], hdr[i+1])
	}
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(r)
}

func (h *Handler) fail(w http.ResponseWriter, code int, reason, msg string, hdr ...string) {
	h.cfg.Drops.Inc(ingress.ProtoHTTP, reason)
	h.reply(w, code, result{Error: msg}, hdr...)
}

// authenticate returns the sponsor for the request, reading the body first so
// HMAC can be verified. ok=false means a 401 was already written.
func (h *Handler) authenticate(r *http.Request, body []byte) (string, bool) {
	var cn string
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		cn = r.TLS.PeerCertificates[0].Subject.CommonName
	}
	var bearer string
	if a, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		bearer = a
	}
	sig, hasSig := strings.CutPrefix(r.Header.Get("X-Signature"), "sha256=")
	sigBytes, sigErr := hex.DecodeString(sig)
	bh := HashToken(bearer)
	for _, c := range h.cfg.Clients {
		switch {
		case bearer != "" && c.BearerHash != [32]byte{} && subtle.ConstantTimeCompare(bh[:], c.BearerHash[:]) == 1:
			return c.Sponsor, true
		case cn != "" && c.CertCN == cn:
			return c.Sponsor, true
		case hasSig && sigErr == nil && len(c.HMACSecret) > 0 && r.Header.Get("X-Sponsor") == c.Sponsor:
			m := hmac.New(sha256.New, c.HMACSecret)
			m.Write(body)
			if hmac.Equal(m.Sum(nil), sigBytes) {
				return c.Sponsor, true
			}
		}
	}
	return "", false
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.fail(w, http.StatusMethodNotAllowed, "method", "POST required", "Allow", "POST")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		h.fail(w, http.StatusRequestEntityTooLarge, "too_large", "body too large")
		return
	}
	sponsor, ok := h.authenticate(r, body)
	if !ok {
		h.fail(w, http.StatusUnauthorized, "auth_failed", "authentication required", "WWW-Authenticate", `Bearer realm="smsc"`)
		return
	}
	if ct := strings.ToLower(r.Header.Get("Content-Type")); !strings.HasPrefix(ct, "application/json") {
		h.fail(w, http.StatusUnsupportedMediaType, "unsupported_media", "application/json required")
		return
	}
	var sub Submission
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sub); err != nil || dec.More() {
		h.fail(w, http.StatusBadRequest, "malformed_json", "malformed JSON body")
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if key == "" {
		key = sub.IdempotencyKey
	}
	if len(key) > 255 {
		h.fail(w, http.StatusBadRequest, "invalid_message", "idempotency key too long")
		return
	}
	m, err := h.build(&sub)
	if err != nil {
		h.fail(w, http.StatusBadRequest, "invalid_message", err.Error())
		return
	}
	m.Sponsor, m.Protocol, m.Received = sponsor, ingress.ProtoHTTP, h.cfg.Now()
	m.ID = ingress.NewID()

	var dedupKey string
	if key != "" {
		dedupKey = sponsor + "\x00" + key
		// Reserve before accepting so concurrent retries cannot both enqueue.
		id, dup, full := h.reserve(dedupKey, m.ID)
		if full {
			h.cfg.Drops.Inc(ingress.ProtoHTTP, "idempotency_full")
			h.reply(w, http.StatusServiceUnavailable, result{Error: "idempotency tracker full"}, "Retry-After", strconv.Itoa(h.cfg.RetryAfter))
			return
		}
		if dup {
			h.reply(w, http.StatusOK, result{MessageID: id, Duplicate: true})
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	err = h.cfg.Sink.Accept(ctx, m)
	if err != nil && dedupKey != "" {
		h.release(dedupKey) // a rejected submission may be retried with the same key
	}
	switch {
	case err == nil:
		h.reply(w, http.StatusAccepted, result{MessageID: m.ID})
	case errors.Is(err, ingress.ErrRateLimited):
		h.reply(w, http.StatusTooManyRequests, result{Error: "rate limited"}, "Retry-After", strconv.Itoa(h.cfg.RetryAfter))
	case errors.Is(err, ingress.ErrBackpressure):
		h.reply(w, http.StatusServiceUnavailable, result{Error: "queue full"}, "Retry-After", strconv.Itoa(h.cfg.RetryAfter))
	case errors.Is(err, ingress.ErrForbidden):
		h.reply(w, http.StatusForbidden, result{Error: "originator or sponsor not permitted"})
	case errors.Is(err, ingress.ErrMalformed):
		h.reply(w, http.StatusBadRequest, result{Error: "invalid message"})
	default:
		h.reply(w, http.StatusServiceUnavailable, result{Error: "temporarily unavailable"}, "Retry-After", strconv.Itoa(h.cfg.RetryAfter))
	}
}

// reserve records id under k, or returns the ID already recorded.
// The tracker is capped; when full of live keys it fails closed (full=true).
func (h *Handler) reserve(k, id string) (existing string, dup, full bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.cfg.Now()
	if e, ok := h.seen[k]; ok && e.expires.After(now) {
		return e.id, true, false
	}
	// Sweep expired entries only when at the cap or at most once per interval.
	if len(h.seen) >= h.cfg.MaxIdempotencyKeys || !now.Before(h.nextSweep) {
		for kk, e := range h.seen {
			if !e.expires.After(now) {
				delete(h.seen, kk)
			}
		}
		h.nextSweep = now.Add(sweepInterval)
	}
	if _, ok := h.seen[k]; !ok && len(h.seen) >= h.cfg.MaxIdempotencyKeys {
		return "", false, true
	}
	h.seen[k] = seenEntry{id: id, expires: now.Add(h.cfg.IdempotencyTTL)}
	return "", false, false
}

func (h *Handler) release(k string) {
	h.mu.Lock()
	delete(h.seen, k)
	h.mu.Unlock()
}

func digitsOnly(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }

func (h *Handler) build(s *Submission) (*ingress.Message, error) {
	if s.From == "" {
		return nil, errors.New("from is required")
	}
	if s.DLRCallbackURL != "" {
		if err := h.checkCallback(s.DLRCallbackURL); err != nil {
			return nil, err
		}
	}
	m := &ingress.Message{
		Originator: strings.TrimPrefix(s.From, "+"), OriginatorTON: s.FromTON, OriginatorNPI: s.FromNPI,
		IMSI: s.IMSI, DLRCallbackURL: s.DLRCallbackURL,
	}
	if s.FromTON == 0 && strings.HasPrefix(s.From, "+") {
		m.OriginatorTON, m.OriginatorNPI = sms.TONInternat, sms.NPIISDN
	}
	modes := 0
	for _, set := range []bool{s.Text != "", s.BinaryBase64 != "", s.TPDUBase64 != ""} {
		if set {
			modes++
		}
	}
	if modes != 1 {
		return nil, errors.New("exactly one of text, binary_base64 or tpdu_base64 is required")
	}
	if s.TPDUBase64 != "" {
		tp, err := base64.StdEncoding.DecodeString(s.TPDUBase64)
		if err != nil {
			return nil, errors.New("tpdu_base64 is not valid base64")
		}
		sub, err := sms.UnmarshalSubmit(tp)
		if err != nil || sub.DA.TON == sms.TONAlphanumeric || !digitsOnly(sub.DA.Digits) {
			return nil, errors.New("tpdu_base64 is not a valid SMS-SUBMIT TPDU")
		}
		m.TPDU, m.Destination, m.DestTON, m.DestNPI = tp, sub.DA.Digits, sub.DA.TON, sub.DA.NPI
		return m, nil
	}
	dst := strings.TrimPrefix(s.To, "+")
	if !digitsOnly(dst) {
		return nil, errors.New("to must be a number")
	}
	npi := sms.NPIISDN
	if s.ToNPI != nil {
		npi = *s.ToNPI
	}
	ton := s.ToTON
	if ton == 0 && strings.HasPrefix(s.To, "+") {
		ton = sms.TONInternat
	}
	var payload []byte
	dcs := byte(0)
	if s.DCS != nil {
		dcs = *s.DCS
	}
	if s.Text != "" {
		var autoDCS byte
		var err error
		if payload, autoDCS, err = ingress.TextPayload(s.Text); err != nil {
			return nil, err
		}
		if s.DCS == nil {
			dcs = autoDCS
		} else if dcs != autoDCS {
			return nil, errors.New("dcs does not match text encoding")
		}
	} else {
		var err error
		if payload, err = base64.StdEncoding.DecodeString(s.BinaryBase64); err != nil || len(payload) == 0 {
			return nil, errors.New("binary_base64 is not valid base64")
		}
		if s.DCS == nil {
			dcs = 0xF6 // 8-bit data, class 2 (SIM)
		}
	}
	tp, err := ingress.BuildSubmit(ingress.SubmitParams{
		Dest: sms.Address{TON: ton, NPI: npi, Digits: dst}, PID: s.PID, DCS: dcs, UDHI: s.UDHI,
		SRR: s.StatusReport, Payload: payload,
	})
	if err != nil {
		return nil, err
	}
	m.TPDU, m.Destination, m.DestTON, m.DestNPI = tp, dst, ton, npi
	return m, nil
}

func (h *Handler) checkCallback(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New("dlr_callback_url is invalid")
	}
	if h.cfg.AllowInsecureCallbacks {
		return nil
	}
	if u.Scheme != "https" {
		return errors.New("dlr_callback_url must use https")
	}
	host := u.Hostname()
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") {
		return errors.New("dlr_callback_url must not target a local host")
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() {
			return errors.New("dlr_callback_url must not target a private address")
		}
	}
	return nil
}
