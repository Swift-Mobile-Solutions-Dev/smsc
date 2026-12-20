// Package ingress defines the normalized message handed from every protocol
// adapter (SMPP, SIP MESSAGE, MAP MO-ForwardSM, HTTPS webhook) to the smsc
// core pipeline, plus the shared peer allowlist and drop telemetry.
package ingress

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Protocol names; they match policy.Sponsor.Ingress.
const (
	ProtoSMPP = "smpp"
	ProtoSIP  = "sip"
	ProtoMAP  = "map"
	ProtoHTTP = "http"
)

// Message is one SMS accepted by an ingress adapter. TPDU is the raw SMS-SUBMIT
// TPDU (TS 23.040) with PID, DCS, UDHI and any binary/OTA payload untouched.
type Message struct {
	ID string
	// DedupeKey, when set and ID is empty, makes the sink derive a
	// deterministic ID from (Protocol, Sponsor, DedupeKey) so a protocol-level
	// retransmission is rejected with ErrDuplicate instead of queued twice.
	DedupeKey string
	Protocol  string
	Sponsor   string

	Originator    string // digits, or alphanumeric text when OriginatorTON == 5
	OriginatorTON uint8
	OriginatorNPI uint8
	Destination   string // digits only
	DestTON       uint8
	DestNPI       uint8
	IMSI          string

	TPDU []byte
	// RPDA and RPOA carry the raw MAP SM-RP-DA / SM-RP-OA (or RP-DATA)
	// address octets when the ingress had them.
	RPDA, RPOA []byte

	// DLRCallbackURL is validated at ingress but not yet carried into
	// queue.Message by QueueSink; DLR callback delivery is deferred to a
	// follow-up (as are RPDA/RPOA and originator/destination TON/NPI).
	DLRCallbackURL string
	Received       time.Time
}

// Errors an ingress adapter maps to its protocol's rejection codes.
var (
	ErrBackpressure = errors.New("ingress: queue backpressure")
	ErrRateLimited  = errors.New("ingress: rate limited")
	ErrForbidden    = errors.New("ingress: sponsor or originator not permitted")
	ErrDuplicate    = errors.New("ingress: duplicate message")
	ErrMalformed    = errors.New("ingress: malformed message")

	// ErrOverloaded is returned when the queue depth or in-flight concurrency cap
	// is hit. It matches both ErrBackpressure and ErrRateLimited so each adapter
	// answers with its native throttle: SMPP ESME_RTHROTTLED, HTTP 429 with
	// Retry-After, SIP 429 with Retry-After, MAP systemFailure.
	ErrOverloaded = fmt.Errorf("ingress: overloaded: %w: %w", ErrBackpressure, ErrRateLimited)
	// ErrDraining is returned once graceful shutdown has begun. It matches
	// ErrBackpressure only: SMPP ESME_RTHROTTLED, HTTP/SIP 503 with Retry-After,
	// MAP systemFailure.
	ErrDraining = fmt.Errorf("ingress: draining: %w", ErrBackpressure)
)

// Sink receives accepted messages.
type Sink interface {
	Accept(ctx context.Context, m *Message) error
}

// SinkFunc adapts a function to Sink.
type SinkFunc func(ctx context.Context, m *Message) error

// Accept implements Sink.
func (f SinkFunc) Accept(ctx context.Context, m *Message) error { return f(ctx, m) }

// DerivedID returns a deterministic message ID for a retransmittable request.
func DerivedID(proto, sponsor, key string) string {
	h := sha256.Sum256([]byte(proto + "\x00" + sponsor + "\x00" + key))
	return hex.EncodeToString(h[:16])
}

// NewID returns a random 128-bit message ID.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("ingress: entropy source failed: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// Peers is a fail-closed source-address allowlist: an empty list admits nobody.
type Peers []netip.Prefix

// Contains reports whether a is covered by the allowlist.
func (p Peers) Contains(a netip.Addr) bool {
	a = a.Unmap()
	for _, pf := range p {
		if pf.Contains(a) {
			return true
		}
	}
	return false
}

// ParsePeers parses CIDR prefixes or bare addresses.
func ParsePeers(items ...string) (Peers, error) {
	var out Peers
	for _, s := range items {
		if pf, err := netip.ParsePrefix(s); err == nil {
			out = append(out, pf.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, errors.New("ingress: invalid peer " + s)
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}

// AddrOf extracts the IP of a net.Addr (TCP, UDP or "host:port").
func AddrOf(a net.Addr) netip.Addr {
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}

// Drops counts rejected inputs per protocol and reason.
type Drops struct {
	mu sync.Mutex
	m  map[[2]string]uint64
}

// Inc records one drop.
func (d *Drops) Inc(proto, reason string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m == nil {
		d.m = map[[2]string]uint64{}
	}
	d.m[[2]string{proto, reason}]++
}

// Count returns the number of drops for proto and reason.
func (d *Drops) Count(proto, reason string) uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.m[[2]string{proto, reason}]
}

// Total returns all drops for proto.
func (d *Drops) Total(proto string) (n uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, v := range d.m {
		if k[0] == proto {
			n += v
		}
	}
	return n
}

// DropStat is one drop counter.
type DropStat struct {
	Proto, Reason string
	Count         uint64
}

// Snapshot returns every counter, sorted by protocol then reason.
func (d *Drops) Snapshot() []DropStat {
	d.mu.Lock()
	out := make([]DropStat, 0, len(d.m))
	for k, v := range d.m {
		out = append(out, DropStat{Proto: k[0], Reason: k[1], Count: v})
	}
	d.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].Reason < out[j].Reason
	})
	return out
}

// Reasons lists the recorded "proto/reason" keys, sorted.
func (d *Drops) Reasons() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for k := range d.m {
		out = append(out, k[0]+"/"+k[1])
	}
	sort.Strings(out)
	return out
}
