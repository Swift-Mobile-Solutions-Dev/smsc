// Package smppout is the outbound SMPP v3.4/v5.0 egress: a bind pool with
// auto-reconnect, enquire_link keepalive, optional TLS/mTLS, a send window,
// per-sponsor CLI policy enforcement and DLR correlation.
package smppout

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress/smpp"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/policy"
)

// TLVReceiptedMessageID is receipted_message_id (SMPP 3.4 §5.3.2.12).
const TLVReceiptedMessageID uint16 = 0x001E

// DLR is a delivery receipt correlated to the originating delivery.
type DLR struct {
	DeliveryID string // empty when the receipt is unknown
	RemoteID   string
	Stat       string // DELIVRD, UNDELIV, EXPIRED, ...
}

// Final reports whether the state ends delivery.
func (d DLR) Final() bool { return d.Stat != "ENROUTE" && d.Stat != "ACCEPTD" }

// Delivered reports successful handset delivery.
func (d DLR) Delivered() bool { return d.Stat == "DELIVRD" }

// Config configures a Pool.
type Config struct {
	Addr     string
	TLS      *tls.Config // nil = plain TCP; set Certificates for mTLS
	Bind     smpp.Bind
	BindType smpp.BindType // default transceiver
	Sessions int           // parallel binds, default 1
	Window   int           // in-flight submit_sm per session, default 10
	// EnquireInterval is the keepalive period, default 30s.
	EnquireInterval time.Duration
	SubmitTimeout   time.Duration // default 10s
	ReconnectMin    time.Duration // default 1s
	ReconnectMax    time.Duration // default 30s
	// Sponsor resolves the ingress sponsor for CLI policy; unknown sponsors are
	// rejected (fail-closed).
	Sponsor func(name string) (policy.Sponsor, bool)
	OnDLR   func(DLR)
	// CorrelationTTL bounds how long a message_id stays correlatable (default
	// 24h); MaxCorrelations caps the table (default 100000, oldest evicted).
	CorrelationTTL  time.Duration
	MaxCorrelations int
	// ReceiptGrace is how long a receipt for an unknown message_id is held in
	// case it raced ahead of the submit_sm_resp bookkeeping (default 2s).
	ReceiptGrace time.Duration
}

type session struct {
	mu  sync.RWMutex
	c   *smpp.Client
	sem chan struct{}
}

func (s *session) client() *smpp.Client {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.c
}

// Pool is an egress.Sender over a set of outbound SMPP binds.
type Pool struct {
	cfg  Config
	sess []*session
	rr   atomic.Uint32

	cmu     sync.Mutex
	corr    map[string]corrEntry // remote message_id -> delivery id
	order   []corrKey            // insertion (= expiry) order for eviction
	seq     uint64
	pending map[string]*pendingReceipt // receipts awaiting remember
	now     func() time.Time

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

var _ egress.Sender = (*Pool)(nil)

// New starts the pool; sessions connect in the background.
func New(ctx context.Context, cfg Config) (*Pool, error) {
	if cfg.Addr == "" || cfg.Sponsor == nil {
		return nil, errors.New("smppout: Addr and Sponsor are required")
	}
	if cfg.BindType == 0 {
		cfg.BindType = smpp.BindTransceiver
	}
	if cfg.Sessions <= 0 {
		cfg.Sessions = 1
	}
	if cfg.Window <= 0 {
		cfg.Window = 10
	}
	if cfg.EnquireInterval <= 0 {
		cfg.EnquireInterval = 30 * time.Second
	}
	if cfg.SubmitTimeout <= 0 {
		cfg.SubmitTimeout = 10 * time.Second
	}
	if cfg.ReconnectMin <= 0 {
		cfg.ReconnectMin = time.Second
	}
	if cfg.ReconnectMax < cfg.ReconnectMin {
		cfg.ReconnectMax = 30 * time.Second
	}
	if cfg.CorrelationTTL <= 0 {
		cfg.CorrelationTTL = defaultCorrelationTTL
	}
	if cfg.MaxCorrelations <= 0 {
		cfg.MaxCorrelations = defaultMaxCorrelations
	}
	if cfg.ReceiptGrace <= 0 {
		cfg.ReceiptGrace = defaultReceiptGrace
	}
	ctx, cancel := context.WithCancel(ctx)
	p := &Pool{cfg: cfg, corr: map[string]corrEntry{}, pending: map[string]*pendingReceipt{},
		now: time.Now, cancel: cancel}
	for i := 0; i < cfg.Sessions; i++ {
		s := &session{sem: make(chan struct{}, cfg.Window)}
		p.sess = append(p.sess, s)
		p.wg.Add(1)
		go p.run(ctx, s)
	}
	return p, nil
}

// Close stops reconnecting and drops every session.
func (p *Pool) Close() {
	p.cancel()
	for _, s := range p.sess {
		if c := s.client(); c != nil {
			c.Close()
		}
	}
	p.wg.Wait()
	p.stopPending()
}

// run keeps one session bound, reconnecting with capped exponential backoff.
func (p *Pool) run(ctx context.Context, s *session) {
	defer p.wg.Done()
	backoff := p.cfg.ReconnectMin
	for ctx.Err() == nil {
		c, err := smpp.DialWith(ctx, p.cfg.Addr, p.cfg.TLS, p.cfg.BindType, p.cfg.Bind, p.onDeliver)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff *= 2; backoff > p.cfg.ReconnectMax {
				backoff = p.cfg.ReconnectMax
			}
			continue
		}
		backoff = p.cfg.ReconnectMin
		s.mu.Lock()
		s.c = c
		s.mu.Unlock()
		p.keepalive(ctx, c)
		c.Close()
		s.mu.Lock()
		s.c = nil
		s.mu.Unlock()
	}
}

// keepalive sends enquire_link until the session dies or ctx ends.
func (p *Pool) keepalive(ctx context.Context, c *smpp.Client) {
	t := time.NewTicker(p.cfg.EnquireInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.Done():
			return
		case <-t.C:
			ectx, cancel := context.WithTimeout(ctx, p.cfg.SubmitTimeout)
			err := c.EnquireLink(ectx)
			cancel()
			if err != nil {
				return
			}
		}
	}
}

// Ready reports how many sessions are currently bound.
func (p *Pool) Ready() int {
	n := 0
	for _, s := range p.sess {
		if s.client() != nil {
			n++
		}
	}
	return n
}

func (p *Pool) pick() (*session, *smpp.Client) {
	start := int(p.rr.Add(1))
	for i := range p.sess {
		s := p.sess[(start+i)%len(p.sess)]
		if c := s.client(); c != nil {
			return s, c
		}
	}
	return nil, nil
}

// Send enforces the sponsor CLI policy and submits via a bound session. Binary
// fields (esm_class, protocol_id, data_coding, TON/NPI) are copied verbatim.
func (p *Pool) Send(ctx context.Context, d *egress.Delivery) (egress.Result, error) {
	sp, ok := p.cfg.Sponsor(d.Sponsor)
	if !ok {
		return egress.Result{}, egress.Permanentf(nil, "unknown sponsor")
	}
	cli, rewritten, ok := sp.ApplyCLI(d.Originator)
	if !ok {
		return egress.Result{}, egress.Permanentf(nil, "originator CLI rejected by sponsor policy")
	}
	sm := &smpp.SM{
		SrcTON: d.OrigTON, SrcNPI: d.OrigNPI, SrcAddr: cli,
		DstTON: d.DestTON, DstNPI: d.DestNPI, DstAddr: d.Destination,
		ESMClass: d.ESMClass, ProtocolID: d.PID, DataCoding: d.DCS,
		RegisteredDelivery: 1,
	}
	if rewritten {
		sm.SrcTON, sm.SrcNPI = 1, 1 // international / E.164 for a sponsor DID
	}
	if d.UDHI {
		sm.ESMClass |= 0x40
	}
	if len(d.Payload) > 254 {
		sm.TLVs = map[uint16][]byte{smpp.TagMessagePayload: d.Payload}
	} else {
		sm.ShortMessage = d.Payload
	}

	s, c := p.pick()
	if c == nil {
		return egress.Result{}, egress.Transientf(nil, "no bound smpp session")
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return egress.Result{}, egress.Transientf(ctx.Err(), "send window full")
	}
	sctx, cancel := context.WithTimeout(ctx, p.cfg.SubmitTimeout)
	defer cancel()
	id, err := c.Submit(sctx, sm)
	if err != nil {
		return egress.Result{}, classify(err)
	}
	p.remember(id, d.ID)
	return egress.Result{RemoteID: id}, nil
}

func classify(err error) error {
	var se smpp.StatusError
	if errors.As(err, &se) {
		switch se.Status {
		case smpp.StatusInvDstAdr, smpp.StatusInvSrcAdr, smpp.StatusInvESMClass, smpp.StatusInvMsgLen:
			return egress.Permanentf(err, "smpp rejected message")
		}
	}
	return egress.Transientf(err, "smpp submit")
}

// onDeliver handles deliver_sm: delivery receipts are parsed and correlated.
func (p *Pool) onDeliver(sm *smpp.SM) uint32 {
	if sm.ESMClass&0x3C != 0x04 { // not a delivery receipt
		return smpp.StatusOK
	}
	remote, stat := ParseReceipt(sm.ShortMessage)
	if v, ok := sm.TLVs[TLVReceiptedMessageID]; ok && remote == "" {
		remote = strings.TrimRight(string(v), "\x00")
	}
	if remote == "" {
		return smpp.StatusOK
	}
	p.cmu.Lock()
	id := p.lookupLocked(remote)
	dlr := DLR{DeliveryID: id, RemoteID: remote, Stat: stat}
	if id != "" && dlr.Final() {
		delete(p.corr, remote)
	}
	if id == "" && p.bufferLocked(dlr) {
		p.cmu.Unlock()
		return smpp.StatusOK // emitted by remember or after ReceiptGrace
	}
	p.cmu.Unlock()
	p.emit(dlr)
	return smpp.StatusOK
}

// ParseReceipt extracts id and stat from the standard receipt text
// "id:... sub:001 dlvrd:001 submit date:... done date:... stat:DELIVRD err:000".
func ParseReceipt(b []byte) (id, stat string) {
	s := string(b)
	if i := strings.Index(s, "id:"); i == 0 || (i > 0 && s[i-1] == ' ') {
		id = firstField(s[i+3:])
	}
	if i := strings.Index(s, "stat:"); i >= 0 {
		stat = firstField(s[i+5:])
	}
	return id, stat
}

func firstField(s string) string {
	if i := strings.IndexByte(s, ' '); i >= 0 {
		return s[:i]
	}
	return s
}
