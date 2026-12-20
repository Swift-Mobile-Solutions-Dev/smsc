package smpp

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/logging"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/pkg/sms"
)

// Account is one ESME. Peers is a fail-closed source allowlist: an account
// with no peers can never bind.
type Account struct {
	Password string
	Sponsor  string
	Peers    ingress.Peers
}

// Config configures a Server.
type Config struct {
	// Accounts maps system_id to its account (looked up per bind, so a
	// hot-reloaded map can be swapped by providing a closure over an atomic).
	Accounts func(systemID string) (Account, bool)
	Sink     ingress.Sink
	// TLS enables SMPP over TLS; set ClientAuth for mTLS.
	TLS         *tls.Config
	SystemID    string        // reported in bind responses (default "smsc")
	IdleTimeout time.Duration // default 2m; any received PDU resets it
	// BindTimeout is the total time a connection may stay unbound (default 20s).
	BindTimeout time.Duration
	// MaxConns and MaxConnsPerIP cap concurrent connections (defaults 1024 and
	// 64); over-limit connections are closed and counted as "conn_limit" drops.
	MaxConns      int
	MaxConnsPerIP int
	Logger        *slog.Logger
	Drops         *ingress.Drops
}

// Server accepts SMPP ESME sessions.
type Server struct {
	cfg   Config
	limit *ingress.ConnLimiter

	mu       sync.Mutex
	ln       net.Listener
	sessions map[*session]struct{}
	closed   bool
	wg       sync.WaitGroup

	draining atomic.Bool // set by Drain: submit_sm is answered ESME_RTHROTTLED
}

// NewServer validates cfg and returns a Server.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Accounts == nil || cfg.Sink == nil {
		return nil, errors.New("smpp: Accounts and Sink are required")
	}
	if cfg.SystemID == "" {
		cfg.SystemID = "smsc"
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 2 * time.Minute
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Drops == nil {
		cfg.Drops = &ingress.Drops{}
	}
	if cfg.BindTimeout <= 0 {
		cfg.BindTimeout = 20 * time.Second
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 1024
	}
	if cfg.MaxConnsPerIP <= 0 {
		cfg.MaxConnsPerIP = 64
	}
	return &Server{cfg: cfg, limit: ingress.NewConnLimiter(cfg.MaxConns, cfg.MaxConnsPerIP), sessions: map[*session]struct{}{}}, nil
}

// Serve accepts sessions on ln (wrapped in TLS if configured) until Close.
func (s *Server) Serve(ln net.Listener) error {
	if s.cfg.TLS != nil {
		ln = tls.NewListener(ln, s.cfg.TLS)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	s.ln = ln
	s.mu.Unlock()
	for {
		c, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return nil
			}
			return err
		}
		release, ok := s.limit.Acquire(ingress.AddrOf(c.RemoteAddr()))
		if !ok {
			s.cfg.Drops.Inc(ingress.ProtoSMPP, "conn_limit")
			c.Close()
			continue
		}
		ss := &session{srv: s, conn: c, release: release, started: time.Now(), pending: map[uint32]chan *PDU{}}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			release()
			c.Close()
			return nil
		}
		s.sessions[ss] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go ss.run()
	}
}

// Close stops the listener and terminates all sessions.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	if s.ln != nil {
		s.ln.Close()
	}
	for ss := range s.sessions {
		ss.conn.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// Deliver sends deliver_sm to a bound receiver/transceiver session of
// systemID and waits for deliver_sm_resp.
func (s *Server) Deliver(ctx context.Context, systemID string, sm *SM) error {
	s.mu.Lock()
	var target *session
	for ss := range s.sessions {
		if ss.canReceive() && ss.systemID == systemID {
			target = ss
			break
		}
	}
	s.mu.Unlock()
	if target == nil {
		return errors.New("smpp: no receiver session bound for " + systemID)
	}
	resp, err := target.request(ctx, CmdDeliverSM, sm.marshal())
	if err != nil {
		return err
	}
	if resp.Status != StatusOK {
		return errors.New("smpp: deliver_sm rejected by ESME")
	}
	return nil
}

type bindState int32

const (
	stateOpen bindState = iota
	stateTX
	stateRX
	stateTRX
	stateClosed
)

type session struct {
	srv     *Server
	conn    net.Conn
	release func()
	started time.Time

	wmu sync.Mutex

	state    atomic.Int32
	systemID string // written before state leaves stateOpen
	sponsor  string

	seq     atomic.Uint32
	pmu     sync.Mutex
	pending map[uint32]chan *PDU
}

func (ss *session) canReceive() bool {
	st := bindState(ss.state.Load())
	return st == stateRX || st == stateTRX
}

func (ss *session) canSubmit() bool {
	st := bindState(ss.state.Load())
	return st == stateTX || st == stateTRX
}

func (ss *session) send(p *PDU) error {
	ss.wmu.Lock()
	defer ss.wmu.Unlock()
	_ = ss.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := ss.conn.Write(p.Marshal())
	return err
}

func (ss *session) reply(req *PDU, status uint32, body []byte) error {
	return ss.send(&PDU{Command: req.Command | respBit, Status: status, Sequence: req.Sequence, Body: body})
}

func (ss *session) request(ctx context.Context, cmd uint32, body []byte) (*PDU, error) {
	seq := ss.seq.Add(1) & 0x7FFFFFFF
	ch := make(chan *PDU, 1)
	ss.pmu.Lock()
	ss.pending[seq] = ch
	ss.pmu.Unlock()
	defer func() {
		ss.pmu.Lock()
		delete(ss.pending, seq)
		ss.pmu.Unlock()
	}()
	if err := ss.send(&PDU{Command: cmd, Sequence: seq, Body: body}); err != nil {
		return nil, err
	}
	select {
	case r := <-ch:
		return r, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (ss *session) run() {
	srv := ss.srv
	defer func() {
		if r := recover(); r != nil {
			srv.cfg.Drops.Inc(ingress.ProtoSMPP, "panic")
			srv.cfg.Logger.Error("smpp session panic recovered", "panic", r)
		}
		ss.state.Store(int32(stateClosed))
		ss.conn.Close()
		ss.release()
		srv.mu.Lock()
		delete(srv.sessions, ss)
		srv.mu.Unlock()
		srv.wg.Done()
	}()
	if tc, ok := ss.conn.(*tls.Conn); ok {
		_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tc.Handshake(); err != nil {
			srv.cfg.Drops.Inc(ingress.ProtoSMPP, "tls_handshake")
			return
		}
	}
	for {
		deadline := time.Now().Add(srv.cfg.IdleTimeout)
		if bindState(ss.state.Load()) == stateOpen {
			// Unbound peers get a fixed budget from accept; PDUs do not extend it.
			if bd := ss.started.Add(srv.cfg.BindTimeout); bd.Before(deadline) {
				deadline = bd
			}
		}
		_ = ss.conn.SetReadDeadline(deadline)
		p, err := ReadPDU(ss.conn)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() && bindState(ss.state.Load()) == stateOpen {
				srv.cfg.Drops.Inc(ingress.ProtoSMPP, "bind_timeout")
			}
			var le *LengthError
			if errors.As(err, &le) {
				srv.cfg.Drops.Inc(ingress.ProtoSMPP, "bad_length")
				_ = ss.send(&PDU{Command: CmdGenericNack, Status: StatusInvCmdLen, Sequence: p.Sequence})
			}
			return
		}
		if !ss.handle(p) {
			return
		}
	}
}

// handle processes one PDU and reports whether the session continues.
func (ss *session) handle(p *PDU) bool {
	srv := ss.srv
	if p.Command&respBit != 0 && p.Command != CmdGenericNack {
		ss.pmu.Lock()
		ch := ss.pending[p.Sequence]
		ss.pmu.Unlock()
		if ch != nil {
			select {
			case ch <- p:
			default:
			}
		}
		return true
	}
	switch p.Command {
	case CmdBindReceiver, CmdBindTransmit, CmdBindTransceive:
		return ss.bind(p)
	case CmdEnquireLink:
		return ss.reply(p, StatusOK, nil) == nil
	case CmdUnbind:
		if bindState(ss.state.Load()) == stateOpen {
			return ss.reply(p, StatusInvBndSts, nil) == nil
		}
		_ = ss.reply(p, StatusOK, nil)
		return false
	case CmdSubmitSM:
		return ss.submit(p)
	case CmdGenericNack:
		return true
	}
	srv.cfg.Drops.Inc(ingress.ProtoSMPP, "invalid_command")
	return ss.send(&PDU{Command: CmdGenericNack, Status: StatusInvCmdID, Sequence: p.Sequence}) == nil
}

func samePassword(a, b string) bool {
	ha, hb := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func (ss *session) bind(p *PDU) bool {
	srv := ss.srv
	if bindState(ss.state.Load()) != stateOpen {
		return ss.reply(p, StatusAlreadyBnd, nil) == nil
	}
	b, err := parseBind(p.Body)
	if err != nil {
		srv.cfg.Drops.Inc(ingress.ProtoSMPP, "malformed_bind")
		return ss.reply(p, StatusInvMsgLen, nil) == nil
	}
	acc, ok := srv.cfg.Accounts(b.SystemID)
	if !ok || !samePassword(acc.Password, b.Password) {
		srv.cfg.Drops.Inc(ingress.ProtoSMPP, "auth_failed")
		_ = ss.reply(p, StatusInvPasswd, nil)
		return false
	}
	if !acc.Peers.Contains(ingress.AddrOf(ss.conn.RemoteAddr())) {
		srv.cfg.Drops.Inc(ingress.ProtoSMPP, "peer_not_allowed")
		_ = ss.reply(p, StatusBindFail, nil)
		return false
	}
	ss.systemID, ss.sponsor = b.SystemID, acc.Sponsor
	st := map[uint32]bindState{CmdBindReceiver: stateRX, CmdBindTransmit: stateTX, CmdBindTransceive: stateTRX}[p.Command]
	ss.state.Store(int32(st))
	body := putCStr(nil, srv.cfg.SystemID)
	if b.InterfaceVersion >= 0x50 {
		body = putTLV(body, TagSCInterfaceVer, []byte{0x50})
	}
	srv.cfg.Logger.Info("smpp bound", "system_id", b.SystemID, "sponsor", acc.Sponsor)
	return ss.reply(p, StatusOK, body) == nil
}

func (ss *session) submit(p *PDU) bool {
	srv := ss.srv
	if !ss.canSubmit() {
		return ss.reply(p, StatusInvBndSts, nil) == nil
	}
	if srv.draining.Load() {
		srv.cfg.Drops.Inc(ingress.ProtoSMPP, "draining")
		return ss.reply(p, StatusThrottled, nil) == nil
	}
	sm, err := parseSM(p.Body)
	if err != nil {
		srv.cfg.Drops.Inc(ingress.ProtoSMPP, "malformed_submit")
		return ss.reply(p, StatusInvMsgLen, nil) == nil
	}
	m, status := ss.toMessage(sm)
	if status == StatusOK {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = srv.cfg.Sink.Accept(ctx, m)
		cancel()
		status = statusFor(err)
	}
	if status != StatusOK {
		srv.cfg.Logger.Warn("smpp submit_sm rejected", "system_id", ss.systemID,
			"status", status, "to", logging.MaskMSISDN(sm.DstAddr))
		if status == StatusInvMsgLen || status == StatusInvDstAdr || status == StatusInvOptParam {
			srv.cfg.Drops.Inc(ingress.ProtoSMPP, "invalid_submit")
		}
		return ss.reply(p, status, nil) == nil
	}
	return ss.reply(p, StatusOK, putCStr(nil, m.ID)) == nil
}

func statusFor(err error) uint32 {
	switch {
	case err == nil:
		return StatusOK
	case errors.Is(err, ingress.ErrBackpressure), errors.Is(err, ingress.ErrRateLimited):
		return StatusThrottled
	case errors.Is(err, ingress.ErrForbidden):
		return StatusInvSrcAdr
	case errors.Is(err, ingress.ErrMalformed):
		return StatusInvOptParam
	case errors.Is(err, ingress.ErrDuplicate):
		return StatusSubmitFail
	}
	return StatusSysErr
}

func (ss *session) toMessage(sm *SM) (*ingress.Message, uint32) {
	if len(sm.ShortMessage) > 0 && sm.TLVs[TagMessagePayload] != nil {
		return nil, StatusInvOptParam
	}
	dst := strings.TrimPrefix(sm.DstAddr, "+")
	if dst == "" || sm.DstTON > 7 || sm.DstNPI > 15 || strings.Trim(dst, "0123456789") != "" {
		return nil, StatusInvDstAdr
	}
	tp, err := ingress.BuildSubmit(ingress.SubmitParams{
		Dest: sms.Address{TON: sm.DstTON, NPI: sm.DstNPI, Digits: dst},
		PID:  sm.ProtocolID, DCS: sm.DataCoding, UDHI: sm.UDHI(),
		SRR: sm.RegisteredDelivery&0x03 != 0, Payload: sm.Payload(),
	})
	if err != nil {
		return nil, StatusInvDstAdr
	}
	return &ingress.Message{
		ID: ingress.NewID(), Protocol: ingress.ProtoSMPP, Sponsor: ss.sponsor,
		Originator: sm.SrcAddr, OriginatorTON: sm.SrcTON, OriginatorNPI: sm.SrcNPI,
		Destination: dst, DestTON: sm.DstTON, DestNPI: sm.DstNPI,
		TPDU: tp, Received: time.Now(),
	}, StatusOK
}
