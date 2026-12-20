package sip

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/logging"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/pkg/sms"
)

// Credential is a SIP digest user.
type Credential struct {
	Password string
	Sponsor  string
}

// Config configures a Server. Authentication is fail closed: a request is
// served only if its TLS client certificate CN is in CertSponsors, its source
// address is in a sponsor's Peers, or it carries a valid digest for a user in
// Users. Anything else gets 401 (when Users is set) or 403.
type Config struct {
	Sink          ingress.Sink
	Peers         map[string]ingress.Peers // sponsor -> allowed source prefixes
	CertSponsors  map[string]string        // client certificate CN -> sponsor
	Users         map[string]Credential    // digest users
	Realm         string                   // default "smsc"
	TLS           *tls.Config
	IdleTimeout   time.Duration // stream connections, default 2m
	RetryAfter    int           // seconds advertised with 429/503, default 30
	OnReport      func(sponsor string, rp *RP)
	Logger        *slog.Logger
	Drops         *ingress.Drops
	MaxUDPWorkers int // default 256
	// MaxConns and MaxConnsPerIP cap concurrent stream connections (defaults
	// 1024 and 64); over-limit connections are closed and counted as
	// "conn_limit" drops.
	MaxConns      int
	MaxConnsPerIP int
}

// Server is a SIP MESSAGE ingress.
type Server struct {
	cfg      Config
	nonceKey []byte
	nonces   *nonceTracker
	limit    *ingress.ConnLimiter

	mu     sync.Mutex
	closed bool
	closer []func() error
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

// NewServer validates cfg.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Sink == nil {
		return nil, errors.New("sip: Sink is required")
	}
	if cfg.Realm == "" {
		cfg.Realm = "smsc"
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 2 * time.Minute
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
	if cfg.MaxUDPWorkers <= 0 {
		cfg.MaxUDPWorkers = 256
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 1024
	}
	if cfg.MaxConnsPerIP <= 0 {
		cfg.MaxConnsPerIP = 64
	}
	return &Server{
		cfg: cfg, nonceKey: newNonceKey(), nonces: newNonceTracker(),
		limit: ingress.NewConnLimiter(cfg.MaxConns, cfg.MaxConnsPerIP), conns: map[net.Conn]struct{}{},
	}, nil
}

func (s *Server) register(c func() error) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.closer = append(s.closer, c)
	return true
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// Close stops all listeners and connections.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	for _, c := range s.closer {
		c()
	}
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// ServeUDP handles one request per datagram.
func (s *Server) ServeUDP(pc net.PacketConn) error {
	if !s.register(pc.Close) {
		return net.ErrClosed
	}
	sem := make(chan struct{}, s.cfg.MaxUDPWorkers)
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if s.isClosed() {
				return nil
			}
			return err
		}
		pkt := append([]byte(nil), buf[:n]...)
		select {
		case sem <- struct{}{}:
		default:
			s.cfg.Drops.Inc(ingress.ProtoSIP, "overload")
			continue
		}
		s.wg.Add(1)
		go func() {
			defer func() { <-sem; s.wg.Done() }()
			req, err := ParseRequest(pkt)
			if err != nil {
				s.cfg.Drops.Inc(ingress.ProtoSIP, "malformed")
				return // no reliable way to address a reply
			}
			if resp := s.handle(req, ingress.AddrOf(addr), ""); resp != nil {
				_, _ = pc.WriteTo(resp, addr)
			}
		}()
	}
}

// ServeTCP handles stream connections.
func (s *Server) ServeTCP(ln net.Listener) error { return s.serveStream(ln) }

// ServeTLS wraps ln with Config.TLS and serves it.
func (s *Server) ServeTLS(ln net.Listener) error {
	if s.cfg.TLS == nil {
		return errors.New("sip: ServeTLS needs Config.TLS")
	}
	return s.serveStream(tls.NewListener(ln, s.cfg.TLS))
}

func (s *Server) serveStream(ln net.Listener) error {
	if !s.register(ln.Close) {
		return net.ErrClosed
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			if s.isClosed() {
				return nil
			}
			return err
		}
		release, ok := s.limit.Acquire(ingress.AddrOf(c.RemoteAddr()))
		if !ok {
			s.cfg.Drops.Inc(ingress.ProtoSIP, "conn_limit")
			c.Close()
			continue
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			release()
			c.Close()
			return nil
		}
		s.conns[c] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer release()
			s.serveConn(c)
		}()
	}
}

func (s *Server) serveConn(c net.Conn) {
	defer func() {
		if r := recover(); r != nil {
			s.cfg.Drops.Inc(ingress.ProtoSIP, "panic")
		}
		c.Close()
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
		s.wg.Done()
	}()
	cn := ""
	if tc, ok := c.(*tls.Conn); ok {
		_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
		if tc.Handshake() != nil {
			s.cfg.Drops.Inc(ingress.ProtoSIP, "tls_handshake")
			return
		}
		if pc := tc.ConnectionState().PeerCertificates; len(pc) > 0 {
			cn = pc[0].Subject.CommonName
		}
	}
	remote := ingress.AddrOf(c.RemoteAddr())
	br := bufio.NewReader(c)
	for {
		_ = c.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
		req, err := readRequest(br, false)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) && err.Error() != "EOF" && !strings.Contains(err.Error(), "timeout") {
				s.cfg.Drops.Inc(ingress.ProtoSIP, "malformed")
				_, _ = c.Write([]byte("SIP/2.0 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
			}
			return
		}
		resp := s.handle(req, remote, cn)
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Write(resp); err != nil {
			return
		}
	}
}

// authorize returns the sponsor, or a ready-made rejection response.
func (s *Server) authorize(r *Request, remote netip.Addr, certCN string) (string, []byte) {
	if sp, ok := s.cfg.CertSponsors[certCN]; ok && certCN != "" {
		return sp, nil
	}
	for sp, peers := range s.cfg.Peers {
		if peers.Contains(remote) {
			return sp, nil
		}
	}
	now := time.Now()
	if r.Get("authorization") != "" {
		user, res := s.checkDigest(r, remote.String(), now)
		switch res {
		case digestOK:
			return s.cfg.Users[user].Sponsor, nil
		case digestReplay:
			s.cfg.Drops.Inc(ingress.ProtoSIP, "auth_replay")
			return "", r.Response(401, "Unauthorized", challenge(s.cfg.Realm, makeNonce(s.nonceKey, remote.String(), now)))
		}
		s.cfg.Drops.Inc(ingress.ProtoSIP, "auth_failed")
		return "", r.Response(403, "Forbidden")
	}
	if len(s.cfg.Users) > 0 {
		return "", r.Response(401, "Unauthorized", challenge(s.cfg.Realm, makeNonce(s.nonceKey, remote.String(), now)))
	}
	s.cfg.Drops.Inc(ingress.ProtoSIP, "peer_not_allowed")
	return "", r.Response(403, "Forbidden")
}

func (s *Server) handle(r *Request, remote netip.Addr, certCN string) (resp []byte) {
	defer func() {
		if p := recover(); p != nil {
			s.cfg.Drops.Inc(ingress.ProtoSIP, "panic")
			resp = r.Response(500, "Server Internal Error")
		}
	}()
	if r.Method != "MESSAGE" {
		return r.Response(405, "Method Not Allowed", "Allow: MESSAGE")
	}
	if r.Get("call-id") == "" || r.Get("cseq") == "" || r.Get("from") == "" || r.Get("to") == "" || len(r.Header["via"]) == 0 {
		s.cfg.Drops.Inc(ingress.ProtoSIP, "malformed")
		return r.Response(400, "Bad Request")
	}
	sponsor, rej := s.authorize(r, remote, certCN)
	if rej != nil {
		return rej
	}
	ct := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Get("content-type"), ";", 2)[0]))
	var m *ingress.Message
	var err error
	switch ct {
	case "application/vnd.3gpp.sms":
		rp, perr := ParseRP(r.Body)
		if perr != nil {
			s.cfg.Drops.Inc(ingress.ProtoSIP, "malformed_rp")
			return r.Response(400, "Bad Request")
		}
		if rp.MTI != rpDataMSN {
			if s.cfg.OnReport != nil {
				s.cfg.OnReport(sponsor, rp)
			}
			return r.Response(200, "OK")
		}
		m, err = s.fromRPData(r, rp)
	case "text/plain":
		m, err = s.fromText(r)
	default:
		s.cfg.Drops.Inc(ingress.ProtoSIP, "unsupported_media")
		return r.Response(415, "Unsupported Media Type", "Accept: application/vnd.3gpp.sms, text/plain")
	}
	if err != nil {
		s.cfg.Drops.Inc(ingress.ProtoSIP, "invalid_message")
		return r.Response(400, "Bad Request")
	}
	m.Sponsor, m.Protocol, m.Received = sponsor, ingress.ProtoSIP, time.Now()
	m.DedupeKey = dedupeKey(r)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ra := "Retry-After: " + strconv.Itoa(s.cfg.RetryAfter)
	switch err := s.cfg.Sink.Accept(ctx, m); {
	case err == nil:
		return r.Response(202, "Accepted")
	case errors.Is(err, ingress.ErrRateLimited):
		return r.Response(429, "Too Many Requests", ra)
	case errors.Is(err, ingress.ErrBackpressure):
		return r.Response(503, "Service Unavailable", ra)
	case errors.Is(err, ingress.ErrForbidden):
		return r.Response(403, "Forbidden")
	case errors.Is(err, ingress.ErrMalformed):
		return r.Response(400, "Bad Request")
	case errors.Is(err, ingress.ErrDuplicate):
		return r.Response(200, "OK")
	default:
		s.cfg.Logger.Error("sip sink failure", "err", logging.Redact(err.Error()))
		return r.Response(503, "Service Unavailable", ra)
	}
}

// dedupeKey identifies a request across retransmissions (RFC 3261 Timer E):
// Call-ID, CSeq, From tag and a body hash.
func dedupeKey(r *Request) string {
	from := r.Get("from")
	tag := ""
	if i := strings.Index(strings.ToLower(from), ";tag="); i >= 0 {
		tag, _, _ = strings.Cut(from[i+5:], ";")
	}
	bh := sha256.Sum256(r.Body)
	return r.Get("call-id") + "|" + r.Get("cseq") + "|" + tag + "|" + hex.EncodeToString(bh[:])
}

// originator prefers P-Asserted-Identity over From.
func originator(r *Request) string {
	for _, h := range []string{"p-asserted-identity", "from"} {
		for _, v := range r.Header[h] {
			if u := userPart(v); u != "" {
				return u
			}
		}
	}
	return ""
}

func (s *Server) fromRPData(r *Request, rp *RP) (*ingress.Message, error) {
	sub, err := sms.UnmarshalSubmit(rp.UD)
	if err != nil {
		return nil, err
	}
	if sub.DA.TON == sms.TONAlphanumeric || sub.DA.Digits == "" {
		return nil, errors.New("sip: bad destination")
	}
	return &ingress.Message{
		Originator: strings.TrimPrefix(originator(r), "+"), OriginatorTON: sms.TONInternat, OriginatorNPI: sms.NPIISDN,
		Destination: sub.DA.Digits, DestTON: sub.DA.TON, DestNPI: sub.DA.NPI,
		TPDU: rp.UD, RPOA: rp.OA, RPDA: rp.DA,
	}, nil
}

func (s *Server) fromText(r *Request) (*ingress.Message, error) {
	dst := userPart(r.URI)
	ton := sms.TONNational
	if strings.HasPrefix(dst, "+") {
		ton = sms.TONInternat
		dst = dst[1:]
	}
	if dst == "" || strings.Trim(dst, "0123456789") != "" {
		return nil, errors.New("sip: bad destination")
	}
	payload, dcs, err := ingress.TextPayload(string(r.Body))
	if err != nil {
		return nil, err
	}
	tp, err := ingress.BuildSubmit(ingress.SubmitParams{
		Dest: sms.Address{TON: ton, NPI: sms.NPIISDN, Digits: dst}, DCS: dcs, Payload: payload,
	})
	if err != nil {
		return nil, err
	}
	return &ingress.Message{
		Originator: strings.TrimPrefix(originator(r), "+"), OriginatorTON: sms.TONInternat, OriginatorNPI: sms.NPIISDN,
		Destination: dst, DestTON: ton, DestNPI: sms.NPIISDN, TPDU: tp,
	}, nil
}
