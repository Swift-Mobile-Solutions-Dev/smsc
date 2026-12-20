// Package mapin accepts MAP MO-ForwardSM (v1/v2/v3) transactions forwarded by
// ss7-stp. The bridge speaks length-prefixed JSON over TCP (optionally TLS):
// each frame is a 4-byte big-endian length followed by one JSON document.
// Binary fields (SM-RP-DA, SM-RP-OA, SM-RP-UI) are hex encoded so the raw
// TPDU, RP addresses and TON/NPI survive untouched.
package mapin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/logging"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/ingress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/pkg/sms"
)

// MaxFrame bounds a bridge frame.
const MaxFrame = 64 * 1024

// MAP error codes (3GPP TS 29.002 §17.6.1) returned on rejection.
const (
	ErrUnknownSubscriber   = 1
	ErrCallBarred          = 13
	ErrFacilityNotSupp     = 21
	ErrSMDeliveryFailure   = 32
	ErrSystemFailure       = 34
	ErrDataMissing         = 35
	ErrUnexpectedDataValue = 36
)

var errNames = map[int]string{
	ErrUnknownSubscriber: "unknownSubscriber", ErrCallBarred: "callBarred", ErrFacilityNotSupp: "facilityNotSupported",
	ErrSMDeliveryFailure: "sm-DeliveryFailure", ErrSystemFailure: "systemFailure", ErrDataMissing: "dataMissing",
	ErrUnexpectedDataValue: "unexpectedDataValue",
}

// Request is a MO-ForwardSM invoke from ss7-stp.
type Request struct {
	InvokeID uint32 `json:"invoke_id"`
	Version  int    `json:"version"`  // MAP application-context version 1..3
	SMRPDA   string `json:"sm_rp_da"` // hex: service centre address (TOA + BCD)
	SMRPOA   string `json:"sm_rp_oa"` // hex: originating MSISDN (TOA + BCD)
	SMRPUI   string `json:"sm_rp_ui"` // hex: SMS-SUBMIT TPDU
	IMSI     string `json:"imsi"`
	MSISDN   string `json:"msisdn"` // used when sm_rp_oa is absent
}

// Response is MO-ForwardSM-Res or a MAP error.
type Response struct {
	InvokeID  uint32 `json:"invoke_id"`
	Result    string `json:"result"` // "ok" or "error"
	ErrorCode int    `json:"error_code,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Config configures a Server.
type Config struct {
	Sink    ingress.Sink
	Sponsor string        // sponsor the ss7-stp bridge acts for
	Peers   ingress.Peers // fail-closed: only these ss7-stp addresses may connect
	TLS     *tls.Config
	// IdleTimeout closes quiet bridge connections (default 5m).
	IdleTimeout time.Duration
	Logger      *slog.Logger
	Drops       *ingress.Drops
}

// Server is the MAP bridge listener.
type Server struct {
	cfg Config

	mu     sync.Mutex
	ln     net.Listener
	closed bool
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

// NewServer validates cfg.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Sink == nil || cfg.Sponsor == "" {
		return nil, errors.New("mapin: Sink and Sponsor are required")
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Drops == nil {
		cfg.Drops = &ingress.Drops{}
	}
	return &Server{cfg: cfg, conns: map[net.Conn]struct{}{}}, nil
}

// Serve accepts bridge connections until Close.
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
		if !s.cfg.Peers.Contains(ingress.AddrOf(c.RemoteAddr())) {
			s.cfg.Drops.Inc(ingress.ProtoMAP, "peer_not_allowed")
			c.Close()
			continue
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			c.Close()
			return nil
		}
		s.conns[c] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.serveConn(c)
	}
}

// Close stops the listener and open connections.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	if s.ln != nil {
		s.ln.Close()
	}
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *Server) serveConn(c net.Conn) {
	defer func() {
		if r := recover(); r != nil {
			s.cfg.Drops.Inc(ingress.ProtoMAP, "panic")
		}
		c.Close()
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
		s.wg.Done()
	}()
	for {
		_ = c.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
		frame, err := ReadFrame(c)
		if err != nil {
			if errors.Is(err, errFrameSize) {
				s.cfg.Drops.Inc(ingress.ProtoMAP, "bad_frame")
			}
			return
		}
		resp := s.process(frame)
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if WriteFrame(c, resp) != nil {
			return
		}
	}
}

var errFrameSize = errors.New("mapin: invalid frame length")

// ReadFrame reads one length-prefixed frame.
func ReadFrame(r io.Reader) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n == 0 || n > MaxFrame {
		return nil, errFrameSize
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

// WriteFrame writes one length-prefixed frame.
func WriteFrame(w io.Writer, b []byte) error {
	buf := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(b)), uint32(len(b)))
	_, err := w.Write(append(buf, b...))
	return err
}

func (s *Server) process(frame []byte) []byte {
	var req Request
	dec := json.NewDecoder(bytes.NewReader(frame))
	if err := dec.Decode(&req); err != nil {
		s.cfg.Drops.Inc(ingress.ProtoMAP, "malformed")
		return encode(Response{Result: "error", ErrorCode: ErrUnexpectedDataValue, Error: errNames[ErrUnexpectedDataValue]})
	}
	m, code := s.toMessage(&req)
	if code == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := s.cfg.Sink.Accept(ctx, m)
		cancel()
		code = mapError(err)
		if err != nil && code == ErrSystemFailure {
			s.cfg.Logger.Warn("map mo-forwardsm rejected", "invoke_id", req.InvokeID, "err", logging.Redact(err.Error()))
		}
	} else {
		s.cfg.Drops.Inc(ingress.ProtoMAP, "invalid_message")
	}
	if code != 0 {
		return encode(Response{InvokeID: req.InvokeID, Result: "error", ErrorCode: code, Error: errNames[code]})
	}
	return encode(Response{InvokeID: req.InvokeID, Result: "ok"})
}

func encode(r Response) []byte {
	b, _ := json.Marshal(r)
	return b
}

func mapError(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, ingress.ErrForbidden):
		return ErrCallBarred
	case errors.Is(err, ingress.ErrMalformed):
		return ErrUnexpectedDataValue
	case errors.Is(err, ingress.ErrDuplicate):
		return 0 // retransmission of an already accepted invoke
	}
	return ErrSystemFailure // backpressure, rate limiting, queue faults
}

// ParseAddressString decodes a MAP AddressString (TOA octet + BCD digits).
func ParseAddressString(b []byte) (ton, npi uint8, digits string, err error) {
	if len(b) < 2 || len(b) > 11 || b[0]&0x80 == 0 {
		return 0, 0, "", errors.New("mapin: invalid AddressString")
	}
	var sb strings.Builder
	const alpha = "0123456789*#abc"
	for _, o := range b[1:] {
		for i, nib := range []byte{o & 0x0F, o >> 4} {
			if nib == 0x0F && i == 1 {
				continue // filler
			}
			if int(nib) >= len(alpha) {
				return 0, 0, "", errors.New("mapin: invalid BCD digit")
			}
			sb.WriteByte(alpha[nib])
		}
	}
	return b[0] >> 4 & 7, b[0] & 0x0F, sb.String(), nil
}

func (s *Server) toMessage(r *Request) (*ingress.Message, int) {
	if r.Version < 1 || r.Version > 3 {
		return nil, ErrFacilityNotSupp
	}
	if r.SMRPUI == "" || r.SMRPDA == "" || (r.SMRPOA == "" && r.MSISDN == "") {
		return nil, ErrDataMissing
	}
	ui, err1 := hex.DecodeString(r.SMRPUI)
	da, err2 := hex.DecodeString(r.SMRPDA)
	oa, err3 := hex.DecodeString(r.SMRPOA)
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, ErrUnexpectedDataValue
	}
	if _, _, _, err := ParseAddressString(da); err != nil {
		return nil, ErrUnexpectedDataValue
	}
	sub, err := sms.UnmarshalSubmit(ui)
	if err != nil || sub.DA.TON == sms.TONAlphanumeric || sub.DA.Digits == "" {
		return nil, ErrUnexpectedDataValue
	}
	m := &ingress.Message{
		Protocol: ingress.ProtoMAP, Sponsor: s.cfg.Sponsor, IMSI: r.IMSI,
		Destination: sub.DA.Digits, DestTON: sub.DA.TON, DestNPI: sub.DA.NPI,
		TPDU: ui, RPDA: da, RPOA: oa, Received: time.Now(),
	}
	// The key binds the subscriber identity (IMSI, RP-OA/MSISDN) and RP-DA to
	// the invoke ID and TPDU, so identical TPDUs from different subscribers
	// never collide while a retransmitted invoke still dedupes.
	h := sha256.New()
	for _, f := range []string{r.IMSI, r.SMRPOA, r.MSISDN, r.SMRPDA, r.SMRPUI} {
		h.Write([]byte(strconv.Itoa(len(f)) + ":" + strings.ToLower(f) + "|"))
	}
	m.DedupeKey = strconv.FormatUint(uint64(r.InvokeID), 10) + "|" + hex.EncodeToString(h.Sum(nil))
	if len(oa) > 0 {
		ton, npi, d, err := ParseAddressString(oa)
		if err != nil {
			return nil, ErrUnexpectedDataValue
		}
		m.Originator, m.OriginatorTON, m.OriginatorNPI = d, ton, npi
	} else {
		m.Originator, m.OriginatorTON, m.OriginatorNPI = strings.TrimPrefix(r.MSISDN, "+"), sms.TONInternat, sms.NPIISDN
	}
	return m, 0
}
