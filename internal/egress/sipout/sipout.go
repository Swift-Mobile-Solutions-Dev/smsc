// Package sipout is the SIP MESSAGE (RFC 3428) egress. It delivers an
// application/vnd.3gpp.sms body (RP-DATA wrapping the SMS TPDU, TS 24.341) to
// an IMS core or application server over TCP or TLS, preserving binary OTA
// TPDUs untouched.
package sipout

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress"
)

const (
	maxSCDigits     = 20
	maxResponseSize = 64 << 10 // total bytes read from the next hop
)

// Config configures a Sender.
type Config struct {
	Addr          string      // host:port of the next hop
	TLS           *tls.Config // nil = TCP
	Domain        string      // request/From domain, e.g. "ims.example.net"
	ServiceCentre string      // SC address digits for RP-OA
	Timeout       time.Duration
}

// Sender implements egress.Sender.
type Sender struct{ cfg Config }

var _ egress.Sender = (*Sender)(nil)

// New validates cfg.
func New(cfg Config) (*Sender, error) {
	if cfg.Addr == "" || cfg.Domain == "" {
		return nil, errors.New("sipout: Addr and Domain are required")
	}
	if !digitsOnly(cfg.ServiceCentre) || len(cfg.ServiceCentre) > maxSCDigits {
		return nil, errors.New("sipout: ServiceCentre must be 1-20 digits")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	return &Sender{cfg: cfg}, nil
}

// RPDataMT builds a network-to-MS RP-DATA (MTI 1) carrying tpdu; the RP-OA is
// the service centre address and RP-DA is empty (TS 24.011 §7.3.1.1).
func RPDataMT(mr byte, sc string, tpdu []byte) []byte {
	oa := bcdAddress(sc)
	out := []byte{0x01, mr, byte(len(oa))}
	out = append(out, oa...)
	out = append(out, 0, byte(len(tpdu)))
	return append(out, tpdu...)
}

// bcdAddress encodes TOA (international, ISDN) plus swapped-nibble BCD.
func bcdAddress(digits string) []byte {
	out := []byte{0x91}
	for i := 0; i < len(digits); i += 2 {
		lo := digits[i] - '0'
		hi := byte(0x0F)
		if i+1 < len(digits) {
			hi = digits[i+1] - '0'
		}
		out = append(out, hi<<4|lo&0x0F)
	}
	return out
}

// transport is the Via sent-protocol transport token (RFC 3261 §18.2.1).
func (s *Sender) transport() string {
	if s.cfg.TLS != nil {
		return "TLS"
	}
	return "TCP"
}

func token() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func digitsOnly(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// Send issues one SIP MESSAGE and interprets the final response: 2xx is
// success; 408, 480, 486, 5xx and 600 (busy everywhere) are transient; other
// 4xx and 6xx (e.g. 603 Decline, 604 Does Not Exist Anywhere) are permanent.
func (s *Sender) Send(ctx context.Context, d *egress.Delivery) (egress.Result, error) {
	if !digitsOnly(d.Destination) {
		return egress.Result{}, egress.Permanentf(nil, "invalid destination")
	}
	if len(d.TPDU) == 0 {
		return egress.Result{}, egress.Permanentf(nil, "missing tpdu")
	}
	body := RPDataMT(0, s.cfg.ServiceCentre, d.TPDU)
	callID := token() + "@" + s.cfg.Domain
	msg := fmt.Sprintf("MESSAGE sip:+%s@%s SIP/2.0\r\n"+
		"Via: SIP/2.0/%s %s;branch=z9hG4bK%s\r\n"+
		"Max-Forwards: 70\r\n"+
		"From: <sip:smsc@%s>;tag=%s\r\n"+
		"To: <sip:+%s@%s>\r\n"+
		"Call-ID: %s\r\nCSeq: 1 MESSAGE\r\n"+
		"Content-Type: application/vnd.3gpp.sms\r\n"+
		"Content-Length: %d\r\n\r\n",
		d.Destination, s.cfg.Domain, s.transport(), s.cfg.Domain, token(), s.cfg.Domain, token(),
		d.Destination, s.cfg.Domain, callID, len(body))

	dctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	nd := net.Dialer{}
	var conn net.Conn
	var err error
	if s.cfg.TLS != nil {
		conn, err = (&tls.Dialer{NetDialer: &nd, Config: s.cfg.TLS}).DialContext(dctx, "tcp", s.cfg.Addr)
	} else {
		conn, err = nd.DialContext(dctx, "tcp", s.cfg.Addr)
	}
	if err != nil {
		return egress.Result{}, egress.Transientf(err, "sip connect")
	}
	defer conn.Close()
	deadline, _ := dctx.Deadline()
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(append([]byte(msg), body...)); err != nil {
		return egress.Result{}, egress.Transientf(err, "sip write")
	}
	br := bufio.NewReader(io.LimitReader(conn, maxResponseSize))
	for {
		code, err := readStatus(br)
		if err != nil {
			return egress.Result{}, egress.Transientf(err, "sip response")
		}
		switch {
		case code < 200:
			continue // provisional
		case code < 300:
			return egress.Result{Delivered: true, RemoteID: callID}, nil
		case code == 408 || code == 480 || code == 486 || code == 600 || (code >= 500 && code < 600):
			return egress.Result{}, egress.Transientf(nil, "sip status %d", code)
		}
		return egress.Result{}, egress.Permanentf(nil, "sip status %d", code)
	}
}

// readStatus reads one response head and returns its status code.
func readStatus(br *bufio.Reader) (int, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return 0, err
	}
	f := strings.Fields(line)
	if len(f) < 2 || f[0] != "SIP/2.0" {
		return 0, errors.New("malformed status line")
	}
	code, err := strconv.Atoi(f[1])
	if err != nil || code < 100 || code > 699 {
		return 0, errors.New("invalid status code")
	}
	for { // drain headers
		l, err := br.ReadString('\n')
		if err != nil {
			return 0, err
		}
		if strings.TrimRight(l, "\r\n") == "" {
			return code, nil
		}
	}
}
