// Package egress defines the delivery contract shared by every outbound
// protocol (SMPP, SS7 MAP, HTTPS webhook, SIP MESSAGE) and the dispatcher that
// applies LCR ordering, failover and MT fork policy on top of them.
package egress

import (
	"context"
	"errors"
	"fmt"
)

// Class says whether a failed delivery is worth retrying.
type Class int

// Failure classes.
const (
	// Transient failures may succeed on another peer or later (timeouts,
	// throttling, absent subscriber, memory capacity exceeded).
	Transient Class = iota
	// Permanent failures never succeed (unknown subscriber, invalid
	// destination, CLI policy rejection).
	Permanent
)

// Error is a classified delivery failure.
type Error struct {
	Class  Class
	Reason string
	Err    error
}

func (e *Error) Error() string {
	c := "transient"
	if e.Class == Permanent {
		c = "permanent"
	}
	if e.Err != nil {
		return fmt.Sprintf("egress: %s failure: %s: %v", c, e.Reason, e.Err)
	}
	return fmt.Sprintf("egress: %s failure: %s", c, e.Reason)
}

// Unwrap exposes the cause.
func (e *Error) Unwrap() error { return e.Err }

// Transientf builds a transient error.
func Transientf(cause error, format string, a ...any) *Error {
	return &Error{Class: Transient, Reason: fmt.Sprintf(format, a...), Err: cause}
}

// Permanentf builds a permanent error.
func Permanentf(cause error, format string, a ...any) *Error {
	return &Error{Class: Permanent, Reason: fmt.Sprintf(format, a...), Err: cause}
}

// IsPermanent reports whether err is a permanent failure. Unclassified errors
// are treated as transient.
func IsPermanent(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Class == Permanent
}

// Mode selects the MT delivery target.
type Mode string

// MT fork policies.
const (
	ModeSIM  Mode = "sim"  // deliver to the SIM/handset only
	ModeApp  Mode = "app"  // deliver to the application endpoint only
	ModeBoth Mode = "fork" // deliver to the SIM and fork a copy to the app
)

// Delivery is one message handed to an egress. TPDU, PID, DCS, ESMClass and
// the TON/NPI fields are forwarded untouched so binary OTA payloads survive.
type Delivery struct {
	ID          string
	Sponsor     string
	Ingress     string // protocol the message arrived on
	Originator  string
	OrigTON     uint8
	OrigNPI     uint8
	Destination string // E.164 digits
	DestTON     uint8
	DestNPI     uint8
	IMSI        string
	TPDU        []byte // raw SMS-DELIVER/SUBMIT TPDU
	ESMClass    byte
	PID, DCS    byte
	UDHI        bool
	Payload     []byte // user data octets (short_message)
	OTA         bool   // binary OTA command packet
	Mode        Mode   // MT fork policy; empty means SIM
	Forked      bool   // set by the dispatcher on the app copy of a fork
	// MORelay marks an MO-SMS relay: TPDU is the original SMS-SUBMIT carried
	// verbatim, so it is not aligned to the (possibly rewritten) CLI; the CLI
	// travels as RP-OA instead.
	MORelay bool
}

// Result is a successful hand-off.
type Result struct {
	Peer      string
	RemoteID  string // SMPP message_id / HTTP delivery id; used for DLR correlation
	Delivered bool   // true when the handset/app acknowledged, false if only accepted
}

// Sender delivers a message to one peer.
type Sender interface {
	Send(ctx context.Context, d *Delivery) (Result, error)
}

// SenderFunc adapts a function to Sender.
type SenderFunc func(ctx context.Context, d *Delivery) (Result, error)

// Send implements Sender.
func (f SenderFunc) Send(ctx context.Context, d *Delivery) (Result, error) { return f(ctx, d) }
