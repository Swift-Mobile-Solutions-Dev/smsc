// Package mapout is the SS7 MAP P2P egress. It resolves the serving node with
// SendRoutingInfoForSM and then delivers with MT-ForwardSM through an ss7-stp /
// IPX hub bridge, mapping MAP errors to retry classes.
package mapout

import (
	"context"
	"errors"
	"fmt"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress"
	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/queue"
)

// MAP error codes (3GPP TS 29.002 §17.6.1).
const (
	ErrUnknownSubscriber   = 1
	ErrAbsentSubscriberSM  = 6
	ErrCallBarred          = 13
	ErrTeleserviceNotProv  = 11
	ErrFacilityNotSupp     = 21
	ErrSMDeliveryFailure   = 32
	ErrSystemFailure       = 34
	ErrUnexpectedDataValue = 36
)

// SM-DeliveryFailure causes (TS 29.002 SM-EnumeratedDeliveryFailureCause).
const (
	CauseMemoryCapacityExceeded = 0
	CauseEquipmentProtocolError = 1
	CauseEquipmentNotSM         = 2
	CauseUnknownServiceCentre   = 3
	CauseSCCongestion           = 4
	CauseInvalidSMEAddress      = 5
	CauseSubscriberNotSCSub     = 6
)

// Error is a MAP user error or provider failure.
type Error struct {
	Code  int
	Cause int // SM-DeliveryFailure cause when Code == ErrSMDeliveryFailure
}

func (e *Error) Error() string { return fmt.Sprintf("map error %d (cause %d)", e.Code, e.Cause) }

// Routing is the SRI-for-SM result.
type Routing struct {
	IMSI    string
	NodeGT  string // serving MSC / SGSN / MME address
	NodeTyp string
}

// Outcome is the ReportSM-DeliveryStatus value.
type Outcome int

// Outcomes.
const (
	AbsentSubscriber Outcome = iota
	MemoryCapacityExceeded
	SuccessfulTransfer
)

// Client is the MAP bridge to ss7-stp.
type Client interface {
	SRIForSM(ctx context.Context, msisdn, serviceCentre string) (Routing, error)
	MTForwardSM(ctx context.Context, r Routing, serviceCentre, originator string, tpdu []byte) error
	ReportSMDeliveryStatus(ctx context.Context, msisdn, serviceCentre string, o Outcome) error
}

// Sender implements egress.Sender over MAP.
type Sender struct {
	Client        Client
	ServiceCentre string // our SC global title
}

var _ egress.Sender = (*Sender)(nil)

// Send does SRI-for-SM then MT-ForwardSM. AbsentSubscriberSM and
// memoryCapacityExceeded are transient: the subscriber is reported to the HLR
// (ReportSM-DeliveryStatus) so it later issues AlertServiceCentre, and the
// caller's queue retries. Everything else MAP-level is permanent unless it is
// a system failure or congestion.
func (s *Sender) Send(ctx context.Context, d *egress.Delivery) (egress.Result, error) {
	if len(d.TPDU) == 0 {
		return egress.Result{}, egress.Permanentf(nil, "missing tpdu")
	}
	r, err := s.Client.SRIForSM(ctx, d.Destination, s.ServiceCentre)
	if err != nil {
		return s.fail(ctx, d, err, "sri-for-sm")
	}
	if r.IMSI == "" || r.NodeGT == "" {
		return egress.Result{}, egress.Transientf(nil, "incomplete routing info")
	}
	if err := s.Client.MTForwardSM(ctx, r, s.ServiceCentre, d.Originator, d.TPDU); err != nil {
		return s.fail(ctx, d, err, "mt-forwardsm")
	}
	return egress.Result{Delivered: true, RemoteID: r.IMSI}, nil
}

func (s *Sender) fail(ctx context.Context, d *egress.Delivery, err error, op string) (egress.Result, error) {
	var me *Error
	if !errors.As(err, &me) {
		return egress.Result{}, egress.Transientf(err, "%s", op)
	}
	switch me.Code {
	case ErrAbsentSubscriberSM:
		s.report(ctx, d, AbsentSubscriber)
		return egress.Result{}, egress.Transientf(err, "%s: absent subscriber", op)
	case ErrSMDeliveryFailure:
		switch me.Cause {
		case CauseMemoryCapacityExceeded:
			s.report(ctx, d, MemoryCapacityExceeded)
			return egress.Result{}, egress.Transientf(err, "%s: memory capacity exceeded", op)
		case CauseSCCongestion, CauseEquipmentProtocolError:
			return egress.Result{}, egress.Transientf(err, "%s: delivery failure", op)
		}
		return egress.Result{}, egress.Permanentf(err, "%s: delivery failure", op)
	case ErrSystemFailure:
		return egress.Result{}, egress.Transientf(err, "%s: system failure", op)
	}
	return egress.Result{}, egress.Permanentf(err, "%s: map error", op)
}

// report is best effort; it must not mask the delivery error.
func (s *Sender) report(ctx context.Context, d *egress.Delivery, o Outcome) {
	_ = s.Client.ReportSMDeliveryStatus(ctx, d.Destination, s.ServiceCentre, o)
}

// HandleAlertServiceCentre services an inbound AlertServiceCentre by making the
// subscriber's queued messages immediately due.
func HandleAlertServiceCentre(ctx context.Context, q *queue.Queue, msisdn, imsi string) (int, error) {
	return q.AlertServiceCentre(ctx, msisdn, imsi)
}
