package mapout

import (
	"context"
	"errors"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/internal/egress"
)

// MORelayClient is the outbound MAP MO-ForwardSM bridge to ss7-stp. It relays a
// mobile-originated short message to a sponsor's SMSC: RP-DA is serviceCentre,
// RP-OA is originator, and tpdu is the untouched SMS-SUBMIT TPDU.
type MORelayClient interface {
	MOForwardSM(ctx context.Context, serviceCentre, originator, imsi string, tpdu []byte) error
}

// MORelaySender implements egress.Sender by relaying the MO-SMS to the
// sponsor's SMSC over MAP MO-ForwardSM (zero-GT hairpin). It never performs
// SRI-for-SM or MT-ForwardSM: the sponsor's SMSC terminates the message itself.
type MORelaySender struct {
	Client        MORelayClient
	ServiceCentre string // target (sponsor) SMSC global title, RP-DA
}

var _ egress.Sender = (*MORelaySender)(nil)

// Send relays d.TPDU unchanged with d.Originator as RP-OA.
func (s *MORelaySender) Send(ctx context.Context, d *egress.Delivery) (egress.Result, error) {
	switch {
	case len(d.TPDU) == 0:
		return egress.Result{}, egress.Permanentf(nil, "missing tpdu")
	case d.Originator == "":
		return egress.Result{}, egress.Permanentf(nil, "missing originator")
	case s.ServiceCentre == "":
		return egress.Result{}, egress.Permanentf(nil, "missing target smsc gt")
	case s.Client == nil:
		return egress.Result{}, egress.Permanentf(nil, "no map mo relay client")
	}
	if err := s.Client.MOForwardSM(ctx, s.ServiceCentre, d.Originator, d.IMSI, d.TPDU); err != nil {
		return egress.Result{}, classifyMORelay(err)
	}
	return egress.Result{Delivered: true, RemoteID: s.ServiceCentre}, nil
}

// classifyMORelay applies the same retry classes as Sender: system failure,
// SC congestion, equipment protocol error and transport errors are transient;
// every other MAP error is permanent.
func classifyMORelay(err error) error {
	const op = "mo-forwardsm"
	var me *Error
	if !errors.As(err, &me) {
		return egress.Transientf(err, "%s", op)
	}
	switch me.Code {
	case ErrSystemFailure:
		return egress.Transientf(err, "%s: system failure", op)
	case ErrSMDeliveryFailure:
		if me.Cause == CauseSCCongestion || me.Cause == CauseEquipmentProtocolError {
			return egress.Transientf(err, "%s: delivery failure", op)
		}
		return egress.Permanentf(err, "%s: delivery failure", op)
	}
	return egress.Permanentf(err, "%s: map error", op)
}
