package egress

import (
	"strings"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/pkg/sms"
)

// alignTPDU makes the TP-OA of an MT SMS-DELIVER TPDU agree with the CLI the
// sponsor policy permitted, so the handset or app never sees a sender that the
// policy did not approve. d is already a private copy (see applyCLI).
//
//   - no TPDU: nothing to align (SMPP builds from the Delivery fields).
//   - not a valid SMS-DELIVER (an MT TPDU must be one): rejected permanently.
//   - TP-OA differs from the permitted originator: rejected permanently,
//     unless the policy rewrote the CLI, in which case TP-OA (digits, TON,
//     NPI) is replaced in the copied TPDU.
//
// PID, DCS, UDHI, UDL, SCTS and user data are preserved byte-for-byte.
func alignTPDU(d *Delivery, rewritten bool) error {
	if len(d.TPDU) == 0 {
		return nil
	}
	dl, err := sms.UnmarshalDeliver(d.TPDU)
	if err != nil {
		return Permanentf(err, "tpdu is not a valid SMS-DELIVER")
	}
	want := strings.TrimPrefix(d.Originator, "+")
	if !rewritten {
		if !strings.EqualFold(dl.OA.Digits, want) {
			return Permanentf(nil, "tpdu originator does not match permitted CLI")
		}
		return nil
	}
	dl.OA = sms.Address{TON: d.OrigTON, NPI: d.OrigNPI, Digits: want}
	out, err := dl.Marshal()
	if err != nil {
		return Permanentf(err, "tpdu originator rewrite")
	}
	d.TPDU = out
	return nil
}
