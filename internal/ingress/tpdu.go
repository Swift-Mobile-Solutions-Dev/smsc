package ingress

import (
	"errors"
	"fmt"

	"github.com/Swift-Mobile-Solutions-Dev/smsc/pkg/sms"
)

// SubmitParams describe an SMS-SUBMIT to be built from protocol fields.
type SubmitParams struct {
	Dest    sms.Address
	PID     byte
	DCS     byte
	UDHI    bool
	SRR     bool // status report request
	MR      byte
	Payload []byte // user data as received (see BuildSubmit)
}

// BuildSubmit encodes an SMS-SUBMIT TPDU. For uncompressed GSM 7-bit DCS and no
// UDHI the payload is unpacked septets (as SMPP carries them) and gets packed.
// With UDHI the payload is taken as already packed user data including the
// header; UDL is then derived from the octet count. For all other alphabets the
// payload is the raw user data and UDL is its length in octets.
func BuildSubmit(p SubmitParams) ([]byte, error) {
	s := &sms.Submit{SRR: p.SRR, UDHI: p.UDHI, MR: p.MR, DA: p.Dest, PID: p.PID, DCS: p.DCS}
	alpha, compressed := sms.DCSAlphabet(p.DCS)
	switch {
	case alpha == sms.AlphabetGSM7 && !compressed && !p.UDHI:
		if len(p.Payload) > 160 {
			return nil, fmt.Errorf("%w: GSM 7-bit payload exceeds 160 septets", ErrMalformed)
		}
		for _, c := range p.Payload {
			if c > 0x7F {
				return nil, fmt.Errorf("%w: GSM 7-bit payload has octet above 0x7F", ErrMalformed)
			}
		}
		s.UDL = byte(len(p.Payload))
		s.UD = sms.PackSeptets(p.Payload, 0)
	case alpha == sms.AlphabetGSM7 && !compressed:
		if len(p.Payload) > 140 {
			return nil, fmt.Errorf("%w: user data exceeds 140 octets", ErrMalformed)
		}
		s.UD = append([]byte(nil), p.Payload...)
		s.UDL = byte(len(p.Payload) * 8 / 7)
	default:
		if len(p.Payload) > 140 {
			return nil, fmt.Errorf("%w: user data exceeds 140 octets", ErrMalformed)
		}
		s.UD = append([]byte(nil), p.Payload...)
		s.UDL = byte(len(p.Payload))
	}
	out, err := s.Marshal()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	return out, nil
}

// TextPayload encodes text as GSM 7-bit septets (DCS 0x00) when possible,
// otherwise UCS-2 (DCS 0x08).
func TextPayload(text string) (payload []byte, dcs byte, err error) {
	if text == "" {
		return nil, 0, errors.New("ingress: empty text")
	}
	if sms.IsGSM7(text) {
		p, err := sms.EncodeGSM7(text)
		return p, 0x00, err
	}
	return sms.EncodeUCS2(text), 0x08, nil
}
