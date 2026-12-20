package sip

import (
	"errors"
	"fmt"
)

// RP message type indicators, MS to network direction (TS 24.011 §8.2.2).
const (
	rpDataMSN  = 0
	rpAckMSN   = 2
	rpErrorMSN = 4
)

// RP is a decoded relay-layer message.
type RP struct {
	MTI   byte
	MR    byte
	OA    []byte // raw RP-OA value (type-of-number octet + BCD), empty for MO from a UE
	DA    []byte // raw RP-DA value (service centre address)
	UD    []byte // RP-User-Data: the SMS TPDU
	Cause []byte // RP-ERROR cause
}

// ParseRP decodes an MS-to-network RP-DATA, RP-ACK or RP-ERROR.
func ParseRP(b []byte) (*RP, error) {
	if len(b) < 2 {
		return nil, errors.New("rp: truncated")
	}
	rp := &RP{MTI: b[0] & 0x07, MR: b[1]}
	rest := b[2:]
	lv := func() ([]byte, error) {
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
			return nil, errors.New("rp: truncated length-value")
		}
		v := rest[1 : 1+int(rest[0])]
		rest = rest[1+int(rest[0]):]
		return v, nil
	}
	var err error
	switch rp.MTI {
	case rpDataMSN:
		if rp.OA, err = lv(); err != nil {
			return nil, err
		}
		if rp.DA, err = lv(); err != nil {
			return nil, err
		}
		if rp.UD, err = lv(); err != nil {
			return nil, err
		}
		if len(rp.UD) == 0 {
			return nil, errors.New("rp: empty RP-User-Data")
		}
	case rpAckMSN:
		rp.UD, err = optUD(rest)
	case rpErrorMSN:
		if rp.Cause, err = lv(); err != nil {
			return nil, err
		}
		rp.UD, err = optUD(rest)
	default:
		return nil, fmt.Errorf("rp: unsupported MTI %d", rp.MTI)
	}
	if err != nil {
		return nil, err
	}
	return rp, nil
}

// optUD parses the optional "IEI 0x41, length, TPDU" element.
func optUD(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, nil
	}
	if b[0] != 0x41 || len(b) < 2 || len(b) < 2+int(b[1]) {
		return nil, errors.New("rp: bad optional RP-User-Data")
	}
	return b[2 : 2+int(b[1])], nil
}

// KindName names the RP message for callbacks and logs.
func (r *RP) KindName() string {
	switch r.MTI {
	case rpDataMSN:
		return "RP-DATA"
	case rpAckMSN:
		return "RP-ACK"
	}
	return "RP-ERROR"
}

// MarshalRPData builds an MS-to-network RP-DATA (used by tests and clients).
func MarshalRPData(mr byte, oa, da, tpdu []byte) []byte {
	out := []byte{rpDataMSN, mr, byte(len(oa))}
	out = append(out, oa...)
	out = append(out, byte(len(da)))
	out = append(out, da...)
	out = append(out, byte(len(tpdu)))
	return append(out, tpdu...)
}
