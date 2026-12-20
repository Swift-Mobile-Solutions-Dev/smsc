package sms

import (
	"errors"
	"fmt"
)

// Validity period formats (TP-VPF).
const (
	VPFNone     uint8 = 0
	VPFEnhanced uint8 = 1
	VPFRelative uint8 = 2
	VPFAbsolute uint8 = 3
)

// Submit is an SMS-SUBMIT TPDU (MS/ESME to SC). The user data is kept as the
// raw octets with the original UDL so PID, DCS, UDHI and binary/OTA payloads
// survive a decode/encode cycle byte-for-byte.
type Submit struct {
	RD, SRR, UDHI, RP bool
	VPF               uint8
	MR                byte
	DA                Address
	PID, DCS          byte
	VP                []byte // raw validity period: 0, 1 or 7 octets per VPF
	UDL               byte
	UD                []byte
}

// Deliver is an SMS-DELIVER TPDU (SC to MS).
type Deliver struct {
	MoreMessagesToSend bool
	LP, SRI, UDHI, RP  bool
	OA                 Address
	PID, DCS           byte
	SCTS               [7]byte // raw service centre time stamp (semi-octets)
	UDL                byte
	UD                 []byte
}

// userDataLen returns the number of octets that a UDL announces. UDL counts
// septets only for uncompressed GSM 7-bit data; otherwise it counts octets
// (TS 23.040 §9.2.3.16, TS 23.038 §4).
func userDataLen(dcs, udl byte) int {
	if a, compressed := DCSAlphabet(dcs); a == AlphabetGSM7 && !compressed {
		return (int(udl)*7 + 7) / 8
	}
	return int(udl)
}

func checkUserData(dcs, udl byte, ud []byte) error {
	a, compressed := DCSAlphabet(dcs)
	septets := a == AlphabetGSM7 && !compressed
	if septets && udl > 160 {
		return errors.New("sms: UDL exceeds 160 septets")
	}
	if !septets && udl > 140 {
		return errors.New("sms: UDL exceeds 140 octets")
	}
	if want := userDataLen(dcs, udl); want != len(ud) {
		return fmt.Errorf("sms: UDL %d implies %d octets, have %d", udl, want, len(ud))
	}
	return nil
}

func vpLen(vpf uint8) (int, error) {
	switch vpf {
	case VPFNone:
		return 0, nil
	case VPFRelative:
		return 1, nil
	case VPFEnhanced, VPFAbsolute:
		return 7, nil
	}
	return 0, errors.New("sms: invalid VPF")
}

// Marshal encodes the TPDU.
func (s *Submit) Marshal() ([]byte, error) {
	n, err := vpLen(s.VPF)
	if err != nil {
		return nil, err
	}
	if len(s.VP) != n {
		return nil, fmt.Errorf("sms: VP has %d octets, VPF %d needs %d", len(s.VP), s.VPF, n)
	}
	if err := checkUserData(s.DCS, s.UDL, s.UD); err != nil {
		return nil, err
	}
	da, err := s.DA.Marshal()
	if err != nil {
		return nil, err
	}
	fo := byte(0x01) | s.VPF<<3
	fo |= flag(s.RD, 0x04) | flag(s.SRR, 0x20) | flag(s.UDHI, 0x40) | flag(s.RP, 0x80)
	out := append([]byte{fo, s.MR}, da...)
	out = append(out, s.PID, s.DCS)
	out = append(out, s.VP...)
	out = append(out, s.UDL)
	return append(out, s.UD...), nil
}

// UnmarshalSubmit decodes an SMS-SUBMIT TPDU.
func UnmarshalSubmit(b []byte) (*Submit, error) {
	if len(b) < 2 || b[0]&0x03 != 0x01 {
		return nil, errors.New("sms: not an SMS-SUBMIT")
	}
	fo := b[0]
	s := &Submit{
		RD: fo&0x04 != 0, VPF: fo >> 3 & 0x03, SRR: fo&0x20 != 0,
		UDHI: fo&0x40 != 0, RP: fo&0x80 != 0, MR: b[1],
	}
	da, n, err := parseAddress(b[2:])
	if err != nil {
		return nil, err
	}
	s.DA = da
	rest := b[2+n:]
	vl, err := vpLen(s.VPF)
	if err != nil {
		return nil, err
	}
	if len(rest) < 2+vl+1 {
		return nil, errors.New("sms: truncated SMS-SUBMIT")
	}
	s.PID, s.DCS = rest[0], rest[1]
	s.VP = append([]byte(nil), rest[2:2+vl]...)
	s.UDL = rest[2+vl]
	s.UD = append([]byte(nil), rest[3+vl:]...)
	if err := checkUserData(s.DCS, s.UDL, s.UD); err != nil {
		return nil, err
	}
	return s, nil
}

// Marshal encodes the TPDU.
func (d *Deliver) Marshal() ([]byte, error) {
	if err := checkUserData(d.DCS, d.UDL, d.UD); err != nil {
		return nil, err
	}
	oa, err := d.OA.Marshal()
	if err != nil {
		return nil, err
	}
	fo := flag(!d.MoreMessagesToSend, 0x04) | flag(d.LP, 0x08) | flag(d.SRI, 0x20) |
		flag(d.UDHI, 0x40) | flag(d.RP, 0x80)
	out := append([]byte{fo}, oa...)
	out = append(out, d.PID, d.DCS)
	out = append(out, d.SCTS[:]...)
	out = append(out, d.UDL)
	return append(out, d.UD...), nil
}

// UnmarshalDeliver decodes an SMS-DELIVER TPDU.
func UnmarshalDeliver(b []byte) (*Deliver, error) {
	if len(b) < 1 || b[0]&0x03 != 0x00 {
		return nil, errors.New("sms: not an SMS-DELIVER")
	}
	fo := b[0]
	d := &Deliver{
		MoreMessagesToSend: fo&0x04 == 0, LP: fo&0x08 != 0, SRI: fo&0x20 != 0,
		UDHI: fo&0x40 != 0, RP: fo&0x80 != 0,
	}
	oa, n, err := parseAddress(b[1:])
	if err != nil {
		return nil, err
	}
	d.OA = oa
	rest := b[1+n:]
	if len(rest) < 2+7+1 {
		return nil, errors.New("sms: truncated SMS-DELIVER")
	}
	d.PID, d.DCS = rest[0], rest[1]
	copy(d.SCTS[:], rest[2:9])
	d.UDL = rest[9]
	d.UD = append([]byte(nil), rest[10:]...)
	if err := checkUserData(d.DCS, d.UDL, d.UD); err != nil {
		return nil, err
	}
	return d, nil
}

func flag(on bool, bit byte) byte {
	if on {
		return bit
	}
	return 0
}
