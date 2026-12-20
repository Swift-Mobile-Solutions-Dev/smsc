package sms

import (
	"errors"
	"fmt"
	"unicode/utf16"
)

// Part is the user-data portion of one TPDU: DCS, UDHI, UDL and the raw UD.
type Part struct {
	DCS  byte
	UDHI bool
	UDL  byte
	UD   []byte
}

const (
	maxSeptets = 160
	maxOctets  = 140
	maxParts   = 255
)

// Segment encodes text into one or more parts, using GSM 7-bit when possible
// and UCS-2 otherwise. Multi-part messages carry a concatenation UDH with an
// 8-bit reference, or a 16-bit one when wide is true.
func Segment(text string, ref uint16, wide bool) ([]Part, error) {
	if IsGSM7(text) {
		sep, err := EncodeGSM7(text)
		if err != nil {
			return nil, err
		}
		if len(sep) <= maxSeptets {
			return []Part{{DCS: DCSGSM7, UDL: byte(len(sep)), UD: PackSeptets(sep, 0)}}, nil
		}
		return segmentGSM7(sep, ref, wide)
	}
	units := utf16.Encode([]rune(text))
	if len(units)*2 <= maxOctets {
		return []Part{{DCS: DCSUCS2, UDL: byte(len(units) * 2), UD: EncodeUCS2(text)}}, nil
	}
	return segmentUCS2(units, ref, wide)
}

func udhBytes(ref uint16, total, seq int, wide bool) []byte {
	b, _ := UDH{NewConcatIE(Concat{Ref: ref, Total: uint8(total), Seq: uint8(seq), Wide: wide})}.Marshal()
	return b
}

func segmentGSM7(sep []byte, ref uint16, wide bool) ([]Part, error) {
	hl := len(udhBytes(ref, 0, 0, wide))
	fill := HeaderFillBits(hl)
	hdrSeptets := (hl*8 + fill) / 7
	capacity := maxSeptets - hdrSeptets
	var chunks [][]byte
	for len(sep) > 0 {
		n := min(capacity, len(sep))
		if n < len(sep) && sep[n-1] == escapeSeptet {
			n-- // never split an escape pair
		}
		chunks = append(chunks, sep[:n])
		sep = sep[n:]
	}
	if len(chunks) > maxParts {
		return nil, errors.New("sms: message needs more than 255 parts")
	}
	parts := make([]Part, len(chunks))
	for i, c := range chunks {
		ud := append(udhBytes(ref, len(chunks), i+1, wide), PackSeptets(c, fill)...)
		parts[i] = Part{DCS: DCSGSM7, UDHI: true, UDL: byte(hdrSeptets + len(c)), UD: ud}
	}
	return parts, nil
}

func segmentUCS2(units []uint16, ref uint16, wide bool) ([]Part, error) {
	capacity := (maxOctets - len(udhBytes(ref, 0, 0, wide))) / 2
	var chunks [][]uint16
	for len(units) > 0 {
		n := min(capacity, len(units))
		if n < len(units) && utf16.IsSurrogate(rune(units[n-1])) && units[n-1] < 0xDC00 {
			n-- // never split a surrogate pair
		}
		chunks = append(chunks, units[:n])
		units = units[n:]
	}
	if len(chunks) > maxParts {
		return nil, errors.New("sms: message needs more than 255 parts")
	}
	parts := make([]Part, len(chunks))
	for i, c := range chunks {
		ud := udhBytes(ref, len(chunks), i+1, wide)
		for _, u := range c {
			ud = append(ud, byte(u>>8), byte(u))
		}
		parts[i] = Part{DCS: DCSUCS2, UDHI: true, UDL: byte(len(ud)), UD: ud}
	}
	return parts, nil
}

// Header returns the part's UDH (nil when there is none) and raw payload.
func (p Part) Header() (UDH, []byte, error) {
	return SplitUserData(p.UDHI, p.UD)
}

// Text decodes the part's payload according to its DCS. Binary (8-bit) and
// compressed payloads are rejected; use Header to access their raw payload.
func (p Part) Text() (string, error) {
	alpha, compressed := DCSAlphabet(p.DCS)
	if compressed {
		return "", errors.New("sms: compressed user data is not supported")
	}
	if want := userDataLen(p.DCS, p.UDL); want != len(p.UD) {
		return "", fmt.Errorf("sms: UDL %d implies %d octets, have %d", p.UDL, want, len(p.UD))
	}
	hdrLen := 0
	if p.UDHI {
		_, n, err := ParseUDH(p.UD)
		if err != nil {
			return "", err
		}
		hdrLen = n
	}
	switch alpha {
	case AlphabetGSM7:
		fill, hdrSeptets := 0, 0
		if p.UDHI {
			fill = HeaderFillBits(hdrLen)
			hdrSeptets = (hdrLen*8 + fill) / 7
		}
		if int(p.UDL) < hdrSeptets {
			return "", errors.New("sms: UDL shorter than UDH")
		}
		sep, err := UnpackSeptets(p.UD[hdrLen:], int(p.UDL)-hdrSeptets, fill)
		if err != nil {
			return "", err
		}
		return DecodeGSM7(sep)
	case AlphabetUCS2:
		return DecodeUCS2(p.UD[hdrLen:])
	}
	return "", errors.New("sms: 8-bit data is binary, not text")
}

// order validates concatenation metadata and returns the parts by sequence.
func order(parts []Part) ([]Part, error) {
	if len(parts) == 0 {
		return nil, errors.New("sms: no parts")
	}
	if len(parts) == 1 {
		if h, _, err := parts[0].Header(); err != nil {
			return nil, err
		} else if _, ok := h.Concat(); !ok {
			return parts, nil
		}
	}
	out := make([]Part, len(parts))
	var first Concat
	for i, p := range parts {
		h, _, err := p.Header()
		if err != nil {
			return nil, err
		}
		c, ok := h.Concat()
		if !ok {
			return nil, errors.New("sms: part lacks concatenation header")
		}
		if i == 0 {
			first = c
			if int(c.Total) != len(parts) {
				return nil, fmt.Errorf("sms: have %d of %d parts", len(parts), c.Total)
			}
		} else if c.Ref != first.Ref || c.Total != first.Total {
			return nil, errors.New("sms: parts belong to different messages")
		}
		if c.Seq < 1 || int(c.Seq) > len(parts) || out[c.Seq-1].UD != nil {
			return nil, fmt.Errorf("sms: invalid or duplicate part sequence %d", c.Seq)
		}
		out[c.Seq-1] = p
	}
	return out, nil
}

// AssembleText reassembles a (possibly concatenated) text message.
func AssembleText(parts []Part) (string, error) {
	ordered, err := order(parts)
	if err != nil {
		return "", err
	}
	var out []byte
	for _, p := range ordered {
		t, err := p.Text()
		if err != nil {
			return "", err
		}
		out = append(out, t...)
	}
	return string(out), nil
}

// AssembleBinary concatenates the raw payloads of a binary (8-bit) message.
func AssembleBinary(parts []Part) ([]byte, error) {
	ordered, err := order(parts)
	if err != nil {
		return nil, err
	}
	var out []byte
	for _, p := range ordered {
		_, payload, err := p.Header()
		if err != nil {
			return nil, err
		}
		out = append(out, payload...)
	}
	return out, nil
}

// SegmentBinary splits a binary payload into 8-bit data parts, each carrying a
// concatenation UDH when more than one part is needed. The payload is copied
// unmodified.
func SegmentBinary(dcs byte, payload []byte, ref uint16, wide bool) ([]Part, error) {
	if a, _ := DCSAlphabet(dcs); a != AlphabetBinary8 {
		return nil, errors.New("sms: DCS is not 8-bit data")
	}
	if len(payload) <= maxOctets {
		return []Part{{DCS: dcs, UDL: byte(len(payload)), UD: append([]byte(nil), payload...)}}, nil
	}
	capacity := maxOctets - len(udhBytes(ref, 0, 0, wide))
	total := (len(payload) + capacity - 1) / capacity
	if total > maxParts {
		return nil, errors.New("sms: message needs more than 255 parts")
	}
	parts := make([]Part, 0, total)
	for i := 0; i < total; i++ {
		end := min((i+1)*capacity, len(payload))
		ud := append(udhBytes(ref, total, i+1, wide), payload[i*capacity:end]...)
		parts = append(parts, Part{DCS: dcs, UDHI: true, UDL: byte(len(ud)), UD: ud})
	}
	return parts, nil
}
