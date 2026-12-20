package sms

import (
	"errors"
	"fmt"
)

// Information element identifiers (TS 23.040 §9.2.3.24).
const (
	IEIConcat8  byte = 0x00 // concatenated SMS, 8-bit reference
	IEIConcat16 byte = 0x08 // concatenated SMS, 16-bit reference
)

// IE is one information element of a User Data Header.
type IE struct {
	ID   byte
	Data []byte
}

// UDH is a parsed User Data Header. Unknown IEs are preserved verbatim.
type UDH []IE

// Concat describes the concatenation IE of a message part.
type Concat struct {
	Ref   uint16
	Total uint8
	Seq   uint8 // 1-based
	Wide  bool  // 16-bit reference number
}

// ParseUDH parses a UDH from data that starts with the UDHL octet. It returns
// the header and the total number of octets consumed (UDHL + 1).
func ParseUDH(data []byte) (UDH, int, error) {
	if len(data) == 0 {
		return nil, 0, errors.New("sms: empty user data, UDHL missing")
	}
	n := int(data[0])
	if n+1 > len(data) {
		return nil, 0, fmt.Errorf("sms: UDHL %d exceeds user data", n)
	}
	body := data[1 : 1+n]
	var h UDH
	for len(body) > 0 {
		if len(body) < 2 {
			return nil, 0, errors.New("sms: truncated information element")
		}
		l := int(body[1])
		if 2+l > len(body) {
			return nil, 0, errors.New("sms: information element overruns UDH")
		}
		h = append(h, IE{ID: body[0], Data: append([]byte(nil), body[2:2+l]...)})
		body = body[2+l:]
	}
	return h, n + 1, nil
}

// Marshal serialises the header including the leading UDHL octet.
func (h UDH) Marshal() ([]byte, error) {
	out := []byte{0}
	for _, ie := range h {
		if len(ie.Data) > 255 {
			return nil, errors.New("sms: information element too long")
		}
		out = append(out, ie.ID, byte(len(ie.Data)))
		out = append(out, ie.Data...)
	}
	if len(out)-1 > 255 {
		return nil, errors.New("sms: UDH too long")
	}
	out[0] = byte(len(out) - 1)
	return out, nil
}

// Concat returns the concatenation IE, if the header carries a valid one.
func (h UDH) Concat() (Concat, bool) {
	for _, ie := range h {
		switch {
		case ie.ID == IEIConcat8 && len(ie.Data) == 3:
			return Concat{Ref: uint16(ie.Data[0]), Total: ie.Data[1], Seq: ie.Data[2]}, true
		case ie.ID == IEIConcat16 && len(ie.Data) == 4:
			return Concat{Ref: uint16(ie.Data[0])<<8 | uint16(ie.Data[1]), Total: ie.Data[2], Seq: ie.Data[3], Wide: true}, true
		}
	}
	return Concat{}, false
}

// NewConcatIE builds a concatenation information element.
func NewConcatIE(c Concat) IE {
	if c.Wide {
		return IE{ID: IEIConcat16, Data: []byte{byte(c.Ref >> 8), byte(c.Ref), c.Total, c.Seq}}
	}
	return IE{ID: IEIConcat8, Data: []byte{byte(c.Ref), c.Total, c.Seq}}
}

// SplitUserData separates a TPDU user data field into its header and payload.
// When udhi is false the whole field is payload. The payload is returned
// without any decoding so binary/OTA content is never altered. For GSM 7-bit
// payloads use HeaderFillBits to find the alignment padding.
func SplitUserData(udhi bool, ud []byte) (UDH, []byte, error) {
	if !udhi {
		return nil, ud, nil
	}
	h, n, err := ParseUDH(ud)
	if err != nil {
		return nil, nil, err
	}
	return h, ud[n:], nil
}

// HeaderFillBits is the number of padding bits that follow a UDH of udhLen
// octets (including UDHL) before the first GSM 7-bit septet.
func HeaderFillBits(udhLen int) int {
	return (7 - (udhLen*8)%7) % 7
}
