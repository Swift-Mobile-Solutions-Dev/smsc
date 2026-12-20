package sms

import "errors"

// OTA identifiers (TS 23.040 §9.2.3.9 and TS 23.048).
const (
	PIDSIMDataDownload byte = 0x7F
	IEICommandPacket   byte = 0x70 // command packet identifier IE in the UDH
	IEIResponsePacket  byte = 0x71
)

// IsOTA reports whether a message looks like a SIM Toolkit / OTA command
// packet (SIM data download PID, or a TS 23.048 command packet UDH IE).
// Classification never alters the message; OTA payloads must be forwarded as
// the raw UD with PID and DCS untouched.
func IsOTA(pid byte, h UDH) bool {
	if pid == PIDSIMDataDownload {
		return true
	}
	for _, ie := range h {
		if ie.ID == IEICommandPacket || ie.ID == IEIResponsePacket {
			return true
		}
	}
	return false
}

// CommandPacket is the parsed TS 23.048 §5 command packet security header.
// It is informational: forwarding paths must use the original octets.
type CommandPacket struct {
	CPL     uint16
	CHL     uint8
	SPI     [2]byte
	KIc     byte
	KID     byte
	TAR     [3]byte
	Counter [5]byte
	PCNTR   byte
	RCCCDS  []byte // RC/CC/DS (checksum or signature), length CHL-13
	Secured []byte // the (possibly ciphered) secured data
}

const cmdHeaderFixed = 13 // SPI(2) KIc KID TAR(3) CNTR(5) PCNTR

// ParseCommandPacket decodes a command packet payload (UD after the UDH,
// reassembled across segments). It validates lengths and never panics.
func ParseCommandPacket(p []byte) (*CommandPacket, error) {
	if len(p) < 3 {
		return nil, errors.New("sms: command packet too short")
	}
	c := &CommandPacket{CPL: uint16(p[0])<<8 | uint16(p[1]), CHL: p[2]}
	if int(c.CPL) != len(p)-2 {
		return nil, errors.New("sms: CPL does not match packet length")
	}
	chl := int(c.CHL)
	if chl < cmdHeaderFixed || 3+chl > len(p) {
		return nil, errors.New("sms: invalid command header length")
	}
	h := p[3 : 3+chl]
	copy(c.SPI[:], h[0:2])
	c.KIc, c.KID = h[2], h[3]
	copy(c.TAR[:], h[4:7])
	copy(c.Counter[:], h[7:12])
	c.PCNTR = h[12]
	c.RCCCDS = append([]byte(nil), h[cmdHeaderFixed:]...)
	c.Secured = append([]byte(nil), p[3+chl:]...)
	return c, nil
}
