// Package smpp implements SMPP v3.4 / v5.0 framing, a session-state-machine
// server that feeds submit_sm into an ingress.Sink, and a small client.
package smpp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Command IDs.
const (
	CmdGenericNack    uint32 = 0x80000000
	CmdBindReceiver   uint32 = 0x00000001
	CmdBindTransmit   uint32 = 0x00000002
	CmdSubmitSM       uint32 = 0x00000004
	CmdDeliverSM      uint32 = 0x00000005
	CmdUnbind         uint32 = 0x00000006
	CmdBindTransceive uint32 = 0x00000009
	CmdEnquireLink    uint32 = 0x00000015
	respBit           uint32 = 0x80000000
)

// Command status values.
const (
	StatusOK          uint32 = 0x00
	StatusInvMsgLen   uint32 = 0x01
	StatusInvCmdLen   uint32 = 0x02
	StatusInvCmdID    uint32 = 0x03
	StatusInvBndSts   uint32 = 0x04
	StatusAlreadyBnd  uint32 = 0x05
	StatusSysErr      uint32 = 0x08
	StatusInvSrcAdr   uint32 = 0x0A
	StatusInvDstAdr   uint32 = 0x0B
	StatusBindFail    uint32 = 0x0D
	StatusInvPasswd   uint32 = 0x0E
	StatusInvESMClass uint32 = 0x43
	StatusSubmitFail  uint32 = 0x45
	StatusThrottled   uint32 = 0x58
	StatusInvOptParam uint32 = 0xC4
)

// TLV tags used here.
const (
	TagMessagePayload uint16 = 0x0424
	TagSCInterfaceVer uint16 = 0x0210
)

// MaxPDU bounds command_length so a hostile peer cannot force big allocations.
const MaxPDU = 64 * 1024

const headerLen = 16

// PDU is a decoded SMPP PDU.
type PDU struct {
	Command  uint32
	Status   uint32
	Sequence uint32
	Body     []byte
}

// ReadPDU reads one PDU. A command_length outside [16, MaxPDU] is returned as
// *LengthError: the stream cannot be resynchronised after it.
func ReadPDU(r io.Reader) (*PDU, error) {
	var h [headerLen]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[0:])
	p := &PDU{
		Command: binary.BigEndian.Uint32(h[4:]), Status: binary.BigEndian.Uint32(h[8:]),
		Sequence: binary.BigEndian.Uint32(h[12:]),
	}
	if n < headerLen || n > MaxPDU {
		return p, &LengthError{n}
	}
	p.Body = make([]byte, n-headerLen)
	if _, err := io.ReadFull(r, p.Body); err != nil {
		return nil, err
	}
	return p, nil
}

// LengthError reports an invalid command_length.
type LengthError struct{ Length uint32 }

func (e *LengthError) Error() string { return fmt.Sprintf("smpp: invalid command_length %d", e.Length) }

// Marshal encodes the PDU.
func (p *PDU) Marshal() []byte {
	b := make([]byte, headerLen, headerLen+len(p.Body))
	binary.BigEndian.PutUint32(b[0:], uint32(headerLen+len(p.Body)))
	binary.BigEndian.PutUint32(b[4:], p.Command)
	binary.BigEndian.PutUint32(b[8:], p.Status)
	binary.BigEndian.PutUint32(b[12:], p.Sequence)
	return append(b, p.Body...)
}

var errShort = errors.New("smpp: truncated PDU body")

// reader decodes mandatory body fields; the first error sticks.
type reader struct {
	b   []byte
	err error
}

func (r *reader) u8() byte {
	if r.err != nil || len(r.b) < 1 {
		r.err = errShort
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}

// cstr reads a NUL-terminated string of at most max bytes including the NUL.
func (r *reader) cstr(max int) string {
	if r.err != nil {
		return ""
	}
	for i, c := range r.b {
		if c == 0 {
			if i+1 > max {
				break
			}
			s := string(r.b[:i])
			r.b = r.b[i+1:]
			return s
		}
		if i+1 >= max {
			break
		}
	}
	r.err = errors.New("smpp: unterminated or oversized C-string")
	return ""
}

func (r *reader) bytes(n int) []byte {
	if r.err != nil || len(r.b) < n {
		r.err = errShort
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

// tlvs parses the optional parameters that follow the mandatory fields.
func (r *reader) tlvs() map[uint16][]byte {
	out := map[uint16][]byte{}
	for r.err == nil && len(r.b) > 0 {
		if len(r.b) < 4 {
			r.err = errShort
			break
		}
		tag, l := binary.BigEndian.Uint16(r.b), int(binary.BigEndian.Uint16(r.b[2:]))
		r.b = r.b[4:]
		out[tag] = append([]byte(nil), r.bytes(l)...)
	}
	return out
}

func putCStr(b []byte, s string) []byte { return append(append(b, s...), 0) }

func putTLV(b []byte, tag uint16, v []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, tag)
	b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
	return append(b, v...)
}

// Bind is the body of bind_receiver / bind_transmitter / bind_transceiver.
type Bind struct {
	SystemID, Password, SystemType string
	InterfaceVersion               byte // 0x34 (v3.4) or 0x50 (v5.0)
	AddrTON, AddrNPI               byte
	AddressRange                   string
}

func (b Bind) marshal() []byte {
	out := putCStr(nil, b.SystemID)
	out = putCStr(out, b.Password)
	out = putCStr(out, b.SystemType)
	out = append(out, b.InterfaceVersion, b.AddrTON, b.AddrNPI)
	return putCStr(out, b.AddressRange)
}

func parseBind(body []byte) (Bind, error) {
	r := &reader{b: body}
	b := Bind{SystemID: r.cstr(16), Password: r.cstr(9), SystemType: r.cstr(13)}
	b.InterfaceVersion, b.AddrTON, b.AddrNPI = r.u8(), r.u8(), r.u8()
	b.AddressRange = r.cstr(41)
	r.tlvs()
	return b, r.err
}

// SM is the body shared by submit_sm and deliver_sm.
type SM struct {
	ServiceType                string
	SrcTON, SrcNPI             byte
	SrcAddr                    string
	DstTON, DstNPI             byte
	DstAddr                    string
	ESMClass, ProtocolID       byte
	Priority                   byte
	ScheduleDelivery, Validity string
	RegisteredDelivery         byte
	ReplaceIfPresent           byte
	DataCoding                 byte
	SMDefaultMsgID             byte
	ShortMessage               []byte
	TLVs                       map[uint16][]byte
}

// UDHI reports whether esm_class marks a user data header (bit 6).
func (s *SM) UDHI() bool { return s.ESMClass&0x40 != 0 }

// Payload returns message_payload when present, else short_message.
func (s *SM) Payload() []byte {
	if p, ok := s.TLVs[TagMessagePayload]; ok {
		return p
	}
	return s.ShortMessage
}

func (s *SM) marshal() []byte {
	b := putCStr(nil, s.ServiceType)
	b = append(b, s.SrcTON, s.SrcNPI)
	b = putCStr(b, s.SrcAddr)
	b = append(b, s.DstTON, s.DstNPI)
	b = putCStr(b, s.DstAddr)
	b = append(b, s.ESMClass, s.ProtocolID, s.Priority)
	b = putCStr(b, s.ScheduleDelivery)
	b = putCStr(b, s.Validity)
	b = append(b, s.RegisteredDelivery, s.ReplaceIfPresent, s.DataCoding, s.SMDefaultMsgID, byte(len(s.ShortMessage)))
	b = append(b, s.ShortMessage...)
	for tag, v := range s.TLVs {
		b = putTLV(b, tag, v)
	}
	return b
}

func parseSM(body []byte) (*SM, error) {
	r := &reader{b: body}
	s := &SM{ServiceType: r.cstr(6)}
	s.SrcTON, s.SrcNPI, s.SrcAddr = r.u8(), r.u8(), r.cstr(21)
	s.DstTON, s.DstNPI, s.DstAddr = r.u8(), r.u8(), r.cstr(21)
	s.ESMClass, s.ProtocolID, s.Priority = r.u8(), r.u8(), r.u8()
	s.ScheduleDelivery, s.Validity = r.cstr(17), r.cstr(17)
	s.RegisteredDelivery, s.ReplaceIfPresent, s.DataCoding, s.SMDefaultMsgID = r.u8(), r.u8(), r.u8(), r.u8()
	n := int(r.u8())
	s.ShortMessage = append([]byte(nil), r.bytes(n)...)
	s.TLVs = r.tlvs()
	if r.err != nil {
		return nil, r.err
	}
	return s, nil
}
