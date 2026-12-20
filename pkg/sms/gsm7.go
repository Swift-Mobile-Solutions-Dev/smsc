// Package sms implements the 3GPP TS 23.040 TPDU layer, the GSM 03.38 / TS 23.038
// character sets, concatenated-SMS UDH handling and TS 23.048 OTA helpers.
//
// All decoders reject malformed input with an error and never panic.
package sms

import (
	"errors"
	"fmt"
	"strings"
)

// escapeSeptet is the GSM 7-bit escape to the extension table.
const escapeSeptet = 0x1B

// gsm7Default is the GSM 03.38 default alphabet indexed by septet value.
// Index 0x1B is the escape code and is never emitted as a character.
var gsm7Default = [128]rune([]rune("" +
	"@£$¥èéùìòÇ\nØø\rÅå" +
	"Δ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ" +
	" !\"#¤%&'()*+,-./" +
	"0123456789:;<=>?" +
	"¡ABCDEFGHIJKLMNO" +
	"PQRSTUVWXYZÄÖÑÜ§" +
	"¿abcdefghijklmno" +
	"pqrstuvwxyzäöñüà"))

// gsm7Ext is the extension table (reached through the escape septet).
var gsm7Ext = map[byte]rune{
	0x0A: '\f', 0x14: '^', 0x28: '{', 0x29: '}', 0x2F: '\\',
	0x3C: '[', 0x3D: '~', 0x3E: ']', 0x40: '|', 0x65: '€',
}

var (
	gsm7Rev    = map[rune]byte{}
	gsm7ExtRev = map[rune]byte{}
)

func init() {
	for i, r := range gsm7Default {
		if i != escapeSeptet {
			gsm7Rev[r] = byte(i)
		}
	}
	for s, r := range gsm7Ext {
		gsm7ExtRev[r] = s
	}
}

// ErrUnencodable is returned when text has a rune outside the GSM 7-bit alphabet.
var ErrUnencodable = errors.New("sms: character not in GSM 7-bit alphabet")

// IsGSM7 reports whether every rune of s can be encoded in GSM 7-bit.
func IsGSM7(s string) bool {
	for _, r := range s {
		if _, ok := gsm7Rev[r]; ok {
			continue
		}
		if _, ok := gsm7ExtRev[r]; !ok {
			return false
		}
	}
	return true
}

// EncodeGSM7 converts text to unpacked septets (one septet per byte).
func EncodeGSM7(s string) ([]byte, error) {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		if b, ok := gsm7Rev[r]; ok {
			out = append(out, b)
		} else if b, ok := gsm7ExtRev[r]; ok {
			out = append(out, escapeSeptet, b)
		} else {
			return nil, fmt.Errorf("%w: %q", ErrUnencodable, r)
		}
	}
	return out, nil
}

// DecodeGSM7 converts unpacked septets to text. Unknown extension codes decode
// as a space per TS 23.038; a trailing lone escape is dropped.
func DecodeGSM7(septets []byte) (string, error) {
	var sb strings.Builder
	for i := 0; i < len(septets); i++ {
		b := septets[i]
		if b > 0x7F {
			return "", fmt.Errorf("sms: septet %#x out of range", b)
		}
		if b == escapeSeptet {
			if i+1 >= len(septets) {
				break
			}
			i++
			e := septets[i]
			if r, ok := gsm7Ext[e]; ok {
				sb.WriteRune(r)
			} else if e <= 0x7F && e != escapeSeptet {
				// Unknown extension: fall back to the default-table character.
				sb.WriteRune(gsm7Default[e])
			} else {
				sb.WriteByte(' ')
			}
			continue
		}
		sb.WriteRune(gsm7Default[b])
	}
	return sb.String(), nil
}

// PackSeptets packs septets into octets (TS 23.038 §6.1.2.1). fillBits (0-6)
// leading zero bits are inserted so the first septet starts on a septet
// boundary after a user data header.
func PackSeptets(septets []byte, fillBits int) []byte {
	if fillBits < 0 || fillBits > 6 {
		fillBits = 0
	}
	total := fillBits + len(septets)*7
	out := make([]byte, (total+7)/8)
	bit := fillBits
	for _, s := range septets {
		v := uint16(s&0x7F) << (bit % 8)
		out[bit/8] |= byte(v)
		if bit%8 > 1 {
			out[bit/8+1] |= byte(v >> 8)
		}
		bit += 7
	}
	return out
}

// UnpackSeptets extracts count septets from packed octets after fillBits.
func UnpackSeptets(packed []byte, count, fillBits int) ([]byte, error) {
	if fillBits < 0 || fillBits > 6 || count < 0 {
		return nil, errors.New("sms: invalid septet unpack parameters")
	}
	if (fillBits+count*7+7)/8 > len(packed) {
		return nil, errors.New("sms: packed septets truncated")
	}
	out := make([]byte, count)
	bit := fillBits
	for i := range out {
		v := uint16(packed[bit/8]) >> (bit % 8)
		if bit%8 > 1 {
			v |= uint16(packed[bit/8+1]) << (8 - bit%8)
		}
		out[i] = byte(v & 0x7F)
		bit += 7
	}
	return out, nil
}
