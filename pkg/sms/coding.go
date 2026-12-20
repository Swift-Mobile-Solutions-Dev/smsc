package sms

import (
	"errors"
	"unicode/utf16"
)

// Alphabet is the character set selected by a Data Coding Scheme.
type Alphabet uint8

// Alphabets defined by TS 23.038 §4.
const (
	AlphabetGSM7 Alphabet = iota
	AlphabetBinary8
	AlphabetUCS2
)

// DCS values for the common cases.
const (
	DCSGSM7    byte = 0x00
	DCSBinary8 byte = 0x04
	DCSUCS2    byte = 0x08
	// DCSOTA is 8-bit data, class 2 (SIM specific), used for SIM Toolkit OTA.
	DCSOTA byte = 0xF6
)

// DCSAlphabet returns the alphabet of a Data Coding Scheme octet and whether
// the payload is compressed (compressed payloads are never decoded).
func DCSAlphabet(dcs byte) (a Alphabet, compressed bool) {
	switch dcs >> 4 {
	case 0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7: // general data / auto-delete groups
		compressed = dcs&0x20 != 0
		switch (dcs >> 2) & 0x3 {
		case 1:
			return AlphabetBinary8, compressed
		case 2:
			return AlphabetUCS2, compressed
		}
		return AlphabetGSM7, compressed
	case 0xE:
		return AlphabetUCS2, false
	case 0xF:
		if dcs&0x04 != 0 {
			return AlphabetBinary8, false
		}
		return AlphabetGSM7, false
	}
	return AlphabetGSM7, false
}

// EncodeUCS2 encodes s as UTF-16BE (UCS-2 with surrogate pairs preserved).
func EncodeUCS2(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(u)*2)
	for _, c := range u {
		out = append(out, byte(c>>8), byte(c))
	}
	return out
}

// DecodeUCS2 decodes UTF-16BE octets. An odd length is an error.
func DecodeUCS2(b []byte) (string, error) {
	if len(b)%2 != 0 {
		return "", errors.New("sms: UCS-2 data has odd length")
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
	}
	return string(utf16.Decode(u)), nil
}
