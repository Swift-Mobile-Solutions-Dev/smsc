package sms

import (
	"errors"
	"fmt"
	"strings"
)

// Type-of-number values (TS 23.040 §9.1.2.5).
const (
	TONUnknown      uint8 = 0
	TONInternat     uint8 = 1
	TONNational     uint8 = 2
	TONNetwork      uint8 = 3
	TONSubscriber   uint8 = 4
	TONAlphanumeric uint8 = 5
	TONAbbreviated  uint8 = 6
)

// Numbering-plan identification values.
const (
	NPIUnknown uint8 = 0
	NPIISDN    uint8 = 1 // E.164
	NPIData    uint8 = 3
	NPIPrivate uint8 = 9
)

// maxAddressSemiOctets is the TS 23.040 limit for an address value field.
const maxAddressSemiOctets = 20

// Address is a TP address with its TON/NPI preserved. For TONAlphanumeric the
// Digits field holds GSM 7-bit text instead of digits.
type Address struct {
	TON    uint8 // 0-7
	NPI    uint8 // 0-15
	Digits string
}

const addrDigits = "0123456789*#abc"

// Marshal encodes the address: length octet, type octet and value octets.
func (a Address) Marshal() ([]byte, error) {
	if a.TON > 7 || a.NPI > 15 {
		return nil, errors.New("sms: TON/NPI out of range")
	}
	toa := 0x80 | a.TON<<4 | a.NPI
	var value []byte
	var length int
	if a.TON == TONAlphanumeric {
		sep, err := EncodeGSM7(a.Digits)
		if err != nil {
			return nil, err
		}
		value = PackSeptets(sep, 0)
		length = (len(sep)*7 + 3) / 4
	} else {
		d := strings.ToLower(a.Digits)
		length = len(d)
		value = make([]byte, (length+1)/2)
		for i := 0; i < length; i++ {
			n := strings.IndexByte(addrDigits, d[i])
			if n < 0 {
				return nil, fmt.Errorf("sms: invalid address digit %q", d[i])
			}
			if i%2 == 0 {
				value[i/2] |= byte(n)
			} else {
				value[i/2] |= byte(n) << 4
			}
		}
		if length%2 == 1 {
			value[length/2] |= 0xF0
		}
	}
	if length > maxAddressSemiOctets {
		return nil, errors.New("sms: address too long")
	}
	return append([]byte{byte(length), toa}, value...), nil
}

// parseAddress decodes an address from the start of b and returns the number
// of octets consumed.
func parseAddress(b []byte) (Address, int, error) {
	if len(b) < 2 {
		return Address{}, 0, errors.New("sms: truncated address")
	}
	length := int(b[0])
	if length > maxAddressSemiOctets {
		return Address{}, 0, errors.New("sms: address length exceeds 20")
	}
	toa := b[1]
	n := (length + 1) / 2
	if len(b) < 2+n {
		return Address{}, 0, errors.New("sms: truncated address value")
	}
	a := Address{TON: toa >> 4 & 7, NPI: toa & 0x0F}
	val := b[2 : 2+n]
	if a.TON == TONAlphanumeric {
		sep, err := UnpackSeptets(val, length*4/7, 0)
		if err != nil {
			return Address{}, 0, err
		}
		if a.Digits, err = DecodeGSM7(sep); err != nil {
			return Address{}, 0, err
		}
		return a, 2 + n, nil
	}
	var sb strings.Builder
	for i := 0; i < length; i++ {
		nib := val[i/2] >> (4 * (i % 2)) & 0x0F
		if nib == 0x0F {
			return Address{}, 0, errors.New("sms: unexpected filler in address digits")
		}
		sb.WriteByte(addrDigits[nib])
	}
	a.Digits = sb.String()
	return a, 2 + n, nil
}
