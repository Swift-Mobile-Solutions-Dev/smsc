package sms

import (
	"bytes"
	"encoding/hex"
	"math/rand"
	"strings"
	"testing"
)

func TestGSM7KnownVector(t *testing.T) {
	sep, err := EncodeGSM7("hellohello")
	if err != nil {
		t.Fatal(err)
	}
	got := hex.EncodeToString(PackSeptets(sep, 0))
	if got != "e8329bfd4697d9ec37" {
		t.Fatalf("packed = %s", got)
	}
	un, err := UnpackSeptets(PackSeptets(sep, 0), len(sep), 0)
	if err != nil || !bytes.Equal(un, sep) {
		t.Fatalf("unpack mismatch: %v", err)
	}
}

func TestGSM7ExtensionRoundTrip(t *testing.T) {
	in := "€ {a}[b]~^|\\ £$¥ ÄÖÑÜ§ ¿ à\f\n\r"
	sep, err := EncodeGSM7(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeGSM7(sep)
	if err != nil || out != in {
		t.Fatalf("got %q err %v", out, err)
	}
	if _, err := EncodeGSM7("日本"); err == nil {
		t.Fatal("expected unencodable error")
	}
	if IsGSM7("日本") || !IsGSM7("abc€") {
		t.Fatal("IsGSM7 wrong")
	}
}

func TestPackUnpackAllFillAndLengths(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for fill := 0; fill <= 6; fill++ {
		for n := 0; n <= 40; n++ {
			sep := make([]byte, n)
			for i := range sep {
				sep[i] = byte(r.Intn(128))
			}
			un, err := UnpackSeptets(PackSeptets(sep, fill), n, fill)
			if err != nil || !bytes.Equal(un, sep) {
				t.Fatalf("fill %d n %d mismatch (%v)", fill, n, err)
			}
		}
	}
	if _, err := UnpackSeptets([]byte{1}, 5, 0); err == nil {
		t.Fatal("expected truncation error")
	}
}

func TestUCS2(t *testing.T) {
	in := "Привіт 😀 世界"
	out, err := DecodeUCS2(EncodeUCS2(in))
	if err != nil || out != in {
		t.Fatalf("got %q err %v", out, err)
	}
	if _, err := DecodeUCS2([]byte{0}); err == nil {
		t.Fatal("odd length must fail")
	}
}

func TestDCSAlphabet(t *testing.T) {
	cases := map[byte]Alphabet{0x00: AlphabetGSM7, 0x04: AlphabetBinary8, 0x08: AlphabetUCS2,
		0xF6: AlphabetBinary8, 0xF0: AlphabetGSM7, 0xE0: AlphabetUCS2, 0xC0: AlphabetGSM7}
	for dcs, want := range cases {
		if got, _ := DCSAlphabet(dcs); got != want {
			t.Errorf("dcs %#x = %v want %v", dcs, got, want)
		}
	}
	if _, c := DCSAlphabet(0x20); !c {
		t.Error("0x20 must be compressed")
	}
}

func TestAddressRoundTrip(t *testing.T) {
	for _, a := range []Address{
		{TON: TONInternat, NPI: NPIISDN, Digits: "15550100"},
		{TON: TONInternat, NPI: NPIISDN, Digits: "447700900123"},
		{TON: TONNational, NPI: NPIPrivate, Digits: "123*#"},
		{TON: TONAlphanumeric, NPI: NPIUnknown, Digits: "Acme"},
		{TON: TONUnknown, NPI: NPIUnknown, Digits: ""},
	} {
		b, err := a.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		got, n, err := parseAddress(b)
		if err != nil || n != len(b) || got != a {
			t.Fatalf("%+v -> %x -> %+v (%v)", a, b, got, err)
		}
	}
	b, _ := Address{TON: 1, NPI: 1, Digits: "447700900123"}.Marshal()
	if hex.EncodeToString(b) != "0c91447700091032" {
		t.Fatalf("encoding %x", b)
	}
	if _, err := (Address{Digits: "12x"}).Marshal(); err == nil {
		t.Fatal("invalid digit must fail")
	}
	if _, err := (Address{Digits: strings.Repeat("1", 21)}).Marshal(); err == nil {
		t.Fatal("too long must fail")
	}
}

func TestSubmitRoundTripPreservesFields(t *testing.T) {
	ud := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	s := &Submit{RP: true, SRR: true, VPF: VPFRelative, MR: 7,
		DA:  Address{TON: TONInternat, NPI: NPIISDN, Digits: "15550101"},
		PID: PIDSIMDataDownload, DCS: DCSOTA, VP: []byte{0xAA}, UDL: 4, UD: ud}
	raw, err := s.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnmarshalSubmit(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.PID != 0x7F || got.DCS != 0xF6 || got.DA != s.DA || !bytes.Equal(got.UD, ud) || !got.RP || !got.SRR {
		t.Fatalf("lost field: %+v", got)
	}
	again, _ := got.Marshal()
	if !bytes.Equal(raw, again) {
		t.Fatal("re-encode differs")
	}
}

func TestDeliverRoundTrip(t *testing.T) {
	sep, _ := EncodeGSM7("hi")
	d := &Deliver{UDHI: false, OA: Address{TON: TONAlphanumeric, Digits: "Svc"},
		DCS: DCSGSM7, SCTS: [7]byte{0x62, 0x12, 0x21, 0x51, 0x30, 0x00, 0x00},
		UDL: 2, UD: PackSeptets(sep, 0), MoreMessagesToSend: true}
	raw, err := d.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnmarshalDeliver(raw)
	if err != nil || got.OA != d.OA || got.SCTS != d.SCTS || !got.MoreMessagesToSend {
		t.Fatalf("got %+v err %v", got, err)
	}
}

func TestCompressedGSM7UDLCountsOctets(t *testing.T) {
	ud := bytes.Repeat([]byte{0xA5}, 100)
	s := &Submit{MR: 1, DA: Address{TON: TONInternat, NPI: NPIISDN, Digits: "15550101"},
		DCS: 0x20, UDL: 100, UD: ud}
	raw, err := s.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnmarshalSubmit(raw)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := got.Marshal(); err != nil || !bytes.Equal(raw, again) {
		t.Fatalf("submit re-encode: %v", err)
	}
	d := &Deliver{OA: Address{TON: TONInternat, NPI: NPIISDN, Digits: "15550102"},
		DCS: 0x20, UDL: 100, UD: ud}
	raw, err = d.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	gd, err := UnmarshalDeliver(raw)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := gd.Marshal(); err != nil || !bytes.Equal(raw, again) {
		t.Fatalf("deliver re-encode: %v", err)
	}
	// 140 octets is the maximum; 141 is rejected.
	big := &Submit{DA: s.DA, DCS: 0x20, UDL: 141, UD: bytes.Repeat([]byte{1}, 141)}
	if _, err := big.Marshal(); err == nil {
		t.Fatal("expected UDL > 140 octets to fail")
	}
}

func TestMalformedTPDUsDoNotPanic(t *testing.T) {
	good, _ := (&Submit{DA: Address{TON: 1, NPI: 1, Digits: "15550100"}, DCS: DCSBinary8, UDL: 2, UD: []byte{1, 2}}).Marshal()
	for i := 0; i <= len(good); i++ {
		_, _ = UnmarshalSubmit(good[:i])
		_, _ = UnmarshalDeliver(good[:i])
	}
	r := rand.New(rand.NewSource(2))
	for i := 0; i < 5000; i++ {
		b := make([]byte, r.Intn(40))
		r.Read(b)
		_, _ = UnmarshalSubmit(b)
		_, _ = UnmarshalDeliver(b)
		_, _, _ = ParseUDH(b)
		_, _ = ParseCommandPacket(b)
		_, _ = Part{DCS: byte(r.Intn(256)), UDHI: r.Intn(2) == 0, UDL: byte(r.Intn(256)), UD: b}.Text()
	}
	if _, err := UnmarshalSubmit(append(good, 0)); err == nil {
		t.Fatal("trailing byte must be rejected")
	}
}

func TestConcatSegmentationGSM7(t *testing.T) {
	for _, wide := range []bool{false, true} {
		for _, n := range []int{161, 306, 307, 500} {
			text := strings.Repeat("x", n-1) + "€" // escape pair at the very end
			parts, err := Segment(text, 0xABCD, wide)
			if err != nil {
				t.Fatal(err)
			}
			if len(parts) < 2 {
				t.Fatalf("n=%d wide=%v expected multipart", n, wide)
			}
			for i, p := range parts {
				h, _, _ := p.Header()
				c, ok := h.Concat()
				if !ok || int(c.Seq) != i+1 || int(c.Total) != len(parts) || c.Wide != wide {
					t.Fatalf("bad concat %+v", c)
				}
				if wide && c.Ref != 0xABCD || !wide && c.Ref != 0xCD {
					t.Fatalf("ref %x", c.Ref)
				}
				if int(p.UDL) > 160 {
					t.Fatalf("UDL %d", p.UDL)
				}
			}
			rev := make([]Part, len(parts))
			for i := range parts {
				rev[len(parts)-1-i] = parts[i]
			}
			got, err := AssembleText(rev)
			if err != nil || got != text {
				t.Fatalf("n=%d wide=%v round trip failed: %v", n, wide, err)
			}
		}
	}
}

func TestSegmentCapacities(t *testing.T) {
	p8, _ := Segment(strings.Repeat("a", 161), 1, false)
	if len(p8) != 2 || p8[0].UDL != 160 {
		t.Fatalf("8-bit ref: %d parts, first UDL %d", len(p8), p8[0].UDL)
	}
	p16, _ := Segment(strings.Repeat("a", 161), 1, true)
	if len(p16) != 2 {
		t.Fatalf("16-bit ref: %d parts", len(p16))
	}
	single, _ := Segment(strings.Repeat("a", 160), 1, false)
	if len(single) != 1 || single[0].UDHI {
		t.Fatal("160 chars must fit one part")
	}
}

func TestSegmentUCS2(t *testing.T) {
	text := strings.Repeat("Привіт😀", 40)
	parts, err := Segment(text, 9, false)
	if err != nil || len(parts) < 2 {
		t.Fatalf("parts %d err %v", len(parts), err)
	}
	for _, p := range parts {
		if p.DCS != DCSUCS2 || int(p.UDL) > 140 {
			t.Fatalf("bad part dcs %#x udl %d", p.DCS, p.UDL)
		}
	}
	got, err := AssembleText(parts)
	if err != nil || got != text {
		t.Fatalf("round trip failed: %v", err)
	}
	one, _ := Segment("日本語", 1, false)
	if len(one) != 1 || one[0].DCS != DCSUCS2 {
		t.Fatal("short UCS2 must be single part")
	}
}

func TestBinaryOTAPreserved(t *testing.T) {
	payload := make([]byte, 400)
	rand.New(rand.NewSource(3)).Read(payload)
	parts, err := SegmentBinary(DCSOTA, payload, 5, false)
	if err != nil || len(parts) < 3 {
		t.Fatalf("parts %d err %v", len(parts), err)
	}
	var tpdus [][]byte
	for _, p := range parts {
		s := &Submit{DA: Address{TON: 1, NPI: 1, Digits: "15550102"}, PID: PIDSIMDataDownload,
			DCS: p.DCS, UDHI: p.UDHI, UDL: p.UDL, UD: p.UD}
		raw, err := s.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		tpdus = append(tpdus, raw)
	}
	var back []Part
	for _, raw := range tpdus {
		s, err := UnmarshalSubmit(raw)
		if err != nil || s.PID != 0x7F || s.DCS != 0xF6 || !s.UDHI {
			t.Fatalf("metadata lost: %+v %v", s, err)
		}
		back = append(back, Part{DCS: s.DCS, UDHI: s.UDHI, UDL: s.UDL, UD: s.UD})
	}
	got, err := AssembleBinary(back)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("binary payload mangled: %v", err)
	}
	if _, err := back[0].Text(); err == nil {
		t.Fatal("binary part must not decode as text")
	}
	if _, err := SegmentBinary(DCSGSM7, payload, 1, false); err == nil {
		t.Fatal("non-binary DCS must fail")
	}
}

func TestAssembleErrors(t *testing.T) {
	parts, _ := Segment(strings.Repeat("a", 400), 1, false)
	if _, err := AssembleText(parts[:len(parts)-1]); err == nil {
		t.Fatal("missing part must fail")
	}
	dup := append([]Part{parts[0]}, parts[:len(parts)-1]...)
	if _, err := AssembleText(dup); err == nil {
		t.Fatal("duplicate part must fail")
	}
	other, _ := Segment(strings.Repeat("a", 400), 2, false)
	mixed := append([]Part{other[0]}, parts[1:]...)
	if _, err := AssembleText(mixed); err == nil {
		t.Fatal("mixed refs must fail")
	}
	if _, err := AssembleText(nil); err == nil {
		t.Fatal("empty must fail")
	}
}

func TestUDHPreservesUnknownIEs(t *testing.T) {
	h := UDH{{ID: 0x70, Data: nil}, {ID: 0x24, Data: []byte{1, 2, 3}}, NewConcatIE(Concat{Ref: 1, Total: 2, Seq: 1})}
	b, err := h.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, n, err := ParseUDH(b)
	if err != nil || n != len(b) || len(got) != 3 {
		t.Fatalf("got %+v n %d err %v", got, n, err)
	}
	b2, _ := got.Marshal()
	if !bytes.Equal(b, b2) {
		t.Fatal("UDH not preserved")
	}
	if _, _, err := ParseUDH([]byte{5, 0}); err == nil {
		t.Fatal("overrun must fail")
	}
	if !IsOTA(0, got) || !IsOTA(0x7F, nil) || IsOTA(0, nil) {
		t.Fatal("IsOTA wrong")
	}
}

func TestCommandPacket(t *testing.T) {
	// CHL = 13 fixed octets + 4 RC/CC/DS octets, then 2 octets of secured data.
	body := []byte{0x06, 0x00, 0x12, 0x21, 0xB0, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 1, 2, 3, 4, 9, 9}
	p := append([]byte{0, byte(len(body) + 1), 17}, body...)
	c, err := ParseCommandPacket(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.SPI != [2]byte{0x06, 0x00} || c.KIc != 0x12 || c.KID != 0x21 || c.TAR != [3]byte{0xB0, 0, 0x10} ||
		c.PCNTR != 0 || len(c.RCCCDS) != 4 || !bytes.Equal(c.Secured, []byte{9, 9}) {
		t.Fatalf("parsed %+v", c)
	}
	p[1]++
	if _, err := ParseCommandPacket(p); err == nil {
		t.Fatal("bad CPL must fail")
	}
}
