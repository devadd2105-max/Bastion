package fingerprint

import (
	"testing"

	"bastion/internal/pktgen"
	"bastion/internal/tlsparse"
)

// Worked examples published in the JA3 README.
func TestJA3PublishedVectors(t *testing.T) {
	a := &tlsparse.ClientHello{Version: 769,
		Ciphers:    []uint16{47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4},
		Extensions: []uint16{0, 10, 11}, Groups: []uint16{23, 24, 25}, PointFormats: []uint8{0}}
	b := &tlsparse.ClientHello{Version: 769,
		Ciphers: []uint16{4, 5, 10, 9, 100, 98, 3, 6, 19, 18, 99}}
	for _, c := range []struct {
		ch         *tlsparse.ClientHello
		text, hash string
	}{
		{a, "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0", "ada70206e40642a3e4461f35503241d5"},
		{b, "769,4-5-10-9-100-98-3-6-19-18-99,,,", "de350869b8c85de67a350c8d186f11e6"},
	} {
		if JA3String(c.ch) != c.text || JA3(c.ch) != c.hash {
			t.Errorf("got %s %s", JA3String(c.ch), JA3(c.ch))
		}
	}
}

// The worked example in FoxIO's JA4.md: t13d1516h2_8daaf6152771_e5627efa2ab1.
func TestJA4PublishedVector(t *testing.T) {
	ch := &tlsparse.ClientHello{
		Version: 0x0303, HasSNI: true, ALPN: [][]byte{[]byte("h2")},
		SupportedVersions: []uint16{0x2a2a, 0x0304, 0x0303},
		Ciphers: []uint16{0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030,
			0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		Extensions: []uint16{0x1a1a, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d,
			0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015},
		SignatureAlgs: []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
	}
	if got := JA4(ch); got != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Fatal(got)
	}
}

// ALPN examples from the specification.
func TestALPNCode(t *testing.T) {
	for in, want := range map[string]string{
		"": "00", "h2": "h2", "http/1.1": "h1", "x": "xx", "\xab": "ab", "\x20": "20",
		"\xab\xcd": "ad", "\x20\x61": "21", "\x30\xab": "3b", "\x61\x20": "60",
		"\x30\x31\xab\xcd": "3d", "\x30\xab\xcd\x31": "01",
	} {
		if got := alpnCode([][]byte{[]byte(in)}); got != want {
			t.Errorf("% x: got %s want %s", in, got, want)
		}
	}
}

func TestGREASEAndEmpty(t *testing.T) {
	ch, err := tlsparse.Parse(pktgen.ClientHello("shop.test")[9:])
	if err != nil {
		t.Fatal(err)
	}
	if got := JA3String(ch); got != "771,4865-4866-49199,0-10-11-13-16-43,29-23,0" {
		t.Error(got)
	}
	if got := JA4(&tlsparse.ClientHello{Version: 0x0301}); got != "t10i000000_000000000000_000000000000" {
		t.Error(got)
	}
}
