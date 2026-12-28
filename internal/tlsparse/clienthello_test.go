package tlsparse

import (
	"encoding/binary"
	"testing"

	"bastion/internal/pktgen"
)

func TestByteByByte(t *testing.T) {
	var a Assembler
	raw := pktgen.ClientHello("shop.test")
	for i, b := range raw {
		ch, err := a.Feed([]byte{b})
		if err != nil {
			t.Fatal(err)
		}
		if (ch != nil) != (i == len(raw)-1) {
			t.Fatalf("completed at byte %d of %d", i, len(raw))
		}
		if ch != nil && (ch.SNI != "shop.test" || string(ch.ALPN[0]) != "h2" || len(ch.Ciphers) != 4) {
			t.Fatalf("%+v", ch)
		}
	}
}

// One handshake message split over several TLS records.
func TestSplitRecords(t *testing.T) {
	hs := pktgen.ClientHello("shop.test")[5:]
	var stream []byte
	for len(hs) > 0 {
		n := min(7, len(hs))
		stream = binary.BigEndian.AppendUint16(append(stream, 22, 3, 1), uint16(n))
		stream = append(stream, hs[:n]...)
		hs = hs[n:]
	}
	var a Assembler
	ch, err := a.Feed(stream)
	if err != nil || ch == nil || ch.SNI != "shop.test" {
		t.Fatalf("%+v %v", ch, err)
	}
}

func TestRejects(t *testing.T) {
	for _, s := range [][]byte{
		[]byte("GET / HTTP/1.1\r\n"),
		{22, 3, 1, 0, 0},
		{22, 3, 1, 0xff, 0xff},
		{22, 3, 1, 0, 4, 2, 0, 0, 0},
		{22, 3, 1, 0, 4, 1, 0xff, 0xff, 0xff},
		{22, 3, 1, 0, 6, 1, 0, 0, 2, 3, 3},
	} {
		var a Assembler
		if _, err := a.Feed(s); err == nil {
			t.Errorf("accepted % x", s)
		}
	}
}

func FuzzClientHello(f *testing.F) {
	raw := pktgen.ClientHello("shop.test")
	f.Add(raw, uint8(5))
	f.Add(raw[:40], uint8(1))
	f.Fuzz(func(t *testing.T, data []byte, step uint8) {
		var a Assembler
		for len(data) > 0 {
			n := min(int(step)+1, len(data))
			a.Feed(data[:n])
			data = data[n:]
		}
	})
}

// Fuzz the message body directly, past the record framing.
func FuzzParseBody(f *testing.F) {
	f.Add(pktgen.ClientHello("shop.test")[9:])
	f.Fuzz(func(t *testing.T, data []byte) { Parse(data) })
}
