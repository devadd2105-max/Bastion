package packet_test

import (
	"net/netip"
	"testing"
	"time"

	"bastion/internal/packet"
	"bastion/internal/pktgen"
)

var (
	a = netip.MustParseAddrPort("10.0.0.1:1000")
	b = netip.MustParseAddrPort("10.0.0.2:80")
)

func TestDecodeTCPAndUDP(t *testing.T) {
	p, err := packet.Decode(pktgen.TCP(pktgen.Segment{Src: a, Dst: b, Seq: 7, Flags: packet.ACK,
		Payload: []byte("abc")}), packet.LinkEthernet)
	if err != nil || p.BadChecksum || p.Seq != 7 || string(p.Payload) != "abc" || p.DstPort != 80 {
		t.Fatalf("%+v %v", p, err)
	}
	// Ethernet padding must not become payload.
	padded := append(pktgen.TCP(pktgen.Segment{Src: a, Dst: b, Flags: packet.ACK}), 0, 0, 0, 0, 0, 0)
	if p, _ = packet.Decode(padded, packet.LinkEthernet); len(p.Payload) != 0 {
		t.Fatalf("padding leaked: %d bytes", len(p.Payload))
	}
	bad, _ := packet.Decode(pktgen.TCP(pktgen.Segment{Src: a, Dst: b, BadChecksum: true}), packet.LinkEthernet)
	if !bad.BadChecksum {
		t.Fatal("bad checksum not detected")
	}
	u, err := packet.Decode(pktgen.UDP(a, b, []byte("q")), packet.LinkEthernet)
	if err != nil || u.BadChecksum || string(u.Payload) != "q" {
		t.Fatalf("%+v %v", u, err)
	}
	a6, b6 := netip.MustParseAddrPort("[fd00::1]:1000"), netip.MustParseAddrPort("[fd00::2]:80")
	p6, err := packet.Decode(pktgen.TCP(pktgen.Segment{Src: a6, Dst: b6, Payload: []byte("v6")}), packet.LinkEthernet)
	if err != nil || p6.BadChecksum || p6.Src != a6.Addr() || string(p6.Payload) != "v6" {
		t.Fatalf("%+v %v", p6, err)
	}
}

func fragment(t *testing.T, field uint16, body []byte) *packet.Packet {
	t.Helper()
	raw := pktgen.IPv4(a.Addr(), b.Addr(), packet.ProtoTCP, 64, 9, field, body)
	p, err := packet.Decode(raw, packet.LinkRawIP)
	if err != nil || !p.Fragment {
		t.Fatalf("%+v %v", p, err)
	}
	return p
}

func TestDefragment(t *testing.T) {
	l4 := pktgen.TCPBytes(pktgen.Segment{Src: a, Dst: b, Payload: []byte("0123456789abcdefghij")})
	d, now := packet.NewDefragmenter(), time.Unix(0, 0)
	if w, o := d.Add(fragment(t, 3, l4[24:]), now); w != nil || o {
		t.Fatal("complete too early")
	}
	w, _ := d.Add(fragment(t, 0x2000, l4[:24]), now)
	if w == nil || w.BadChecksum || string(w.Payload) != "0123456789abcdefghij" {
		t.Fatalf("%+v", w)
	}
	// An overlapping fragment poisons the whole datagram.
	d.Add(fragment(t, 0x2000, l4[:24]), now)
	if _, o := d.Add(fragment(t, 2, l4[16:]), now); !o {
		t.Fatal("overlap not reported")
	}
	if w, _ := d.Add(fragment(t, 3, l4[24:]), now); w != nil {
		t.Fatal("poisoned datagram was reassembled")
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(pktgen.TCP(pktgen.Segment{Src: a, Dst: b, Payload: []byte("x")}), uint32(1))
	f.Add(pktgen.UDP(a, b, []byte("x")), uint32(1))
	f.Add(pktgen.IPv4(a.Addr(), b.Addr(), 6, 64, 1, 0x2000, make([]byte, 24)), uint32(101))
	f.Fuzz(func(t *testing.T, data []byte, link uint32) {
		p, err := packet.Decode(data, link)
		if err != nil {
			return
		}
		if len(p.Payload) > len(data) {
			t.Fatal("payload longer than input")
		}
		if p.Fragment {
			d := packet.NewDefragmenter()
			d.Add(p, time.Unix(0, 0))
			d.Add(p, time.Unix(1, 0))
		}
	})
}
