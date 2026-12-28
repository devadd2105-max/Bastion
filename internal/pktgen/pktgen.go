// Package pktgen builds synthetic traffic, including deliberately hostile
// traffic, for tests, samples and benchmarks. Everything it makes is written
// to files or memory; it never sends anything.
package pktgen

import (
	"encoding/binary"
	"net/netip"
	"time"

	"bastion/internal/packet"
	"bastion/internal/pcap"
)

var (
	clientMAC = []byte{2, 0, 0, 0, 0, 1}
	serverMAC = []byte{2, 0, 0, 0, 0, 2}
)

// Segment describes one TCP segment.
type Segment struct {
	Src, Dst    netip.AddrPort
	Seq, Ack    uint32
	Flags       uint8
	TTL         uint8
	Payload     []byte
	BadChecksum bool
}

func ethernet(src netip.Addr, ipPacket []byte) []byte {
	f := make([]byte, 14, 14+len(ipPacket))
	copy(f, serverMAC)
	copy(f[6:], clientMAC)
	etherType := uint16(0x0800)
	if src.Is6() {
		etherType = 0x86dd
	}
	binary.BigEndian.PutUint16(f[12:], etherType)
	return append(f, ipPacket...)
}

// IPv4 wraps a payload in an IPv4 header. fragField is the raw
// flags-and-offset word.
func IPv4(src, dst netip.Addr, proto, ttl uint8, id, fragField uint16, payload []byte) []byte {
	h := make([]byte, 20, 20+len(payload))
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(h[4:], id)
	binary.BigEndian.PutUint16(h[6:], fragField)
	h[8], h[9] = ttl, proto
	s, d := src.As4(), dst.As4()
	copy(h[12:], s[:])
	copy(h[16:], d[:])
	binary.BigEndian.PutUint16(h[10:], packet.Checksum(h, 0))
	return append(h, payload...)
}

func ipv6(src, dst netip.Addr, proto, ttl uint8, payload []byte) []byte {
	h := make([]byte, 40, 40+len(payload))
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:], uint16(len(payload)))
	h[6], h[7] = proto, ttl
	s, d := src.As16(), dst.As16()
	copy(h[8:], s[:])
	copy(h[24:], d[:])
	return append(h, payload...)
}

func transportChecksum(src, dst netip.Addr, proto uint8, seg []byte) uint16 {
	var sum uint32
	for _, a := range []netip.Addr{src, dst} {
		raw := a.AsSlice()
		for i := 0; i+1 < len(raw); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(raw[i:]))
		}
	}
	return packet.Checksum(seg, sum+uint32(proto)+uint32(len(seg)))
}

func wrap(src, dst netip.Addr, proto, ttl uint8, l4 []byte) []byte {
	if src.Is6() {
		return ethernet(src, ipv6(src, dst, proto, ttl, l4))
	}
	return ethernet(src, IPv4(src, dst, proto, ttl, 1, 0x4000, l4))
}

// TCPBytes builds a TCP header plus payload with a correct checksum.
func TCPBytes(s Segment) []byte {
	t := make([]byte, 20, 20+len(s.Payload))
	binary.BigEndian.PutUint16(t[0:], s.Src.Port())
	binary.BigEndian.PutUint16(t[2:], s.Dst.Port())
	binary.BigEndian.PutUint32(t[4:], s.Seq)
	binary.BigEndian.PutUint32(t[8:], s.Ack)
	t[12], t[13] = 5<<4, s.Flags
	binary.BigEndian.PutUint16(t[14:], 64240)
	t = append(t, s.Payload...)
	sum := transportChecksum(s.Src.Addr(), s.Dst.Addr(), packet.ProtoTCP, t)
	if s.BadChecksum {
		sum ^= 0x5555
	}
	binary.BigEndian.PutUint16(t[16:], sum)
	return t
}

// TCP builds a complete Ethernet frame for one segment.
func TCP(s Segment) []byte {
	if s.TTL == 0 {
		s.TTL = 64
	}
	return wrap(s.Src.Addr(), s.Dst.Addr(), packet.ProtoTCP, s.TTL, TCPBytes(s))
}

// UDP builds a complete Ethernet frame for one datagram.
func UDP(src, dst netip.AddrPort, payload []byte) []byte {
	u := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(u[0:], src.Port())
	binary.BigEndian.PutUint16(u[2:], dst.Port())
	binary.BigEndian.PutUint16(u[4:], uint16(8+len(payload)))
	u = append(u, payload...)
	sum := transportChecksum(src.Addr(), dst.Addr(), packet.ProtoUDP, u)
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:], sum)
	return wrap(src.Addr(), dst.Addr(), packet.ProtoUDP, 64, u)
}

// DNSQuery builds a one-question query message.
func DNSQuery(id uint16, name string, qtype uint16) []byte {
	m := make([]byte, 12)
	binary.BigEndian.PutUint16(m, id)
	m[2], m[5] = 0x01, 1
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			m = append(m, byte(i-start))
			m = append(m, name[start:i]...)
			start = i + 1
		}
	}
	return append(m, 0, byte(qtype>>8), byte(qtype), 0, 1)
}

// Trace collects timestamped frames.
type Trace struct {
	Records []pcap.Record
	Now     time.Time
}

// NewTrace starts at a fixed instant so output is reproducible.
func NewTrace() *Trace { return &Trace{Now: time.Unix(1_700_000_000, 0)} }

// Add appends a frame one millisecond after the previous one.
func (t *Trace) Add(frame []byte) {
	t.Now = t.Now.Add(time.Millisecond)
	t.Records = append(t.Records, pcap.Record{Time: t.Now, Data: frame})
}

// Conn is a scripted TCP connection.
type Conn struct {
	T              *Trace
	Client, Server netip.AddrPort
	CSeq, SSeq     uint32 // next sequence number of each side
}

// Dial adds the three-way handshake to the trace.
func (t *Trace) Dial(client, server string) *Conn {
	c := &Conn{T: t, Client: netip.MustParseAddrPort(client), Server: netip.MustParseAddrPort(server),
		CSeq: 1000, SSeq: 5000}
	t.Add(TCP(Segment{Src: c.Client, Dst: c.Server, Seq: c.CSeq - 1, Flags: packet.SYN}))
	t.Add(TCP(Segment{Src: c.Server, Dst: c.Client, Seq: c.SSeq - 1, Ack: c.CSeq, Flags: packet.SYN | packet.ACK}))
	t.Add(TCP(Segment{Src: c.Client, Dst: c.Server, Seq: c.CSeq, Ack: c.SSeq, Flags: packet.ACK}))
	return c
}

// At sends client data at an offset from the next sequence number, without
// advancing it: the building block for overlaps and reordering.
func (c *Conn) At(offset int, data string) {
	c.T.Add(TCP(Segment{Src: c.Client, Dst: c.Server, Seq: c.CSeq + uint32(offset), Ack: c.SSeq,
		Flags: packet.ACK | packet.PSH, Payload: []byte(data)}))
}

// Send sends in-order client data.
func (c *Conn) Send(data string) {
	c.At(0, data)
	c.CSeq += uint32(len(data))
}

// Reply sends in-order server data.
func (c *Conn) Reply(data string) {
	c.T.Add(TCP(Segment{Src: c.Server, Dst: c.Client, Seq: c.SSeq, Ack: c.CSeq,
		Flags: packet.ACK | packet.PSH, Payload: []byte(data)}))
	c.SSeq += uint32(len(data))
}

// Close adds the FIN exchange.
func (c *Conn) Close() {
	c.T.Add(TCP(Segment{Src: c.Client, Dst: c.Server, Seq: c.CSeq, Ack: c.SSeq, Flags: packet.FIN | packet.ACK}))
	c.T.Add(TCP(Segment{Src: c.Server, Dst: c.Client, Seq: c.SSeq, Ack: c.CSeq + 1, Flags: packet.FIN | packet.ACK}))
	c.T.Add(TCP(Segment{Src: c.Client, Dst: c.Server, Seq: c.CSeq + 1, Ack: c.SSeq + 1, Flags: packet.ACK}))
}
