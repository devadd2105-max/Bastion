// Package packet decodes Ethernet / IPv4 / IPv6 / TCP / UDP headers from raw
// bytes. Every length field comes from the network, so each one is checked
// before it is used to slice.
package packet

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// Link types, using the numbers from the pcap file format.
const (
	LinkEthernet = 1
	LinkRawIP    = 101
)

// IP protocol numbers.
const (
	ProtoTCP = 6
	ProtoUDP = 17
)

// TCP flag bits.
const (
	FIN = 0x01
	SYN = 0x02
	RST = 0x04
	PSH = 0x08
	ACK = 0x10
	URG = 0x20
)

var (
	ErrTruncated   = errors.New("packet: truncated")
	ErrBadHeader   = errors.New("packet: invalid header")
	ErrUnsupported = errors.New("packet: unsupported protocol")
)

// Packet is a decoded frame. Slices point into the input buffer.
type Packet struct {
	Src, Dst netip.Addr
	Proto    uint8
	TTL      uint8

	// IPv4 fragmentation fields. Fragment is true for any part of a
	// fragmented datagram; transport fields are then left empty.
	Fragment  bool
	IPID      uint16
	FragOff   int
	MoreFrags bool

	SrcPort, DstPort uint16

	Seq, Ack uint32
	Flags    uint8
	Window   uint16

	// Payload is the TCP/UDP payload, or the fragment body.
	Payload []byte

	// BadChecksum is set when the IPv4 header or TCP/UDP checksum is wrong.
	// The receiving host would discard such a packet.
	BadChecksum bool
}

// Decode parses one captured frame.
func Decode(frame []byte, linkType uint32) (*Packet, error) {
	switch linkType {
	case LinkRawIP:
		return decodeIP(frame)
	case LinkEthernet:
	default:
		return nil, ErrUnsupported
	}
	if len(frame) < 14 {
		return nil, ErrTruncated
	}
	etherType := binary.BigEndian.Uint16(frame[12:14])
	rest := frame[14:]
	for i := 0; i < 2 && (etherType == 0x8100 || etherType == 0x88a8); i++ {
		if len(rest) < 4 {
			return nil, ErrTruncated
		}
		etherType = binary.BigEndian.Uint16(rest[2:4])
		rest = rest[4:]
	}
	if etherType != 0x0800 && etherType != 0x86dd {
		return nil, ErrUnsupported
	}
	return decodeIP(rest)
}

func decodeIP(b []byte) (*Packet, error) {
	if len(b) < 1 {
		return nil, ErrTruncated
	}
	switch b[0] >> 4 {
	case 4:
		return decodeIPv4(b)
	case 6:
		return decodeIPv6(b)
	}
	return nil, ErrUnsupported
}

func decodeIPv4(b []byte) (*Packet, error) {
	if len(b) < 20 {
		return nil, ErrTruncated
	}
	ihl := int(b[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if ihl < 20 || total < ihl {
		return nil, ErrBadHeader
	}
	if total > len(b) {
		return nil, ErrTruncated
	}
	p := &Packet{
		Src:   netip.AddrFrom4([4]byte(b[12:16])),
		Dst:   netip.AddrFrom4([4]byte(b[16:20])),
		Proto: b[9],
		TTL:   b[8],
		IPID:  binary.BigEndian.Uint16(b[4:6]),
	}
	if Checksum(b[:ihl], 0) != 0 {
		p.BadChecksum = true
	}
	frag := binary.BigEndian.Uint16(b[6:8])
	p.MoreFrags = frag&0x2000 != 0
	p.FragOff = int(frag&0x1fff) * 8
	// b[:total] drops the padding Ethernet adds to short frames. Forgetting
	// this would feed padding bytes into TCP reassembly.
	body := b[ihl:total]
	if p.MoreFrags || p.FragOff != 0 {
		p.Fragment = true
		p.Payload = body
		return p, nil
	}
	if err := p.DecodeTransport(body); err != nil {
		return nil, err
	}
	return p, nil
}

func decodeIPv6(b []byte) (*Packet, error) {
	if len(b) < 40 {
		return nil, ErrTruncated
	}
	plen := int(binary.BigEndian.Uint16(b[4:6]))
	if 40+plen > len(b) {
		return nil, ErrTruncated
	}
	p := &Packet{
		Src: netip.AddrFrom16([16]byte(b[8:24])),
		Dst: netip.AddrFrom16([16]byte(b[24:40])),
		TTL: b[7],
	}
	next := b[6]
	body := b[40 : 40+plen]
	// Walk a bounded number of extension headers.
	for i := 0; i < 8; i++ {
		switch next {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if len(body) < 8 {
				return nil, ErrTruncated
			}
			n := (int(body[1]) + 1) * 8
			if n > len(body) {
				return nil, ErrTruncated
			}
			next, body = body[0], body[n:]
		case 44: // fragment header: reported, not reassembled
			p.Fragment = true
			p.Proto = next
			p.Payload = body
			return p, nil
		default:
			p.Proto = next
			if err := p.DecodeTransport(body); err != nil {
				return nil, err
			}
			return p, nil
		}
	}
	return nil, ErrBadHeader
}

// DecodeTransport fills in TCP/UDP fields from an IP payload. It is exported
// so the defragmenter can finish decoding a rebuilt datagram.
func (p *Packet) DecodeTransport(b []byte) error {
	switch p.Proto {
	case ProtoTCP:
		if len(b) < 20 {
			return ErrTruncated
		}
		off := int(b[12]>>4) * 4
		if off < 20 || off > len(b) {
			return ErrBadHeader
		}
		p.SrcPort = binary.BigEndian.Uint16(b[0:2])
		p.DstPort = binary.BigEndian.Uint16(b[2:4])
		p.Seq = binary.BigEndian.Uint32(b[4:8])
		p.Ack = binary.BigEndian.Uint32(b[8:12])
		p.Flags = b[13]
		p.Window = binary.BigEndian.Uint16(b[14:16])
		p.Payload = b[off:]
		if p.transportSum(b) != 0 {
			p.BadChecksum = true
		}
	case ProtoUDP:
		if len(b) < 8 {
			return ErrTruncated
		}
		n := int(binary.BigEndian.Uint16(b[4:6]))
		if n < 8 || n > len(b) {
			return ErrBadHeader
		}
		p.SrcPort = binary.BigEndian.Uint16(b[0:2])
		p.DstPort = binary.BigEndian.Uint16(b[2:4])
		p.Payload = b[8:n]
		// A zero UDP checksum means "not computed" (IPv4 only).
		noSum := b[6] == 0 && b[7] == 0 && p.Src.Is4()
		if !noSum && p.transportSum(b[:n]) != 0 {
			p.BadChecksum = true
		}
	default:
		p.Payload = b
	}
	return nil
}

// transportSum computes the TCP/UDP checksum including the pseudo-header.
func (p *Packet) transportSum(seg []byte) uint16 {
	var sum uint32
	add := func(a netip.Addr) {
		raw := a.AsSlice()
		for i := 0; i+1 < len(raw); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(raw[i:]))
		}
	}
	add(p.Src)
	add(p.Dst)
	sum += uint32(p.Proto) + uint32(len(seg))
	return Checksum(seg, sum)
}

// Checksum is the Internet checksum (RFC 1071), seeded with initial.
func Checksum(b []byte, initial uint32) uint16 {
	sum := uint64(initial)
	for len(b) >= 2 {
		sum += uint64(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint64(b[0]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}
