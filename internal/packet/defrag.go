package packet

import (
	"net/netip"
	"time"
)

// IPv4 fragment reassembly. Splitting a request across IP fragments is a
// classic way to slip past a filter that only looks at single packets.
//
// Overlapping fragments are never legitimate. Linux discards the whole
// datagram when it sees one, so this does the same and reports it.

const (
	maxDatagrams    = 1024
	maxFragments    = 128
	fragmentTimeout = 30 * time.Second
)

type fragKey struct {
	src, dst netip.Addr
	id       uint16
	proto    uint8
}

type piece struct {
	off  int
	data []byte
}

type datagram struct {
	pieces []piece
	total  int // -1 until the last fragment arrives
	have   int
	first  time.Time
	dead   bool // poisoned by an overlap
}

// Defragmenter holds partially received datagrams.
type Defragmenter struct {
	pending map[fragKey]*datagram
}

// NewDefragmenter returns an empty Defragmenter.
func NewDefragmenter() *Defragmenter {
	return &Defragmenter{pending: make(map[fragKey]*datagram)}
}

// Add takes one IPv4 fragment. It returns the whole packet once complete, and
// overlap=true if this fragment overlapped an earlier one.
func (d *Defragmenter) Add(p *Packet, now time.Time) (whole *Packet, overlap bool) {
	if !p.Src.Is4() || p.BadChecksum {
		return nil, false
	}
	key := fragKey{p.Src, p.Dst, p.IPID, p.Proto}
	g := d.pending[key]
	if g != nil && now.Sub(g.first) > fragmentTimeout {
		g = nil
	}
	if g == nil {
		if len(d.pending) >= maxDatagrams {
			d.expire(now)
			if len(d.pending) >= maxDatagrams {
				return nil, false
			}
		}
		g = &datagram{total: -1, first: now}
		d.pending[key] = g
	}
	if g.dead {
		return nil, false
	}
	end := p.FragOff + len(p.Payload)
	if end > 65515 || len(g.pieces) >= maxFragments {
		g.dead, g.pieces = true, nil
		return nil, false
	}
	for _, q := range g.pieces {
		if p.FragOff < q.off+len(q.data) && q.off < end {
			g.dead, g.pieces = true, nil
			return nil, true
		}
	}
	g.pieces = append(g.pieces, piece{p.FragOff, append([]byte(nil), p.Payload...)})
	g.have += len(p.Payload)
	if !p.MoreFrags {
		g.total = end
	}
	if g.total < 0 || g.have != g.total {
		return nil, false
	}
	buf := make([]byte, g.total)
	for _, q := range g.pieces {
		if q.off+len(q.data) > g.total { // data beyond the "last" fragment
			g.dead, g.pieces = true, nil
			return nil, true
		}
		copy(buf[q.off:], q.data)
	}
	delete(d.pending, key)
	out := *p
	out.Fragment, out.MoreFrags, out.FragOff = false, false, 0
	if err := out.DecodeTransport(buf); err != nil {
		return nil, false
	}
	return &out, false
}

func (d *Defragmenter) expire(now time.Time) {
	for k, g := range d.pending {
		if now.Sub(g.first) > fragmentTimeout {
			delete(d.pending, k)
		}
	}
}
