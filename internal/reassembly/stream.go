// Package reassembly rebuilds one direction of a TCP byte stream from segments
// that may arrive late, twice, out of order, or overlapping.
//
// Why it matters: a rule looking for "/etc/passwd" must see the same bytes the
// server's application sees. An attacker who can make the two disagree (for
// example by sending two different versions of the same bytes) evades the
// detector. When segments overlap, operating systems do not all keep the same
// copy, so the policy is configurable and every disagreement is reported.
package reassembly

import (
	"bytes"
	"slices"
)

// Policy decides which copy of overlapping, not-yet-delivered data wins.
type Policy int

const (
	// Linux imitates the Linux receive queue (tcp_data_queue_ofo); see
	// storeLinux. It is checked against recordings of real kernels.
	Linux Policy = iota
	// First keeps whichever copy arrived first.
	First
	// Last keeps whichever copy arrived last.
	Last
)

// Events is a bit set describing what was odd about a segment.
type Events uint32

const (
	Overlap     Events = 1 << iota // overlaps data already held
	Conflict                       // ...and the bytes differ
	OutOfWindow                    // too far from the expected sequence
	BufferFull                     // out-of-order buffer limit reached
	Gap                            // data lost by the capture was skipped
)

const (
	// Window bounds how far from the next expected byte data may sit.
	Window = 1 << 20
	// MaxBuffered bounds out-of-order bytes held per direction.
	MaxBuffered = 256 << 10
	// MaxSegments bounds the number of held pieces, so that many tiny
	// segments cannot make every insert slow.
	MaxSegments = 512
	// History is how many delivered bytes are kept to check retransmissions.
	History = 16 << 10
)

type segment struct {
	off  int64
	data []byte
}

func (s segment) end() int64 { return s.off + int64(len(s.data)) }

// Stream is one direction of a connection. The zero value is ready to use
// with the Linux policy.
type Stream struct {
	Policy Policy

	started   bool
	nextSeq   uint32 // sequence number of the next byte to deliver
	delivered int64  // stream offset of that byte
	history   []byte // the most recently delivered bytes
	pending   []segment
	buffered  int
}

// Start sets the first data sequence number (the ISN plus one).
func (s *Stream) Start(seq uint32) {
	s.started, s.nextSeq = true, seq
}

// Started reports whether an initial sequence number is known.
func (s *Stream) Started() bool { return s.started }

// NextSeq is the next sequence number expected in order.
func (s *Stream) NextSeq() uint32 { return s.nextSeq }

// Delivered is the number of bytes handed out so far, including skipped gaps.
func (s *Stream) Delivered() int64 { return s.delivered }

// Buffered is the number of out-of-order bytes being held.
func (s *Stream) Buffered() int { return s.buffered }

// Insert adds a segment and returns any bytes that became contiguous. The
// result may share memory with data, so use or copy it before data is reused.
func (s *Stream) Insert(seq uint32, data []byte) ([]byte, Events) {
	if !s.started {
		s.Start(seq) // picked up mid-connection
	}
	if len(data) == 0 {
		return nil, 0
	}
	var ev Events
	// Signed 32-bit difference handles sequence number wrap-around.
	rel := int64(int32(seq - s.nextSeq))
	if rel > Window || rel+int64(len(data)) < -Window {
		return nil, OutOfWindow
	}
	off := s.delivered + rel

	// Part (or all) of this segment may repeat data already delivered. It
	// cannot be changed now, but a different copy is worth reporting.
	if off < s.delivered {
		ev |= Overlap
		n := min(s.delivered-off, int64(len(data)))
		histStart := s.delivered - int64(len(s.history))
		if from := max(off, histStart); from < off+n {
			if !bytes.Equal(data[from-off:n], s.history[from-histStart:off+n-histStart]) {
				ev |= Conflict
			}
		}
		data = data[n:]
		off += n
		if len(data) == 0 {
			return nil, ev
		}
	}

	// The common case, in order with nothing held back, needs no copying.
	if off == s.delivered && len(s.pending) == 0 {
		s.delivered += int64(len(data))
		s.nextSeq += uint32(len(data))
		s.remember(data)
		return data, ev
	}

	if s.Policy == Linux {
		ev |= s.storeLinux(off, data)
	} else {
		ev |= s.store(off, data)
	}
	return s.flush(), ev
}

// compare reports how a new segment relates to what is already held.
func (s *Stream) compare(n segment) Events {
	var ev Events
	for _, old := range s.pending {
		lo, hi := max(n.off, old.off), min(n.end(), old.end())
		if lo < hi {
			ev |= Overlap
			if !bytes.Equal(n.data[lo-n.off:hi-n.off], old.data[lo-old.off:hi-old.off]) {
				ev |= Conflict
			}
		}
	}
	return ev
}

// storeLinux follows the kernel. Held segments are NOT trimmed against each
// other: they stay whole, ordered by starting offset, and flush skips whatever
// an earlier one already supplied. So "starts earlier wins", with these rules
// applied against the segment's predecessor when it arrives:
//
//   - entirely inside the predecessor: discarded
//   - same start but longer: replaces the predecessor
//   - exactly adjacent: glued onto it (which changes later "inside" tests)
//
// and any later segments it covers completely are removed.
func (s *Stream) storeLinux(off int64, data []byte) Events {
	n := segment{off, data}
	ev := s.compare(n)
	at := len(s.pending) // index where n belongs: after equal starting offsets
	for at > 0 && s.pending[at-1].off > off {
		at--
	}
	// In-order data is delivered at once, so it beats everything held.
	inOrder := off == s.delivered
	if !inOrder && (s.buffered+len(data) > MaxBuffered || len(s.pending) >= MaxSegments) {
		return ev | BufferFull
	}
	replace := 0
	if at > 0 {
		prev := &s.pending[at-1]
		switch {
		case off < prev.end() && n.end() <= prev.end():
			return ev
		case off < prev.end() && off == prev.off:
			s.buffered -= len(prev.data)
			at, replace = at-1, 1
		default:
			for i := at - 1; i >= 0; i-- {
				if s.pending[i].end() == off {
					s.pending[i].data = append(s.pending[i].data, data...)
					s.buffered += len(data)
					return ev
				}
			}
		}
	}
	end := at + replace
	for end < len(s.pending) && s.pending[end].end() <= n.end() {
		s.buffered -= len(s.pending[end].data)
		end++
	}
	n.data = append([]byte(nil), data...)
	s.buffered += len(data)
	s.pending = slices.Replace(s.pending, at, end, n)
	return ev
}

// store is used by the First and Last policies. It keeps the pending list
// sorted by offset with no two entries overlapping.
func (s *Stream) store(off int64, data []byte) Events {
	var ev Events
	n := segment{off, data}
	kept := make([]segment, 0, len(s.pending)+2)
	var taken []segment // ranges of n already provided by older segments
	for _, old := range s.pending {
		lo, hi := max(n.off, old.off), min(n.end(), old.end())
		if lo >= hi { // no overlap
			kept = append(kept, old)
			continue
		}
		ev |= Overlap
		newPart := n.data[lo-n.off : hi-n.off]
		oldPart := old.data[lo-old.off : hi-old.off]
		if !bytes.Equal(newPart, oldPart) {
			ev |= Conflict
		}

		newWins := s.Policy == Last
		if newWins {
			copy(oldPart, newPart) // old.data is our own copy
		}
		kept = append(kept, old)
		taken = append(taken, segment{lo, newPart})
	}

	// Add the parts of n that no kept segment provides.
	cursor := n.off
	add := func(end int64) {
		if end <= cursor {
			return
		}
		part := n.data[cursor-n.off : end-n.off]
		// Data that fills the gap at the front is always accepted, because
		// accepting it is what drains the buffer.
		if (s.buffered+len(part) > MaxBuffered || len(kept) >= MaxSegments) &&
			cursor != s.delivered {
			ev |= BufferFull
			return
		}
		kept = append(kept, segment{cursor, append([]byte(nil), part...)})
		s.buffered += len(part)
	}
	for _, t := range taken { // already in offset order
		add(t.off)
		cursor = max(cursor, t.end())
	}
	add(n.end())

	// Restore offset order (new pieces were appended at the end).
	for i := 1; i < len(kept); i++ {
		for j := i; j > 0 && kept[j].off < kept[j-1].off; j-- {
			kept[j], kept[j-1] = kept[j-1], kept[j]
		}
	}
	s.pending = kept
	return ev
}

// flush delivers whatever is now contiguous.
func (s *Stream) flush() []byte {
	var out []byte
	i := 0
	for ; i < len(s.pending) && s.pending[i].off <= s.delivered; i++ {
		s.buffered -= len(s.pending[i].data)
		skip := s.delivered - s.pending[i].off // supplied by an earlier one
		if skip >= int64(len(s.pending[i].data)) {
			continue
		}
		d := s.pending[i].data[skip:]
		out = append(out, d...)
		s.delivered += int64(len(d))
		s.nextSeq += uint32(len(d))
	}
	s.pending = slices.Delete(s.pending, 0, i)
	s.remember(out)
	return out
}

// remember keeps at least the last History delivered bytes.
func (s *Stream) remember(out []byte) {
	if len(out) >= History {
		s.history = append(s.history[:0], out[len(out)-History:]...)
		return
	}
	s.history = append(s.history, out...)
	if len(s.history) > 2*History {
		s.history = append(s.history[:0], s.history[len(s.history)-History:]...)
	}
}

// Acked tells the stream the receiver has acknowledged up to ack. If the
// receiver has bytes this capture never saw (the capture dropped packets),
// waiting would stall the stream for ever, so skip to the data we do hold.
func (s *Stream) Acked(ack uint32) ([]byte, Events) {
	if !s.started || len(s.pending) == 0 {
		return nil, 0
	}
	first := s.pending[0].off - s.delivered
	if int64(int32(ack-s.nextSeq)) < first {
		return nil, 0
	}
	s.delivered += first
	s.nextSeq += uint32(first)
	s.history = s.history[:0]
	return s.flush(), Gap
}
