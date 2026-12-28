// Package pcap reads and writes the classic libpcap capture format (not
// pcapng). Convert pcapng with: editcap -F pcap in.pcapng out.pcap
package pcap

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	magicMicro = 0xa1b2c3d4
	magicNano  = 0xa1b23c4d
	maxRecord  = 256 * 1024
)

// Record is one captured frame.
type Record struct {
	Time time.Time
	Data []byte
}

// Reader reads records from a capture file.
type Reader struct {
	r        *bufio.Reader
	order    binary.ByteOrder
	nano     bool
	LinkType uint32
}

// NewReader parses the file header.
func NewReader(r io.Reader) (*Reader, error) {
	br := bufio.NewReaderSize(r, 1<<16)
	var h [24]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return nil, fmt.Errorf("pcap: short file header: %w", err)
	}
	rd := &Reader{r: br}
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		switch order.Uint32(h[0:4]) {
		case magicMicro:
			rd.order = order
		case magicNano:
			rd.order, rd.nano = order, true
		}
	}
	if rd.order == nil {
		return nil, errors.New("pcap: not a classic pcap file (pcapng is not supported)")
	}
	rd.LinkType = rd.order.Uint32(h[20:24])
	return rd, nil
}

// Next returns the next record, or io.EOF at the end of the file.
func (r *Reader) Next() (Record, error) {
	var h [16]byte
	if _, err := io.ReadFull(r.r, h[:]); err != nil {
		if err == io.EOF {
			return Record{}, io.EOF
		}
		return Record{}, fmt.Errorf("pcap: truncated record header: %w", err)
	}
	sec := r.order.Uint32(h[0:4])
	frac := int64(r.order.Uint32(h[4:8]))
	n := r.order.Uint32(h[8:12])
	if n > maxRecord {
		return Record{}, fmt.Errorf("pcap: record of %d bytes exceeds limit", n)
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r.r, data); err != nil {
		return Record{}, fmt.Errorf("pcap: truncated record: %w", err)
	}
	if !r.nano {
		frac *= 1000
	}
	return Record{Time: time.Unix(int64(sec), frac), Data: data}, nil
}

// Writer writes a little-endian, microsecond capture file.
type Writer struct{ w io.Writer }

// NewWriter writes the file header.
func NewWriter(w io.Writer, linkType uint32) (*Writer, error) {
	var h [24]byte
	le := binary.LittleEndian
	le.PutUint32(h[0:], magicMicro)
	le.PutUint16(h[4:], 2)
	le.PutUint16(h[6:], 4)
	le.PutUint32(h[16:], maxRecord)
	le.PutUint32(h[20:], linkType)
	_, err := w.Write(h[:])
	return &Writer{w}, err
}

// Write appends one record.
func (w *Writer) Write(rec Record) error {
	var h [16]byte
	le := binary.LittleEndian
	le.PutUint32(h[0:], uint32(rec.Time.Unix()))
	le.PutUint32(h[4:], uint32(rec.Time.Nanosecond()/1000))
	le.PutUint32(h[8:], uint32(len(rec.Data)))
	le.PutUint32(h[12:], uint32(len(rec.Data)))
	if _, err := w.w.Write(h[:]); err != nil {
		return err
	}
	_, err := w.w.Write(rec.Data)
	return err
}
