// Package dnsparse parses DNS messages (RFC 1035).
package dnsparse

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var (
	ErrShort   = errors.New("dns: truncated message")
	ErrName    = errors.New("dns: invalid name")
	ErrTooMany = errors.New("dns: implausible record count")
)

const (
	maxRecords  = 256
	maxPointers = 32
)

// Question is one query entry.
type Question struct {
	Name        string
	Type, Class uint16
}

// Record is a resource record header. Record data is not interpreted.
type Record struct {
	Name        string
	Type, Class uint16
	TTL         uint32
	DataLen     int
}

// Message is a parsed DNS message.
type Message struct {
	ID        uint16
	Response  bool
	Opcode    uint8
	Rcode     uint8
	Questions []Question
	Answers   []Record
}

// Parse decodes the header, the questions and the answer section.
func Parse(b []byte) (*Message, error) {
	if len(b) < 12 {
		return nil, ErrShort
	}
	flags := binary.BigEndian.Uint16(b[2:])
	m := &Message{
		ID:       binary.BigEndian.Uint16(b),
		Response: flags&0x8000 != 0,
		Opcode:   uint8(flags >> 11 & 0x0f),
		Rcode:    uint8(flags & 0x0f),
	}
	qd := int(binary.BigEndian.Uint16(b[4:]))
	an := int(binary.BigEndian.Uint16(b[6:]))
	if qd > maxRecords || an > maxRecords {
		return nil, ErrTooMany
	}
	off := 12
	for i := 0; i < qd; i++ {
		name, n, err := readName(b, off)
		if err != nil {
			return nil, err
		}
		off = n
		if off+4 > len(b) {
			return nil, ErrShort
		}
		m.Questions = append(m.Questions, Question{
			name, binary.BigEndian.Uint16(b[off:]), binary.BigEndian.Uint16(b[off+2:]),
		})
		off += 4
	}
	for i := 0; i < an; i++ {
		name, n, err := readName(b, off)
		if err != nil {
			return nil, err
		}
		off = n
		if off+10 > len(b) {
			return nil, ErrShort
		}
		r := Record{
			Name:    name,
			Type:    binary.BigEndian.Uint16(b[off:]),
			Class:   binary.BigEndian.Uint16(b[off+2:]),
			TTL:     binary.BigEndian.Uint32(b[off+4:]),
			DataLen: int(binary.BigEndian.Uint16(b[off+8:])),
		}
		off += 10 + r.DataLen
		if off > len(b) {
			return nil, ErrShort
		}
		m.Answers = append(m.Answers, r)
	}
	return m, nil
}

// readName decodes a possibly compressed name starting at off and returns the
// offset just past it. A compression pointer must point strictly backwards,
// which together with the jump limit rules out pointer loops.
func readName(b []byte, off int) (string, int, error) {
	var sb strings.Builder
	end, jumps, wire := 0, 0, 1
	for {
		if off >= len(b) {
			return "", 0, ErrShort
		}
		c := int(b[off])
		switch c & 0xc0 {
		case 0x00:
			off++
			if c == 0 {
				if end == 0 {
					end = off
				}
				return sb.String(), end, nil
			}
			if off+c > len(b) {
				return "", 0, ErrShort
			}
			if wire += c + 1; wire > 255 {
				return "", 0, ErrName
			}
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			writeLabel(&sb, b[off:off+c])
			off += c
		case 0xc0:
			if off+1 >= len(b) {
				return "", 0, ErrShort
			}
			target := (c&0x3f)<<8 | int(b[off+1])
			if end == 0 {
				end = off + 2
			}
			if jumps++; jumps > maxPointers || target >= off {
				return "", 0, ErrName
			}
			off = target
		default:
			return "", 0, ErrName
		}
	}
}

// writeLabel lower-cases ASCII and escapes bytes that would make the joined
// name ambiguous (a literal dot, or anything unprintable).
func writeLabel(sb *strings.Builder, label []byte) {
	for _, c := range label {
		switch {
		case c >= 'A' && c <= 'Z':
			sb.WriteByte(c + 32)
		case c == '.' || c == '\\' || c <= ' ' || c >= 0x7f:
			fmt.Fprintf(sb, "\\%03d", c)
		default:
			sb.WriteByte(c)
		}
	}
}

// TypeName returns the mnemonic for common record types.
func TypeName(t uint16) string {
	switch t {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 10:
		return "NULL"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 65:
		return "HTTPS"
	case 252:
		return "AXFR"
	case 255:
		return "ANY"
	}
	return "TYPE" + strconv.Itoa(int(t))
}
