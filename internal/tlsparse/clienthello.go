// Package tlsparse extracts the TLS ClientHello (RFC 8446 section 4.1.2). The
// ClientHello is sent in the clear, so it can be examined without any keys.
package tlsparse

import (
	"encoding/binary"
	"errors"
)

var (
	// ErrNotTLS means the stream does not start with a TLS ClientHello.
	ErrNotTLS = errors.New("tls: not a ClientHello")
	// ErrMalformed means it looked like TLS but the structure was broken.
	ErrMalformed = errors.New("tls: malformed ClientHello")
)

const (
	maxRecord = 16384 + 256
	maxHello  = 64 << 10
)

// ClientHello holds the fields used for fingerprinting and rules.
type ClientHello struct {
	Version           uint16 // legacy_version inside the handshake
	Ciphers           []uint16
	Extensions        []uint16 // types, in the order sent
	SNI               string
	HasSNI            bool
	ALPN              [][]byte
	Groups            []uint16
	PointFormats      []uint8
	SignatureAlgs     []uint16
	SupportedVersions []uint16
}

// Assembler collects stream bytes until a whole ClientHello is present. The
// message may be split across several TLS records as well as TCP segments.
type Assembler struct {
	raw       []byte
	handshake []byte
	done      bool
}

// Feed returns the ClientHello once complete, (nil, nil) while more data is
// needed, or an error if this is not one.
func (a *Assembler) Feed(data []byte) (*ClientHello, error) {
	if a.done {
		return nil, nil
	}
	a.raw = append(a.raw, data...)
	for {
		if len(a.raw) >= 1 && a.raw[0] != 22 || len(a.raw) >= 2 && a.raw[1] != 3 {
			return a.fail(ErrNotTLS)
		}
		if len(a.raw) < 5 {
			return nil, nil
		}
		n := int(binary.BigEndian.Uint16(a.raw[3:]))
		if n == 0 || n > maxRecord {
			return a.fail(ErrMalformed)
		}
		if len(a.raw) < 5+n {
			return nil, nil
		}
		a.handshake = append(a.handshake, a.raw[5:5+n]...)
		a.raw = a.raw[5+n:]
		if len(a.handshake) > maxHello+4 {
			return a.fail(ErrMalformed)
		}
		if len(a.handshake) >= 4 {
			if a.handshake[0] != 1 {
				return a.fail(ErrNotTLS)
			}
			size := int(a.handshake[1])<<16 | int(a.handshake[2])<<8 | int(a.handshake[3])
			if size > maxHello {
				return a.fail(ErrMalformed)
			}
			if len(a.handshake) >= 4+size {
				ch, err := Parse(a.handshake[4 : 4+size])
				a.done, a.raw, a.handshake = true, nil, nil
				return ch, err
			}
		}
	}
}

func (a *Assembler) fail(err error) (*ClientHello, error) {
	a.done, a.raw, a.handshake = true, nil, nil
	return nil, err
}

// reader is a bounds-checked cursor. After any failure it returns zero values
// and ok stays false, so callers check once at the end of a section.
type reader struct {
	b  []byte
	ok bool
}

func (r *reader) take(n int) []byte {
	if !r.ok || n > len(r.b) {
		r.ok = false
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u8() int {
	if b := r.take(1); b != nil {
		return int(b[0])
	}
	return 0
}

func (r *reader) u16() int {
	if b := r.take(2); b != nil {
		return int(binary.BigEndian.Uint16(b))
	}
	return 0
}

// sub returns a cursor over a length-prefixed block.
func (r *reader) sub(n int) reader {
	b := r.take(n)
	return reader{b, r.ok}
}

func u16List(r reader) ([]uint16, bool) {
	if !r.ok || len(r.b)%2 != 0 {
		return nil, false
	}
	out := make([]uint16, 0, len(r.b)/2)
	for len(r.b) > 0 {
		out = append(out, uint16(r.u16()))
	}
	return out, true
}

// Parse decodes the body of a ClientHello handshake message.
func Parse(body []byte) (*ClientHello, error) {
	r := reader{body, true}
	ch := &ClientHello{Version: uint16(r.u16())}
	r.take(32)     // random
	r.take(r.u8()) // session id
	var ok bool
	if ch.Ciphers, ok = u16List(r.sub(r.u16())); !ok {
		return nil, ErrMalformed
	}
	r.take(r.u8()) // compression methods
	if !r.ok {
		return nil, ErrMalformed
	}
	if len(r.b) == 0 { // extensions are optional before TLS 1.3
		return ch, nil
	}
	exts := r.sub(r.u16())
	if !exts.ok || len(r.b) != 0 {
		return nil, ErrMalformed
	}
	for len(exts.b) > 0 {
		typ := uint16(exts.u16())
		e := exts.sub(exts.u16())
		if !exts.ok {
			return nil, ErrMalformed
		}
		ch.Extensions = append(ch.Extensions, typ)
		if err := ch.extension(typ, e); err != nil {
			return nil, err
		}
	}
	return ch, nil
}

func (ch *ClientHello) extension(typ uint16, e reader) error {
	ok := true
	switch typ {
	case 0x0000: // server_name
		ch.HasSNI = true
		if len(e.b) == 0 {
			return nil
		}
		list := e.sub(e.u16())
		for list.ok && len(list.b) > 0 {
			kind := list.u8()
			name := list.take(list.u16())
			if kind == 0 && ch.SNI == "" {
				ch.SNI = string(name)
			}
		}
		ok = list.ok
	case 0x000a: // supported_groups
		ch.Groups, ok = u16List(e.sub(e.u16()))
	case 0x000b: // ec_point_formats
		f := e.take(e.u8())
		ch.PointFormats, ok = append([]uint8(nil), f...), e.ok
	case 0x000d: // signature_algorithms
		ch.SignatureAlgs, ok = u16List(e.sub(e.u16()))
	case 0x0010: // ALPN
		list := e.sub(e.u16())
		for list.ok && len(list.b) > 0 {
			name := list.take(list.u8())
			if list.ok {
				ch.ALPN = append(ch.ALPN, append([]byte(nil), name...))
			}
		}
		ok = list.ok
	case 0x002b: // supported_versions
		ch.SupportedVersions, ok = u16List(e.sub(e.u8()))
	}
	if !ok {
		return ErrMalformed
	}
	return nil
}
