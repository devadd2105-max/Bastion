// Package httpparse is a streaming HTTP/1.x parser that works on reassembled
// bytes in arbitrary-sized chunks. It is deliberately tolerant, because
// servers are tolerant, and records every irregularity it notices: request
// smuggling lives in the places where two parsers disagree.
package httpparse

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
)

const (
	maxHeaderBytes = 32 << 10
	maxHeaders     = 100
	// MaxBody is how much of each body is kept for inspection.
	MaxBody = 64 << 10
)

// ErrSyntax means the stream is not HTTP; the parser gives up on it.
var ErrSyntax = errors.New("http: syntax error")

// Header is one header field.
type Header struct{ Name, Value string }

// Message is a request or a response.
type Message struct {
	IsRequest            bool
	Method, URI, Version string
	Status               int
	Headers              []Header
	Body                 []byte
	Anomalies            []string
}

// Get returns every value of a header, matched without regard to case.
func (m *Message) Get(name string) []string {
	var out []string
	for _, h := range m.Headers {
		if strings.EqualFold(h.Name, name) {
			out = append(out, h.Value)
		}
	}
	return out
}

// Event is emitted when headers are complete, and again when the body is.
type Event struct {
	Msg  *Message
	Body bool // false: headers done; true: body done (or inspection limit)
}

type state int

const (
	stStart state = iota
	stHeaders
	stFixed
	stChunkSize
	stChunkData
	stChunkEnd
	stTrailers
	stUntilClose
	stDead
)

// Parser handles one direction of a connection.
type Parser struct {
	request  bool
	state    state
	buf      []byte
	msg      *Message
	remain   int64
	hdrBytes int
	reported bool // body event already sent for msg

	// HeadPending is set by the caller, for a response parser, to learn
	// whether the request being answered was HEAD (no body follows).
	HeadPending func() bool
}

// NewRequestParser parses the client's side.
func NewRequestParser() *Parser { return &Parser{request: true} }

// NewResponseParser parses the server's side.
func NewResponseParser() *Parser { return &Parser{} }

// Feed consumes the next bytes of the stream.
func (p *Parser) Feed(data []byte) ([]Event, error) {
	if p.state == stDead {
		return nil, ErrSyntax
	}
	// With nothing left over, parse the caller's slice in place; whatever
	// remains unconsumed is copied before returning.
	if len(p.buf) == 0 {
		p.buf = data[:len(data):len(data)]
	} else {
		p.buf = append(p.buf, data...)
	}
	var events []Event
	for {
		progressed, err := p.step(&events)
		if err != nil {
			p.state, p.buf = stDead, nil
			return events, err
		}
		if !progressed {
			// Keep only the unconsumed tail, in our own memory.
			p.buf = append([]byte(nil), p.buf...)
			return events, nil
		}
	}
}

// Close flushes a message cut off by the end of the connection.
func (p *Parser) Close() []Event {
	var events []Event
	if p.msg != nil && p.state != stHeaders && p.state != stStart {
		p.bodyDone(&events)
	}
	p.state, p.buf, p.msg = stDead, nil, nil
	return events
}

// line takes one line from the buffer. A bare LF is accepted but noted.
func (p *Parser) line() (line []byte, ok bool, err error) {
	i := bytes.IndexByte(p.buf, '\n')
	if i < 0 {
		if len(p.buf) > maxHeaderBytes {
			return nil, false, ErrSyntax
		}
		return nil, false, nil
	}
	if i > maxHeaderBytes {
		return nil, false, ErrSyntax
	}
	line, p.buf = p.buf[:i], p.buf[i+1:]
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	} else {
		p.note("bare-lf")
	}
	return line, true, nil
}

func (p *Parser) note(a string) {
	if p.msg == nil {
		return
	}
	for _, x := range p.msg.Anomalies {
		if x == a {
			return
		}
	}
	p.msg.Anomalies = append(p.msg.Anomalies, a)
}

func (p *Parser) step(events *[]Event) (bool, error) {
	switch p.state {
	case stStart:
		// Reject early if this cannot be the start of a response.
		if !p.request && len(p.buf) >= 5 && string(p.buf[:5]) != "HTTP/" {
			return false, ErrSyntax
		}
		p.msg = &Message{IsRequest: p.request}
		p.hdrBytes, p.reported = 0, false
		line, ok, err := p.line()
		if !ok {
			p.msg = nil
			return false, err
		}
		if len(line) == 0 { // servers skip blank lines between requests
			p.msg = nil
			return true, nil
		}
		if err := p.startLine(string(line)); err != nil {
			return false, err
		}
		p.state = stHeaders

	case stHeaders:
		line, ok, err := p.line()
		if !ok {
			return false, err
		}
		if len(line) == 0 {
			p.headersDone(events)
			return true, nil
		}
		p.hdrBytes += len(line)
		if p.hdrBytes > maxHeaderBytes || len(p.msg.Headers) >= maxHeaders {
			return false, ErrSyntax
		}
		p.header(string(line))

	case stFixed, stChunkData, stUntilClose:
		if len(p.buf) == 0 {
			return false, nil
		}
		n := len(p.buf)
		if p.state != stUntilClose && int64(n) > p.remain {
			n = int(p.remain)
		}
		p.body(p.buf[:n], events)
		p.buf = p.buf[n:]
		if p.state == stUntilClose {
			return true, nil
		}
		p.remain -= int64(n)
		if p.remain == 0 {
			if p.state == stFixed {
				p.finish(events)
			} else {
				p.state = stChunkEnd
			}
		}

	case stChunkSize:
		line, ok, err := p.line()
		if !ok {
			return false, err
		}
		s, _, ext := strings.Cut(string(line), ";")
		if ext {
			p.note("chunk-extension")
		}
		n, perr := strconv.ParseUint(strings.TrimSpace(s), 16, 63)
		if perr != nil {
			return false, ErrSyntax
		}
		if n == 0 {
			p.state = stTrailers
		} else {
			p.remain, p.state = int64(n), stChunkData
		}

	case stChunkEnd:
		line, ok, err := p.line()
		if !ok {
			return false, err
		}
		if len(line) != 0 {
			return false, ErrSyntax
		}
		p.state = stChunkSize

	case stTrailers:
		line, ok, err := p.line()
		if !ok {
			return false, err
		}
		if len(line) == 0 {
			p.finish(events)
		} else if p.hdrBytes += len(line); p.hdrBytes > maxHeaderBytes {
			return false, ErrSyntax
		}
	}
	return true, nil
}

func (p *Parser) startLine(line string) error {
	if !p.request {
		parts := strings.SplitN(line, " ", 3)
		if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/1.") || len(parts[1]) != 3 {
			return ErrSyntax
		}
		code, err := strconv.Atoi(parts[1])
		if err != nil || code < 100 {
			return ErrSyntax
		}
		p.msg.Version, p.msg.Status = parts[0], code
		return nil
	}
	parts := strings.Fields(line)
	if len(parts) < 2 || !IsToken(parts[0]) {
		return ErrSyntax
	}
	p.msg.Method = parts[0]
	p.msg.Version = "HTTP/0.9"
	rest := parts[1:]
	if last := rest[len(rest)-1]; len(rest) > 1 && strings.HasPrefix(last, "HTTP/") {
		p.msg.Version, rest = last, rest[:len(rest)-1]
	}
	if len(rest) > 1 {
		p.note("space-in-uri")
	}
	p.msg.URI = strings.Join(rest, " ")
	if strings.ContainsRune(p.msg.URI, 0) {
		p.note("nul-in-uri")
	}
	return nil
}

func (p *Parser) header(line string) {
	if line[0] == ' ' || line[0] == '\t' { // obsolete line folding
		p.note("obs-fold")
		if n := len(p.msg.Headers); n > 0 {
			p.msg.Headers[n-1].Value += " " + strings.TrimSpace(line)
		}
		return
	}
	name, value, ok := strings.Cut(line, ":")
	if !ok {
		p.note("header-without-colon")
		return
	}
	if t := strings.TrimRight(name, " \t"); t != name {
		p.note("space-before-colon")
		name = t
	}
	if !IsToken(name) {
		p.note("bad-header-name")
	}
	p.msg.Headers = append(p.msg.Headers, Header{name, strings.Trim(value, " \t")})
}

// headersDone works out how the body is framed (RFC 9112 section 6).
func (p *Parser) headersDone(events *[]Event) {
	m := p.msg
	te := m.Get("Transfer-Encoding")
	cl := m.Get("Content-Length")
	chunked := false
	if len(te) > 0 {
		joined := strings.ToLower(strings.Join(te, ","))
		codings := strings.Split(joined, ",")
		chunked = strings.TrimSpace(codings[len(codings)-1]) == "chunked"
		if joined != "chunked" {
			p.note("unusual-transfer-encoding")
		}
		if len(cl) > 0 {
			p.note("cl-and-te")
		}
	}
	length := int64(-1)
	for _, v := range cl {
		n, err := strconv.ParseUint(v, 10, 62)
		if err != nil {
			p.note("bad-content-length")
			continue
		}
		if length >= 0 && length != int64(n) {
			p.note("conflicting-content-length")
		}
		if length < 0 {
			length = int64(n)
		}
	}
	noBody := false
	if !p.request {
		head := false
		if p.HeadPending != nil && m.Status >= 200 {
			head = p.HeadPending()
		}
		noBody = head || m.Status < 200 || m.Status == 204 || m.Status == 304
	}
	*events = append(*events, Event{Msg: m})
	switch {
	case noBody:
		p.finish(events)
	case chunked:
		p.state = stChunkSize
	case length > 0:
		p.remain, p.state = length, stFixed
	case length == 0 || p.request:
		p.finish(events)
	default:
		p.state = stUntilClose
	}
}

func (p *Parser) body(b []byte, events *[]Event) {
	if room := MaxBody - len(p.msg.Body); room > 0 {
		p.msg.Body = append(p.msg.Body, b[:min(room, len(b))]...)
		if len(p.msg.Body) == MaxBody {
			p.bodyDone(events)
		}
	}
}

func (p *Parser) bodyDone(events *[]Event) {
	if !p.reported && len(p.msg.Body) > 0 {
		p.reported = true
		*events = append(*events, Event{Msg: p.msg, Body: true})
	}
}

func (p *Parser) finish(events *[]Event) {
	p.bodyDone(events)
	p.state, p.msg = stStart, nil
}

// IsToken reports whether s is a valid HTTP token (RFC 9110 section 5.6.2).
func IsToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte("\"(),/:;<=>?@[\\]{}", c) >= 0 {
			return false
		}
	}
	return true
}

// DecodeURI percent-decodes repeatedly (at most three passes) so that rules
// see "../" however it was written. double reports multiple layers of
// encoding. Invalid escapes are left as they are.
func DecodeURI(s string) (decoded string, double bool) {
	passes := 0
	for ; passes < 3; passes++ {
		next := unescapeOnce(s)
		if next == s {
			break
		}
		s = next
	}
	return s, passes > 1
}

func unescapeOnce(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				out = append(out, byte(v))
				i += 2
				continue
			}
		}
		out = append(out, s[i])
	}
	return string(out)
}
