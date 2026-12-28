package engine

import (
	"bytes"
	"container/list"
	"encoding/binary"
	"net/netip"
	"strconv"
	"time"

	"bastion/internal/dnsparse"
	"bastion/internal/fingerprint"
	"bastion/internal/httpparse"
	"bastion/internal/packet"
	"bastion/internal/reassembly"
	"bastion/internal/tlsparse"
)

// flowKey is the same for both directions: the lower endpoint comes first.
type flowKey struct{ a, b netip.AddrPort }

func keyOf(x, y netip.AddrPort) flowKey {
	if c := x.Addr().Compare(y.Addr()); c > 0 || c == 0 && x.Port() > y.Port() {
		x, y = y, x
	}
	return flowKey{x, y}
}

type appProto int

const (
	appUndecided appProto = iota
	appHTTP
	appTLS
	appDNS
	appOther
)

const lostSync = "HTTP parser lost sync; only payload rules apply now"

// flow is one TCP connection. Index 0 is client to server, 1 the reverse.
type flow struct {
	key            flowKey
	client, server netip.AddrPort
	streams        [2]reassembly.Stream
	ttl            [2]uint8
	fin            [2]bool
	finSeq         [2]uint32
	done           [2]bool

	synSeen, synAckSeen, established bool

	app      appProto
	start    []byte // first client bytes, until the protocol is known
	httpReq  *httpparse.Parser
	httpResp *httpparse.Parser
	methods  []string // requests awaiting a response
	tls      tlsparse.Assembler
	dnsBuf   [2][]byte
	tail     [2][]byte // end of each stream, for patterns spanning segments
	matched  map[int]bool
	noted    map[string]bool

	lastSeen time.Time
	elem     *list.Element
	inOpen   bool
}

func (f *flow) id() FlowID { return FlowID{f.client, f.server, packet.ProtoTCP} }

// note reports an evasion indicator once per connection.
func (e *Engine) note(f *flow, severity, msg string) {
	if f.noted[msg] {
		return
	}
	f.noted[msg] = true
	e.emit(Event{Kind: "evasion", Severity: severity, Message: msg,
		Src: f.client.String(), Dst: f.server.String(), Action: "alerted"})
}

func (e *Engine) newFlow(key flowKey, client, server netip.AddrPort) *flow {
	if len(e.flows) >= e.cfg.MaxFlows {
		e.evict()
	}
	f := &flow{key: key, client: client, server: server,
		matched: map[int]bool{}, noted: map[string]bool{}, lastSeen: e.now}
	f.streams[0].Policy, f.streams[1].Policy = e.cfg.Policy, e.cfg.Policy
	f.elem = e.halfOpen.PushFront(f)
	e.flows[key] = f
	e.Stats.Flows++
	return f
}

// evict drops the stalest half-open connection first, so that a SYN flood
// cannot push real conversations out of the table.
func (e *Engine) evict() {
	el := e.halfOpen.Back()
	if el == nil {
		el = e.open.Back()
	}
	if el != nil {
		e.remove(el.Value.(*flow))
		e.Stats.Evicted++
	}
}

func (e *Engine) remove(f *flow) {
	if e.flows[f.key] != f {
		return
	}
	e.buffered -= f.streams[0].Buffered() + f.streams[1].Buffered()
	if f.inOpen {
		e.open.Remove(f.elem)
	} else {
		e.halfOpen.Remove(f.elem)
	}
	delete(e.flows, f.key)
}

func (e *Engine) touch(f *flow) {
	f.lastSeen = e.now
	if f.inOpen {
		e.open.MoveToFront(f.elem)
	} else {
		e.halfOpen.MoveToFront(f.elem)
	}
}

func (e *Engine) promote(f *flow) {
	if !f.inOpen {
		e.halfOpen.Remove(f.elem)
		f.elem = e.open.PushFront(f)
		f.inOpen = true
	}
}

func (e *Engine) tcp(p *packet.Packet) {
	src := netip.AddrPortFrom(p.Src, p.SrcPort)
	dst := netip.AddrPortFrom(p.Dst, p.DstPort)
	key := keyOf(src, dst)
	f := e.flows[key]
	syn, ack := p.Flags&packet.SYN != 0, p.Flags&packet.ACK != 0

	if syn && !ack { // connection attempt
		if f != nil {
			if f.client == src && f.streams[0].NextSeq() == p.Seq+1 {
				return // retransmitted SYN
			}
			if f.established {
				e.note(f, "medium", "SYN inside an established connection")
				return
			}
			e.remove(f)
		}
		f = e.newFlow(key, src, dst)
		f.synSeen = true
		f.streams[0].Start(p.Seq + 1)
		f.ttl[0] = p.TTL
		if len(p.Payload) > 0 {
			e.note(f, "medium", "data carried on a SYN")
		}
		e.findings(e.detector.SYN(p.Src, dst, src.String()+">"+dst.String(), e.now), f.id(), f)
		return
	}

	if f == nil {
		// Only data starts tracking mid-stream; stray ACKs and RSTs do not.
		if len(p.Payload) == 0 && !syn {
			return
		}
		client, server := src, dst
		if syn || src.Port() < dst.Port() {
			client, server = dst, src
		}
		f = e.newFlow(key, client, server)
		e.promote(f)
	}
	dir := 0
	if src == f.server {
		dir = 1
	}
	st := &f.streams[dir]

	if p.Flags&packet.RST != 0 {
		// Accept a reset only where the receiver would (RFC 5961): at
		// exactly the next expected byte, or refusing our SYN. Otherwise a
		// forged RST would make the sensor forget a live connection.
		refusal := dir == 1 && !f.synAckSeen && ack && p.Ack == f.streams[0].NextSeq()
		if refusal || !st.Started() || p.Seq == st.NextSeq() {
			e.finishStream(f, 0)
			e.finishStream(f, 1)
			e.remove(f)
		} else {
			e.note(f, "medium", "RST outside the expected sequence ignored")
		}
		return
	}

	e.touch(f)
	if f.ttl[dir] == 0 {
		f.ttl[dir] = p.TTL
	} else if f.ttl[dir] != p.TTL {
		// A packet with a TTL too small to reach the host, but large enough
		// to reach the sensor, plants bytes only the sensor sees.
		e.note(f, "low", "TTL changed within a connection")
	}

	if syn { // SYN-ACK
		if dir == 1 && f.synSeen && !f.synAckSeen && p.Ack == f.streams[0].NextSeq() {
			f.synAckSeen = true
			st.Start(p.Seq + 1)
		}
		return
	}
	// The client proves it is not spoofed by acknowledging the server's
	// initial sequence number, which an off-path attacker cannot guess.
	if dir == 0 && ack && !f.established && f.synAckSeen && p.Ack == f.streams[1].NextSeq() {
		f.established = true
		e.promote(f)
		e.detector.Established(f.client.Addr(), f.client.String()+">"+f.server.String())
	}

	// What this side acknowledges, the other side really sent.
	if ack {
		other := &f.streams[1-dir]
		before := other.Buffered()
		data, ev := other.Acked(p.Ack)
		e.buffered += other.Buffered() - before
		if ev&reassembly.Gap != 0 {
			e.note(f, "low", "capture lost data that the receiver acknowledged")
		}
		e.deliver(f, 1-dir, data)
	}

	if len(p.Payload) > 0 {
		if !ack {
			e.note(f, "medium", "data segment without ACK ignored")
			return
		}
		before := st.Buffered()
		data, ev := st.Insert(p.Seq, p.Payload)
		e.buffered += st.Buffered() - before
		if ev&reassembly.Conflict != 0 {
			e.note(f, "high", "conflicting overlapping TCP segments")
		}
		if ev&reassembly.OutOfWindow != 0 {
			e.note(f, "low", "segment far outside the window")
		}
		if ev&reassembly.BufferFull != 0 {
			e.note(f, "medium", "out-of-order buffer limit reached")
		}
		e.deliver(f, dir, data)
		for e.buffered > e.cfg.MaxBuffered && len(e.flows) > 0 {
			e.evict()
		}
	}

	if p.Flags&packet.FIN != 0 {
		f.fin[dir], f.finSeq[dir] = true, p.Seq+uint32(len(p.Payload))
	}
	for d := range f.done {
		if f.fin[d] && !f.done[d] && f.streams[d].NextSeq() == f.finSeq[d] {
			f.done[d] = true
			e.finishStream(f, d)
		}
	}
	if f.done[0] && f.done[1] {
		e.remove(f)
	}
}

// deliver passes newly contiguous bytes to the pattern rules and the parser.
func (e *Engine) deliver(f *flow, dir int, data []byte) {
	if len(data) == 0 {
		return
	}
	e.Stats.StreamBytes += uint64(len(data))
	e.payloadRules(f, dir, data)

	if f.app == appUndecided && dir == 0 {
		f.start = append(f.start, data...)
		f.app = classify(f.start, f.server.Port())
		if f.app == appUndecided {
			return
		}
		data, f.start = f.start, nil
		if f.app == appHTTP {
			f.httpReq, f.httpResp = httpparse.NewRequestParser(), httpparse.NewResponseParser()
			f.httpResp.HeadPending = func() bool {
				if len(f.methods) == 0 {
					return false
				}
				m := f.methods[0]
				f.methods = f.methods[1:]
				return m == "HEAD"
			}
		}
	}

	switch f.app {
	case appHTTP:
		parser := f.httpReq
		if dir == 1 {
			parser = f.httpResp
		}
		events, err := parser.Feed(data)
		e.httpEvents(f, events)
		if err != nil && !f.noted[lostSync] {
			e.Stats.ParseErrors++
			e.note(f, "low", lostSync)
		}
	case appTLS:
		if dir != 0 {
			return
		}
		ch, err := f.tls.Feed(data)
		if err != nil {
			e.Stats.ParseErrors++
			e.note(f, "low", "malformed TLS ClientHello")
		}
		if ch != nil {
			e.clientHello(f, ch)
		}
	case appDNS:
		f.dnsBuf[dir] = append(f.dnsBuf[dir], data...)
		for len(f.dnsBuf[dir]) >= 2 {
			n := 2 + int(binary.BigEndian.Uint16(f.dnsBuf[dir]))
			if len(f.dnsBuf[dir]) < n {
				break
			}
			if m, err := dnsparse.Parse(f.dnsBuf[dir][2:n]); err == nil {
				e.dns(m, f.id(), f)
			} else {
				e.Stats.ParseErrors++
			}
			f.dnsBuf[dir] = f.dnsBuf[dir][n:]
		}
	}
}

// classify identifies the protocol from the first client bytes, not from the
// port number, so a web attack on port 8081 is still seen as HTTP.
func classify(b []byte, serverPort uint16) appProto {
	if serverPort == 53 {
		return appDNS
	}
	if b[0] == 0x16 {
		return appTLS
	}
	b = bytes.TrimLeft(b, "\r\n")
	for i, c := range b {
		switch {
		case c >= 'A' && c <= 'Z' && i < 16:
		case c == ' ' && i > 0:
			return appHTTP
		default:
			return appOther
		}
	}
	return appUndecided
}

func (e *Engine) payloadRules(f *flow, dir int, data []byte) {
	keep := e.cfg.Rules.MaxStreamPattern - 1
	if keep < 0 {
		return // there are no payload rules
	}
	joined := data
	if len(f.tail[dir]) > 0 {
		joined = append(append([]byte(nil), f.tail[dir]...), data...)
	}
	text := string(joined)
	e.applyRules("tcp.payload", func(string) []string { return []string{text} }, f.id(), f)
	f.tail[dir] = append(f.tail[dir][:0], joined[max(0, len(joined)-keep):]...)
}

func (e *Engine) httpEvents(f *flow, events []httpparse.Event) {
	for _, ev := range events {
		m := ev.Msg
		if !ev.Body {
			e.Stats.HTTPMessages++
			for _, a := range m.Anomalies {
				switch a {
				case "cl-and-te", "conflicting-content-length", "bad-content-length":
					e.note(f, "high", "HTTP request smuggling indicator: "+a)
				default:
					e.note(f, "low", "HTTP irregularity: "+a)
				}
			}
		}
		if !m.IsRequest {
			if !ev.Body {
				e.findings(e.detector.HTTPStatus(f.client.Addr(), m.Status, e.now), f.id(), f)
			}
			continue
		}
		// A rule is reported once per connection (see applyRules), which keeps
		// a noisy keep-alive client from flooding the log.
		if ev.Body {
			body := string(m.Body)
			e.applyRules("http.body", func(string) []string { return []string{body} }, f.id(), f)
			continue
		}
		if len(f.methods) < 128 {
			f.methods = append(f.methods, m.Method)
		}
		decoded, double := httpparse.DecodeURI(m.URI)
		if double {
			e.note(f, "medium", "HTTP URI is percent-encoded more than once")
		}
		e.applyRules("http", func(field string) []string {
			switch field {
			case "http.method":
				return []string{m.Method}
			case "http.uri":
				return []string{m.URI}
			case "http.uri.decoded":
				return []string{decoded}
			case "http.anomaly":
				return m.Anomalies
			}
			return m.Get(field[len("http.header."):])
		}, f.id(), f)
	}
}

func (e *Engine) clientHello(f *flow, ch *tlsparse.ClientHello) {
	e.Stats.TLSHellos++
	ja3, ja4 := fingerprint.JA3(ch), fingerprint.JA4(ch)
	if e.cfg.LogTLS {
		e.emit(Event{Kind: "tls", Severity: "info", Action: "logged",
			Message: "ClientHello sni=" + quoteSNI(ch.SNI) + " ja3=" + ja3 + " ja4=" + ja4,
			Src:     f.client.String(), Dst: f.server.String()})
	}
	e.applyRules("tls", func(field string) []string {
		switch field {
		case "tls.sni":
			if ch.HasSNI {
				return []string{ch.SNI}
			}
		case "tls.ja3":
			return []string{ja3}
		case "tls.ja4":
			return []string{ja4}
		}
		return nil
	}, f.id(), f)
}

// finishStream flushes a message the connection cut short.
func (e *Engine) finishStream(f *flow, dir int) {
	if f.app != appHTTP {
		return
	}
	parser := f.httpReq
	if dir == 1 {
		parser = f.httpResp
	}
	e.httpEvents(f, parser.Close())
}

func quoteSNI(s string) string { return strconv.QuoteToASCII(s) }
