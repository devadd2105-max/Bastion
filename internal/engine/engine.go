// Package engine ties the pieces together: decode a frame, follow its TCP
// connection, rebuild the byte streams, parse the application protocol, match
// rules and behaviour thresholds, and ask a Blocker to act.
//
// The engine is single-threaded on purpose: no locks, and a replayed capture
// always gives the same answer.
package engine

import (
	"container/list"
	"net/netip"
	"time"

	"bastion/internal/anomaly"
	"bastion/internal/dnsparse"
	"bastion/internal/packet"
	"bastion/internal/reassembly"
	"bastion/internal/rules"
)

// FlowID names one direction of a connection, attacker side first.
type FlowID struct {
	Src, Dst netip.AddrPort
	Proto    uint8
}

// Blocker carries out decisions. The XDP loader is one; Recorder is another.
type Blocker interface {
	BlockIP(addr netip.Addr, ttl time.Duration) error
	BlockFlow(flow FlowID, ttl time.Duration) error
}

// Event is one thing worth telling the operator.
type Event struct {
	Time     time.Time `json:"time"`
	Kind     string    `json:"kind"` // rule, anomaly, evasion, tls
	RuleID   int       `json:"rule_id,omitempty"`
	Severity string    `json:"severity"`
	Message  string    `json:"message"`
	Src      string    `json:"src"`
	Dst      string    `json:"dst,omitempty"`
	Action   string    `json:"action"` // alerted, blocked-ip, blocked-flow, block-suppressed, logged
	Reason   string    `json:"reason,omitempty"`
}

// Stats counts what the engine did.
type Stats struct {
	Frames, Bytes              uint64
	NotIP, DecodeErrors        uint64
	BadChecksum, Fragments     uint64
	Flows, Evicted             uint64
	StreamBytes                uint64
	HTTPMessages, DNSMessages  uint64
	TLSHellos, ParseErrors     uint64
	Events, Blocks, WouldBlock uint64
	DroppedAfterBlock          uint64
}

// Config controls behaviour. Zero values are replaced by defaults.
type Config struct {
	Rules   *rules.Set
	Anomaly anomaly.Config
	// AnomalyBlock makes behaviour findings block, not just alert. Off by
	// default: a spoofed SYN can frame an innocent address.
	AnomalyBlock bool
	// BlockUDP allows blocking on UDP evidence, whose source is unverified.
	BlockUDP bool
	BlockTTL time.Duration
	// Allow lists networks that are never blocked.
	Allow  []netip.Prefix
	Policy reassembly.Policy
	// IgnoreChecksums accepts bad checksums (captures taken on a host with
	// checksum offload show them for its own outgoing packets).
	IgnoreChecksums bool
	// SimulateDrops makes a replay skip packets from blocked sources, as the
	// XDP program would.
	SimulateDrops bool
	LogTLS        bool
	MaxFlows      int
	MaxBuffered   int // out-of-order bytes held across all flows
	OnEvent       func(Event)
}

const (
	idleEstablished = 5 * time.Minute
	idleHalfOpen    = 30 * time.Second
	sweepEvery      = 5 * time.Second
)

// Engine holds all connection state.
type Engine struct {
	cfg     Config
	blocker Blocker
	Stats   Stats

	flows      map[flowKey]*flow
	halfOpen   *list.List // least recently used at the back
	open       *list.List
	buffered   int
	defrag     *packet.Defragmenter
	detector   *anomaly.Detector
	blocked    map[netip.Addr]time.Time
	lastSweep  time.Time
	lastV6Frag time.Time
	now        time.Time
}

// New builds an Engine. blocker may be nil (alert only).
func New(cfg Config, blocker Blocker) *Engine {
	if cfg.Rules == nil {
		cfg.Rules = &rules.Set{}
	}
	if cfg.Anomaly == (anomaly.Config{}) {
		cfg.Anomaly = anomaly.Defaults()
	}
	if cfg.BlockTTL == 0 {
		cfg.BlockTTL = 10 * time.Minute
	}
	if cfg.MaxFlows == 0 {
		cfg.MaxFlows = 16384
	}
	if cfg.MaxBuffered == 0 {
		cfg.MaxBuffered = 64 << 20
	}
	return &Engine{
		cfg: cfg, blocker: blocker,
		flows: map[flowKey]*flow{}, halfOpen: list.New(), open: list.New(),
		defrag: packet.NewDefragmenter(), detector: anomaly.New(cfg.Anomaly),
		blocked: map[netip.Addr]time.Time{},
	}
}

// Flows is the number of connections currently tracked.
func (e *Engine) Flows() int { return len(e.flows) }

// Process examines one captured frame.
func (e *Engine) Process(frame []byte, linkType uint32, now time.Time) {
	e.now = now
	e.Stats.Frames++
	e.Stats.Bytes += uint64(len(frame))
	if now.Sub(e.lastSweep) >= sweepEvery {
		e.sweep()
		e.lastSweep = now
	}
	p, err := packet.Decode(frame, linkType)
	if err != nil {
		if err == packet.ErrUnsupported {
			e.Stats.NotIP++
		} else {
			e.Stats.DecodeErrors++
		}
		return
	}
	if e.cfg.SimulateDrops {
		if until, ok := e.blocked[p.Src]; ok && now.Before(until) {
			e.Stats.DroppedAfterBlock++
			return
		}
	}
	if p.BadChecksum && !e.cfg.IgnoreChecksums {
		// The destination host will throw this away, so must we. Injecting
		// a bad-checksum segment is a textbook way to confuse a sensor.
		e.Stats.BadChecksum++
		return
	}
	if p.Fragment {
		e.Stats.Fragments++
		if p.Src.Is6() {
			// Not reassembled. Say so (at most every 10s) rather than let
			// fragmented traffic pass in silence.
			if now.Sub(e.lastV6Frag) >= 10*time.Second {
				e.lastV6Frag = now
				e.emit(Event{Kind: "evasion", Severity: "medium",
					Message: "IPv6 fragments cannot be inspected",
					Src:     p.Src.String(), Dst: p.Dst.String(), Action: "alerted"})
			}
			return
		}
		whole, overlap := e.defrag.Add(p, now)
		if overlap {
			e.emit(Event{Kind: "evasion", Severity: "high", Message: "overlapping IP fragments",
				Src: p.Src.String(), Dst: p.Dst.String(), Action: "alerted"})
		}
		if whole == nil {
			return
		}
		// Only the rebuilt datagram has a checksum that can be verified.
		if whole.BadChecksum && !e.cfg.IgnoreChecksums {
			e.Stats.BadChecksum++
			return
		}
		p = whole
	}
	switch p.Proto {
	case packet.ProtoTCP:
		e.tcp(p)
	case packet.ProtoUDP:
		e.udp(p)
	}
}

func (e *Engine) udp(p *packet.Packet) {
	if p.DstPort != 53 {
		return
	}
	m, err := dnsparse.Parse(p.Payload)
	if err != nil {
		e.Stats.ParseErrors++
		return
	}
	e.dns(m, FlowID{
		netip.AddrPortFrom(p.Src, p.SrcPort), netip.AddrPortFrom(p.Dst, p.DstPort),
		packet.ProtoUDP,
	}, nil)
}

// dns applies rules and thresholds to a query. f is nil for UDP.
func (e *Engine) dns(m *dnsparse.Message, id FlowID, f *flow) {
	e.Stats.DNSMessages++
	if m.Response {
		return
	}
	for _, q := range m.Questions {
		q := q
		e.applyRules("dns", func(field string) []string {
			switch field {
			case "dns.qname":
				return []string{q.Name}
			case "dns.qtype":
				return []string{dnsparse.TypeName(q.Type)}
			}
			return nil
		}, id, f)
		e.findings(e.detector.DNSQuery(id.Src.Addr(), q.Name, e.now), id, f)
	}
}

func (e *Engine) applyRules(group string, fields rules.Fields, id FlowID, f *flow) {
	for _, r := range e.cfg.Rules.Match(group, fields) {
		if f != nil {
			if f.matched[r.ID] {
				continue // report each rule once per connection
			}
			f.matched[r.ID] = true
		}
		ev := Event{Kind: "rule", RuleID: r.ID, Severity: r.Severity, Message: r.Message,
			Src: id.Src.String(), Dst: id.Dst.String()}
		ev.Action, ev.Reason = e.enforce(r.Action, id, f)
		e.emit(ev)
	}
}

func (e *Engine) findings(found []anomaly.Finding, id FlowID, f *flow) {
	for _, x := range found {
		ev := Event{Kind: "anomaly", Severity: "medium", Message: x.Kind + ": " + x.Detail,
			Src: x.Source.String(), Dst: id.Dst.String(), Action: "alerted"}
		if e.cfg.AnomalyBlock {
			// A half-open count is made of packets whose source was never
			// verified, so it is not grounds for blocking.
			if x.Kind == "syn-flood" {
				ev.Action, ev.Reason = "block-suppressed", "source addresses may be spoofed"
			} else {
				ev.Action, ev.Reason = e.enforce(rules.Block, id, f)
				if x.Kind == "port-scan" && f != nil && ev.Action == "block-suppressed" {
					// A scan never completes handshakes; this setting opts in.
					ev.Action, ev.Reason = e.blockIP(id.Src.Addr())
				}
			}
		}
		e.emit(ev)
	}
}

func (e *Engine) allowed(a netip.Addr) bool {
	for _, p := range e.cfg.Allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// enforce turns a rule action into what actually happens, with the reason
// whenever a block is withheld.
func (e *Engine) enforce(action rules.Action, id FlowID, f *flow) (string, string) {
	if action == rules.Alert {
		return "alerted", ""
	}
	addr := id.Src.Addr()
	switch {
	case e.allowed(addr):
		return "block-suppressed", "source is on the allow list"
	case id.Proto == packet.ProtoTCP && (f == nil || !f.established):
		return "block-suppressed", "handshake not seen, source may be spoofed"
	case id.Proto == packet.ProtoUDP && !e.cfg.BlockUDP:
		return "block-suppressed", "UDP source may be spoofed (-block-udp overrides)"
	}
	if action == rules.BlockFlow {
		if e.blocker == nil {
			return "block-suppressed", "no blocker configured"
		}
		if err := e.blocker.BlockFlow(id, e.cfg.BlockTTL); err != nil {
			return "block-suppressed", err.Error()
		}
		e.Stats.Blocks++
		return "blocked-flow", ""
	}
	return e.blockIP(addr)
}

func (e *Engine) blockIP(addr netip.Addr) (string, string) {
	if e.allowed(addr) {
		return "block-suppressed", "source is on the allow list"
	}
	if e.blocker == nil {
		return "block-suppressed", "no blocker configured"
	}
	if until, ok := e.blocked[addr]; ok && e.now.Before(until) {
		return "blocked-ip", "already blocked"
	}
	if err := e.blocker.BlockIP(addr, e.cfg.BlockTTL); err != nil {
		return "block-suppressed", err.Error()
	}
	e.blocked[addr] = e.now.Add(e.cfg.BlockTTL)
	e.Stats.Blocks++
	return "blocked-ip", ""
}

func (e *Engine) emit(ev Event) {
	ev.Time = e.now
	e.Stats.Events++
	if e.cfg.OnEvent != nil {
		e.cfg.OnEvent(ev)
	}
}

func (e *Engine) sweep() {
	for _, l := range []struct {
		l    *list.List
		idle time.Duration
	}{{e.halfOpen, idleHalfOpen}, {e.open, idleEstablished}} {
		for el := l.l.Back(); el != nil; el = l.l.Back() {
			f := el.Value.(*flow)
			if e.now.Sub(f.lastSeen) <= l.idle {
				break
			}
			e.remove(f)
		}
	}
	for a, until := range e.blocked {
		if !e.now.Before(until) {
			delete(e.blocked, a)
		}
	}
	e.detector.Sweep(e.now)
}

// Close flushes messages cut off at the end of a capture.
func (e *Engine) Close() {
	for _, f := range e.flows {
		e.finishStream(f, 0)
		e.finishStream(f, 1)
		e.remove(f)
	}
}
