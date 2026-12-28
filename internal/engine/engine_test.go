package engine_test

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"bastion/internal/engine"
	"bastion/internal/packet"
	"bastion/internal/pktgen"
	"bastion/internal/rules"
)

const testRules = `
block id=1 msg="passwd" when http.uri.decoded contains "/etc/passwd"
block id=2 msg="shadow" when tcp.payload contains "cat+/etc/shadow"
block id=3 msg="sqli" when http.uri.decoded contains "' OR '"
block id=4 msg="bad sni" when tls.sni suffix ".bad.test"
alert id=5 msg="bad dns" when dns.qname suffix ".bad.test"
block id=6 msg="bad dns block" when dns.qname equals "c2.bad.test"
blockflow id=7 msg="marker" when tcp.payload contains "MARKER-IN-STREAM"
`

type result struct {
	events []engine.Event
	rec    engine.Recorder
	stats  engine.Stats
	flows  int
}

func (r result) rules() (ids []int) {
	for _, e := range r.events {
		if e.RuleID != 0 {
			ids = append(ids, e.RuleID)
		}
	}
	slices.Sort(ids)
	return ids
}

func (r result) has(substr string) bool {
	for _, e := range r.events {
		if strings.Contains(e.Message, substr) {
			return true
		}
	}
	return false
}

func play(t *testing.T, tr *pktgen.Trace, edit func(*engine.Config)) result {
	t.Helper()
	set, err := rules.Load(strings.NewReader(testRules))
	if err != nil {
		t.Fatal(err)
	}
	var r result
	cfg := engine.Config{Rules: set, OnEvent: func(e engine.Event) { r.events = append(r.events, e) }}
	if edit != nil {
		edit(&cfg)
	}
	e := engine.New(cfg, &r.rec)
	for _, rec := range tr.Records {
		e.Process(rec.Data, packet.LinkEthernet, rec.Time)
	}
	r.flows = e.Flows()
	e.Close()
	r.stats = e.Stats
	return r
}

func TestScenarios(t *testing.T) {
	want := map[string]struct {
		ids     []int
		message string
		blocked string
	}{
		"clean":            {nil, "", ""},
		"traversal-split":  {[]int{1}, "", "10.99.0.10"},
		"overlap-evasion":  {[]int{1}, "conflicting overlapping", "10.99.0.11"},
		"injection-decoys": {[]int{2}, "RST outside", "10.99.0.12"},
		"fragmented":       {[]int{3}, "", "10.99.0.13"},
		"smuggling":        {nil, "smuggling", ""},
		"bad-tls":          {[]int{4}, "", "10.99.0.15"},
		"dns-tunnel":       {nil, "dns-tunnel", ""},
		"port-scan":        {nil, "port-scan", ""},
	}
	for _, s := range pktgen.Scenarios() {
		t.Run(s.Name, func(t *testing.T) {
			tr := pktgen.NewTrace()
			s.Build(tr)
			r := play(t, tr, nil)
			w, ok := want[s.Name]
			if !ok {
				t.Fatal("no expectation for scenario")
			}
			if !slices.Equal(r.rules(), w.ids) {
				t.Errorf("rules %v want %v: %+v", r.rules(), w.ids, r.events)
			}
			if w.message != "" && !r.has(w.message) {
				t.Errorf("no %q event: %+v", w.message, r.events)
			}
			got := ""
			if len(r.rec.IPs) > 0 {
				got = r.rec.IPs[0].String()
			}
			if got != w.blocked {
				t.Errorf("blocked %q want %q", got, w.blocked)
			}
			if s.Name == "clean" && (len(r.events) != 0 || r.flows != 0) {
				t.Errorf("events %+v, %d flows left", r.events, r.flows)
			}
		})
	}
}

const attack = "GET /etc/passwd HTTP/1.1\r\n\r\n"

// The client's address is only trusted once the handshake completes.
func TestNoBlockWithoutHandshake(t *testing.T) {
	tr := pktgen.NewTrace()
	c, s := netip.MustParseAddrPort("10.0.0.9:999"), netip.MustParseAddrPort("10.0.0.2:80")
	tr.Add(pktgen.TCP(pktgen.Segment{Src: c, Dst: s, Seq: 1, Ack: 1, Flags: packet.ACK, Payload: []byte(attack)}))
	r := play(t, tr, nil)
	if len(r.rec.IPs) != 0 || len(r.events) != 1 || r.events[0].Action != "block-suppressed" {
		t.Fatalf("%+v %v", r.events, r.rec.IPs)
	}
}

func TestAllowList(t *testing.T) {
	tr := pktgen.NewTrace()
	tr.Dial("10.0.0.1:999", "10.0.0.2:80").Send(attack)
	r := play(t, tr, func(c *engine.Config) { c.Allow = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")} })
	if len(r.rec.IPs) != 0 || r.events[0].Action != "block-suppressed" {
		t.Fatalf("%+v", r.events)
	}
}

func TestIPv6AndOddPort(t *testing.T) {
	tr := pktgen.NewTrace()
	tr.Dial("[fd00::1]:999", "[fd00::2]:8123").Send(attack)
	r := play(t, tr, nil)
	if len(r.rec.IPs) != 1 || r.rec.IPs[0].String() != "fd00::1" {
		t.Fatalf("%+v", r.events)
	}
}

func TestPatternAcrossSegmentsBlocksFlow(t *testing.T) {
	tr := pktgen.NewTrace()
	c := tr.Dial("10.0.0.1:999", "10.0.0.2:9000")
	for _, ch := range "xxMARKER-IN-STREAMyy" {
		c.Send(string(ch))
	}
	r := play(t, tr, nil)
	if len(r.rec.Flows) != 1 || r.rec.Flows[0].Src.Port() != 999 || !slices.Equal(r.rules(), []int{7}) {
		t.Fatalf("%+v %+v", r.events, r.rec.Flows)
	}
}

func TestDNSOverUDPAndTCP(t *testing.T) {
	tr := pktgen.NewTrace()
	tr.Add(pktgen.UDP(netip.MustParseAddrPort("10.0.0.1:5000"), netip.MustParseAddrPort("10.0.0.2:53"),
		pktgen.DNSQuery(1, "c2.bad.test", 1)))
	r := play(t, tr, nil)
	if !slices.Equal(r.rules(), []int{5, 6}) || len(r.rec.IPs) != 0 {
		t.Fatalf("UDP must alert but not block by default: %+v", r.events)
	}
	if r = play(t, tr, func(c *engine.Config) { c.BlockUDP = true }); len(r.rec.IPs) != 1 {
		t.Fatalf("-block-udp: %+v", r.events)
	}

	tr = pktgen.NewTrace()
	q := pktgen.DNSQuery(1, "c2.bad.test", 1)
	tr.Dial("10.0.0.1:999", "10.0.0.2:53").Send(string(append([]byte{0, byte(len(q))}, q...)))
	if r = play(t, tr, nil); !slices.Equal(r.rules(), []int{5, 6}) || len(r.rec.IPs) != 1 {
		t.Fatalf("TCP: %+v", r.events)
	}
}

func TestRealRSTClosesFlow(t *testing.T) {
	tr := pktgen.NewTrace()
	c := tr.Dial("10.0.0.1:999", "10.0.0.2:80")
	tr.Add(pktgen.TCP(pktgen.Segment{Src: c.Client, Dst: c.Server, Seq: c.CSeq, Flags: packet.RST}))
	if r := play(t, tr, nil); r.flows != 0 || len(r.events) != 0 {
		t.Fatalf("%d flows, %+v", r.flows, r.events)
	}
}

// Splitting a bad-checksum segment into fragments must not get it accepted:
// the server would drop it.
func TestFragmentedBadChecksumIgnored(t *testing.T) {
	tr := pktgen.NewTrace()
	c := tr.Dial("10.0.0.1:999", "10.0.0.2:80")
	l4 := pktgen.TCPBytes(pktgen.Segment{Src: c.Client, Dst: c.Server, Seq: c.CSeq, Ack: c.SSeq,
		Flags: packet.ACK, Payload: []byte(attack), BadChecksum: true})
	eth := tr.Records[0].Data[:14]
	for _, part := range []struct {
		field uint16
		body  []byte
	}{{0x2000, l4[:24]}, {3, l4[24:]}} {
		tr.Add(append(append([]byte(nil), eth...), pktgen.IPv4(c.Client.Addr(), c.Server.Addr(),
			packet.ProtoTCP, 64, 5, part.field, part.body)...))
	}
	if r := play(t, tr, nil); len(r.events) != 0 || r.stats.BadChecksum != 1 {
		t.Fatalf("%+v %+v", r.events, r.stats)
	}
}

// A flood of SYNs must not push an established conversation out of the table.
func TestFlowTableBounded(t *testing.T) {
	tr := pktgen.NewTrace()
	c := tr.Dial("10.0.0.1:999", "10.0.0.2:80")
	c.Send("GET /etc/pa")
	for i := 0; i < 500; i++ {
		tr.Add(pktgen.TCP(pktgen.Segment{Seq: 1, Flags: packet.SYN,
			Src: netip.MustParseAddrPort("10.0.1.1:" + strconv.Itoa(2000+i)),
			Dst: netip.MustParseAddrPort("10.0.0.2:80")}))
	}
	c.Send("sswd HTTP/1.1\r\n\r\n")
	r := play(t, tr, func(c *engine.Config) { c.MaxFlows = 50 })
	if r.flows > 50 || r.stats.Evicted == 0 || !slices.Equal(r.rules(), []int{1}) {
		t.Fatalf("flows=%d evicted=%d rules=%v", r.flows, r.stats.Evicted, r.rules())
	}
}

func TestIdleFlowsExpire(t *testing.T) {
	tr := pktgen.NewTrace()
	tr.Dial("10.0.0.1:999", "10.0.0.2:80")
	tr.Now = tr.Now.Add(time.Hour)
	tr.Add(pktgen.UDP(netip.MustParseAddrPort("10.0.0.1:1"), netip.MustParseAddrPort("10.0.0.2:2"), nil))
	if r := play(t, tr, nil); r.flows != 0 {
		t.Fatal(r.flows)
	}
}

// The engine sees every byte an attacker sends, so no input may crash it. The
// fuzz input is cut into frames: a length byte, then that many bytes of TCP
// payload or raw frame.
func FuzzEngine(f *testing.F) {
	f.Add([]byte("\x10GET /etc/passwd \x11HTTP/1.1\r\n\r\nxxx"), uint8(0))
	f.Add(append([]byte{80}, pktgen.ClientHello("a.bad.test")[:80]...), uint8(1))
	set, err := rules.Load(strings.NewReader(testRules))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte, mode uint8) {
		tr := pktgen.NewTrace()
		c := tr.Dial("10.0.0.1:999", []string{"10.0.0.2:80", "10.0.0.2:443", "10.0.0.2:53"}[mode%3])
		for len(data) > 1 {
			n := min(int(data[0]), len(data)-1)
			chunk := data[1 : 1+n]
			data = data[1+n:]
			switch {
			case mode&0x08 != 0: // a completely arbitrary frame
				tr.Add(chunk)
			case mode&0x04 != 0 && n > 1: // jumbled sequence numbers
				c.At(int(int8(chunk[0])), string(chunk[1:]))
			case mode&0x10 != 0:
				c.Reply(string(chunk))
			default:
				c.Send(string(chunk))
			}
		}
		e := engine.New(engine.Config{Rules: set}, &engine.Recorder{})
		for _, rec := range tr.Records {
			e.Process(rec.Data, packet.LinkEthernet, rec.Time)
		}
		e.Close()
	})
}
