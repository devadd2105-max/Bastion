// Command bastion is a small network intrusion prevention engine.
//
//	bastion gen     -out samples          write sample captures
//	bastion replay  [flags] file.pcap     analyse a capture (no root needed)
//	sudo bastion run -iface veth0         filter and inspect a live interface
//	bastion bench                         measure userspace throughput
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"bastion/internal/engine"
	"bastion/internal/packet"
	"bastion/internal/pcap"
	"bastion/internal/pktgen"
	"bastion/internal/reassembly"
	"bastion/internal/rules"
)

func usage() {
	fmt.Fprintln(os.Stderr, "usage: bastion <replay|run|gen|bench> [flags]   (bastion <command> -h for flags)")
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "replay":
		err = replay(os.Args[2:])
	case "run":
		err = run(os.Args[2:])
	case "gen":
		err = gen(os.Args[2:])
	case "bench":
		err = bench(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "bastion:", err)
		os.Exit(1)
	}
}

// options are the flags shared by replay and run.
type options struct {
	rules, policy, allow             string
	jsonOut, logTLS, blockUDP        bool
	anomalyBlock, ignoreSum, showCnt bool
	ttl                              time.Duration
}

func (o *options) register(fs *flag.FlagSet) {
	fs.StringVar(&o.rules, "rules", "rules/default.rules", "rules file")
	fs.StringVar(&o.policy, "overlap", "linux", "TCP overlap policy: linux, first or last")
	fs.StringVar(&o.allow, "allow", "", "comma-separated networks never to block, e.g. 10.0.0.0/24")
	fs.BoolVar(&o.jsonOut, "json", false, "print events as JSON lines")
	fs.BoolVar(&o.logTLS, "tls-log", false, "log every TLS ClientHello with JA3 and JA4")
	fs.BoolVar(&o.blockUDP, "block-udp", false, "allow blocking on spoofable UDP evidence")
	fs.BoolVar(&o.anomalyBlock, "anomaly-block", false, "block on behaviour findings, not just alert")
	fs.BoolVar(&o.ignoreSum, "ignore-checksums", false, "accept bad checksums (captures with TX offload)")
	fs.BoolVar(&o.showCnt, "stats", false, "print counters on exit")
	fs.DurationVar(&o.ttl, "block-ttl", 10*time.Minute, "how long a block lasts")
}

func (o *options) config() (engine.Config, error) {
	cfg := engine.Config{
		LogTLS: o.logTLS, BlockUDP: o.blockUDP, AnomalyBlock: o.anomalyBlock,
		IgnoreChecksums: o.ignoreSum, BlockTTL: o.ttl,
	}
	switch o.policy {
	case "linux":
		cfg.Policy = reassembly.Linux
	case "first":
		cfg.Policy = reassembly.First
	case "last":
		cfg.Policy = reassembly.Last
	default:
		return cfg, fmt.Errorf("unknown overlap policy %q", o.policy)
	}
	for _, s := range strings.Split(o.allow, ",") {
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return cfg, fmt.Errorf("-allow: %w", err)
		}
		cfg.Allow = append(cfg.Allow, p.Masked())
	}
	f, err := os.Open(o.rules)
	if err != nil {
		return cfg, err
	}
	defer f.Close()
	if cfg.Rules, err = rules.Load(f); err != nil {
		return cfg, err
	}
	cfg.OnEvent = printer(os.Stdout, o.jsonOut)
	return cfg, nil
}

func printer(w io.Writer, asJSON bool) func(engine.Event) {
	enc := json.NewEncoder(w)
	return func(ev engine.Event) {
		if asJSON {
			_ = enc.Encode(ev)
			return
		}
		id := ""
		if ev.RuleID != 0 {
			id = fmt.Sprintf(" [%d]", ev.RuleID)
		}
		line := fmt.Sprintf("%s %-7s %-8s %s%s  %s -> %s  => %s",
			ev.Time.UTC().Format("15:04:05.000"), ev.Kind, ev.Severity, ev.Message, id,
			ev.Src, ev.Dst, ev.Action)
		if ev.Reason != "" {
			line += " (" + ev.Reason + ")"
		}
		fmt.Fprintln(w, line)
	}
}

func printStats(s engine.Stats) {
	b, _ := json.MarshalIndent(s, "", "  ")
	fmt.Fprintln(os.Stderr, string(b))
}

func replay(args []string) error {
	var o options
	fs := flag.NewFlagSet("replay", flag.ExitOnError)
	o.register(fs)
	fs.Parse(args)
	if fs.NArg() == 0 {
		return errors.New("replay needs at least one .pcap file")
	}
	for _, path := range fs.Args() {
		cfg, err := o.config()
		if err != nil {
			return err
		}
		cfg.SimulateDrops = true
		e := engine.New(cfg, &engine.Recorder{})
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		r, err := pcap.NewReader(f)
		if err != nil {
			f.Close()
			return err
		}
		for {
			rec, err := r.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				f.Close()
				return err
			}
			e.Process(rec.Data, r.LinkType, rec.Time)
		}
		f.Close()
		e.Close()
		if !o.jsonOut {
			s := e.Stats
			fmt.Printf("-- %s: %d frames, %d events, %d blocks, %d later packets dropped\n",
				filepath.Base(path), s.Frames, s.Events, s.Blocks, s.DroppedAfterBlock)
		}
		if o.showCnt {
			printStats(e.Stats)
		}
	}
	return nil
}

func gen(args []string) error {
	fs := flag.NewFlagSet("gen", flag.ExitOnError)
	out := fs.String("out", "samples", "output directory")
	fs.Parse(args)
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	for _, s := range pktgen.Scenarios() {
		t := pktgen.NewTrace()
		s.Build(t)
		f, err := os.Create(filepath.Join(*out, s.Name+".pcap"))
		if err != nil {
			return err
		}
		w, err := pcap.NewWriter(f, packet.LinkEthernet)
		for i := 0; err == nil && i < len(t.Records); i++ {
			err = w.Write(t.Records[i])
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		fmt.Printf("%-22s %s\n", s.Name+".pcap", s.About)
	}
	return nil
}

// benchTrace builds many short HTTP connections with full-size data segments.
func benchTrace(conns, respSegments int) *pktgen.Trace {
	t := pktgen.NewTrace()
	chunk := strings.Repeat("abcdefgh", 1448/8)
	for i := 0; i < conns; i++ {
		c := t.Dial(fmt.Sprintf("10.%d.%d.%d:%d", 1+i>>16&127, i>>8&255, i&255, 1024+i%60000), "10.0.0.1:80")
		c.Send("GET /products?id=42&sort=price HTTP/1.1\r\nHost: shop.test\r\nUser-Agent: bench/1.0\r\n\r\n")
		c.Reply(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(chunk)*respSegments))
		for j := 0; j < respSegments; j++ {
			c.Reply(chunk)
		}
		c.Close()
	}
	return t
}

func bench(args []string) error {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	rulesPath := fs.String("rules", "rules/default.rules", "rules file")
	conns := fs.Int("conns", 2000, "connections per pass")
	seconds := fs.Duration("time", 5*time.Second, "how long to run each case")
	fs.Parse(args)
	f, err := os.Open(*rulesPath)
	if err != nil {
		return err
	}
	set, err := rules.Load(f)
	f.Close()
	if err != nil {
		return err
	}
	noStream := &rules.Set{ByGroup: map[string][]*rules.Rule{}, Count: set.Count}
	for g, r := range set.ByGroup {
		if g != "tcp.payload" {
			noStream.ByGroup[g] = r
		}
	}
	noStream.MaxStreamPattern = 0

	fmt.Printf("userspace engine only, single thread, frames already in memory; %s, %d CPUs visible\n",
		runtime.Version(), runtime.NumCPU())
	fmt.Printf("%-34s %-14s %12s %10s %12s\n", "traffic", "rules", "packets/s", "Gbit/s", "conns/s")
	for _, tc := range []struct {
		name     string
		segments int
	}{{"short (request + 1 data segment)", 1}, {"bulk (request + 40 data segments)", 40}} {
		trace := benchTrace(*conns, tc.segments)
		for _, rs := range []struct {
			name string
			set  *rules.Set
		}{{"all", set}, {"no-payload", noStream}} {
			var frames, bytes uint64
			passes := 0
			start := time.Now()
			for time.Since(start) < *seconds {
				e := engine.New(engine.Config{Rules: rs.set}, nil)
				for _, rec := range trace.Records {
					e.Process(rec.Data, packet.LinkEthernet, rec.Time)
				}
				frames += e.Stats.Frames
				bytes += e.Stats.Bytes
				passes++
			}
			secs := time.Since(start).Seconds()
			fmt.Printf("%-34s %-14s %12.0f %10.2f %12.0f\n", tc.name, rs.name,
				float64(frames)/secs, float64(bytes)*8/secs/1e9, float64(passes**conns)/secs)
		}
	}
	return nil
}
