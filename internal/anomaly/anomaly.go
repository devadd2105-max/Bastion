// Package anomaly spots behaviour that no single packet reveals, using counts
// over a sliding time window. These are fixed thresholds, not machine
// learning: every alert can be explained by pointing at the number that
// crossed the line.
//
// Time comes from the packets, so a replayed capture behaves like live traffic.
package anomaly

import (
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"
)

// Config holds the thresholds.
type Config struct {
	Window       time.Duration
	PortScan     int // distinct destination address:port pairs from one source
	HalfOpen     int // connections opened but never completed
	DNSTunnel    int // distinct long or random-looking names under one domain
	HTTPErrors   int // 4xx responses to one client
	MaxSources   int // memory bound
	MaxPerSource int
}

// Defaults are deliberately conservative starting points.
func Defaults() Config {
	return Config{
		Window: 10 * time.Second, PortScan: 25, HalfOpen: 200,
		DNSTunnel: 30, HTTPErrors: 30, MaxSources: 16384, MaxPerSource: 1024,
	}
}

// Finding is one detection.
type Finding struct {
	Kind   string
	Source netip.Addr
	Detail string
}

// window remembers when each distinct key was last seen.
type window map[string]time.Time

func (w window) add(key string, now time.Time, span time.Duration, limit int) int {
	if _, ok := w[key]; !ok && len(w) >= limit {
		w.prune(now, span)
		if len(w) >= limit {
			return len(w)
		}
	}
	w[key] = now
	return len(w)
}

func (w window) prune(now time.Time, span time.Duration) {
	for k, t := range w {
		if now.Sub(t) > span {
			delete(w, k)
		}
	}
}

type source struct {
	ports, halfOpen, errors window
	dns                     map[string]window // by base domain
	lastAlert               map[string]time.Time
	lastSeen                time.Time
	seq                     int
}

// Detector tracks per-source behaviour.
type Detector struct {
	cfg     Config
	sources map[netip.Addr]*source
}

// New returns a Detector.
func New(cfg Config) *Detector {
	return &Detector{cfg: cfg, sources: map[netip.Addr]*source{}}
}

func (d *Detector) get(a netip.Addr, now time.Time) *source {
	s := d.sources[a]
	if s == nil {
		if len(d.sources) >= d.cfg.MaxSources {
			d.Sweep(now)
			if len(d.sources) >= d.cfg.MaxSources {
				return nil
			}
		}
		s = &source{
			ports: window{}, halfOpen: window{}, errors: window{},
			dns: map[string]window{}, lastAlert: map[string]time.Time{},
		}
		d.sources[a] = s
	}
	s.lastSeen = now
	return s
}

// Sweep forgets idle sources.
func (d *Detector) Sweep(now time.Time) {
	for a, s := range d.sources {
		if now.Sub(s.lastSeen) > 6*d.cfg.Window {
			delete(d.sources, a)
		}
	}
}

// check raises a finding if the count in w has crossed limit, at most once per
// window for each kind.
func (d *Detector) check(a netip.Addr, s *source, w window, limit int, now time.Time,
	kind, format string) []Finding {
	if len(w) <= limit {
		return nil
	}
	w.prune(now, d.cfg.Window)
	if len(w) <= limit {
		return nil
	}
	if t, ok := s.lastAlert[kind]; ok && now.Sub(t) < d.cfg.Window {
		return nil
	}
	s.lastAlert[kind] = now
	return []Finding{{kind, a, fmt.Sprintf(format, len(w), d.cfg.Window)}}
}

// SYN records a connection attempt. conn identifies the client port and server.
func (d *Detector) SYN(src netip.Addr, dst netip.AddrPort, conn string, now time.Time) []Finding {
	s := d.get(src, now)
	if s == nil {
		return nil
	}
	s.ports.add(dst.String(), now, d.cfg.Window, d.cfg.MaxPerSource)
	s.halfOpen.add(conn, now, d.cfg.Window, d.cfg.MaxPerSource)
	out := d.check(src, s, s.ports, d.cfg.PortScan, now, "port-scan",
		"%d distinct destination ports within %s")
	return append(out, d.check(src, s, s.halfOpen, d.cfg.HalfOpen, now, "syn-flood",
		"%d half-open connections within %s")...)
}

// Established removes a connection from the half-open count.
func (d *Detector) Established(src netip.Addr, conn string) {
	if s := d.sources[src]; s != nil {
		delete(s.halfOpen, conn)
	}
}

// HTTPStatus records a response sent to client.
func (d *Detector) HTTPStatus(client netip.Addr, status int, now time.Time) []Finding {
	if status < 400 || status > 499 {
		return nil
	}
	s := d.get(client, now)
	if s == nil {
		return nil
	}
	s.seq++
	s.errors.add(fmt.Sprint(s.seq), now, d.cfg.Window, d.cfg.MaxPerSource)
	return d.check(client, s, s.errors, d.cfg.HTTPErrors, now, "http-error-burst",
		"%d HTTP 4xx responses within %s")
}

// DNSQuery looks for data smuggled out in query names: many different, long or
// random-looking labels under the same parent domain.
func (d *Detector) DNSQuery(src netip.Addr, name string, now time.Time) []Finding {
	labels := strings.Split(name, ".")
	if len(labels) < 3 {
		return nil
	}
	// Approximation: the last two labels are the base domain. This is wrong
	// for suffixes such as "com.sg"; a real system uses the Public Suffix List.
	base := strings.Join(labels[len(labels)-2:], ".")
	sub := strings.Join(labels[:len(labels)-2], "")
	if len(sub) < 20 || len(sub) < 40 && Entropy(sub) < 3.0 {
		return nil
	}
	s := d.get(src, now)
	if s == nil {
		return nil
	}
	w := s.dns[base]
	if w == nil {
		if len(s.dns) >= 64 {
			return nil
		}
		w = window{}
		s.dns[base] = w
	}
	w.add(sub, now, d.cfg.Window, d.cfg.MaxPerSource)
	return d.check(src, s, w, d.cfg.DNSTunnel, now, "dns-tunnel",
		"%d distinct encoded-looking names under "+strings.ReplaceAll(base, "%", "%%")+" within %s")
}

// Entropy is the Shannon entropy of s in bits per byte.
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var n [256]int
	for i := 0; i < len(s); i++ {
		n[s[i]]++
	}
	var h float64
	for _, c := range n {
		if c > 0 {
			p := float64(c) / float64(len(s))
			h -= p * math.Log2(p)
		}
	}
	return h
}
