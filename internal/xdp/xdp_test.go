//go:build linux

// These tests load the real program into the kernel and run it on crafted
// frames with BPF_PROG_TEST_RUN. No interface is touched. Root is required;
// they are skipped otherwise. They are also skipped when the kernel refuses
// bpf() altogether (some containers), unless BASTION_REQUIRE_BPF=1.
package xdp

import (
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"bastion/internal/engine"
	"bastion/internal/packet"
	"bastion/internal/pktgen"
)

const (
	xdpDrop = 1
	xdpPass = 2
	object  = "../../build/xdp_filter.o"
)

func load(tb testing.TB) *Filter {
	tb.Helper()
	if os.Geteuid() != 0 {
		tb.Skip("needs root")
	}
	f, err := Load(object)
	if errors.Is(err, unix.EPERM) && os.Getenv("BASTION_REQUIRE_BPF") == "" {
		tb.Skip("NOT TESTED: this kernel refuses bpf(): ", err)
	}
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { f.Close() })
	return f
}

func verdict(t *testing.T, f *Filter, frame []byte) uint32 {
	t.Helper()
	ret, _, err := f.Program().Test(frame)
	if err != nil {
		t.Fatal(err)
	}
	return ret
}

func frame(src, dst string) []byte {
	return pktgen.TCP(pktgen.Segment{Src: netip.MustParseAddrPort(src), Dst: netip.MustParseAddrPort(dst),
		Flags: packet.ACK, Payload: []byte("hi")})
}

// tagged inserts an 802.1Q header.
func tagged(f []byte) []byte {
	out := append([]byte(nil), f[:12]...)
	out = append(out, 0x81, 0x00, 0x00, 0x05)
	return append(out, f[12:]...)
}

func TestBlockByAddress(t *testing.T) {
	f := load(t)
	for _, c := range []struct{ src, other, dst string }{
		{"10.1.1.1:1000", "10.1.1.2:1000", "10.1.1.9:80"},
		{"[fd00::1]:1000", "[fd00::2]:1000", "[fd00::9]:80"},
	} {
		bad, good := frame(c.src, c.dst), frame(c.other, c.dst)
		if verdict(t, f, bad) != xdpPass {
			t.Fatal("dropped before blocking")
		}
		if err := f.BlockIP(netip.MustParseAddrPort(c.src).Addr(), time.Minute); err != nil {
			t.Fatal(err)
		}
		if verdict(t, f, bad) != xdpDrop || verdict(t, f, tagged(bad)) != xdpDrop {
			t.Fatalf("%s not dropped", c.src)
		}
		if verdict(t, f, good) != xdpPass {
			t.Fatal("innocent source dropped")
		}
	}
	s, err := f.Stats()
	if err != nil || s.DropIP != 4 {
		t.Fatalf("%+v %v", s, err)
	}
}

func TestBlockByFlow(t *testing.T) {
	f := load(t)
	id := engine.FlowID{Src: netip.MustParseAddrPort("10.1.1.1:1000"),
		Dst: netip.MustParseAddrPort("10.1.1.9:80"), Proto: 6}
	if err := f.BlockFlow(id, time.Minute); err != nil {
		t.Fatal(err)
	}
	if verdict(t, f, frame("10.1.1.1:1000", "10.1.1.9:80")) != xdpDrop {
		t.Fatal("flow not dropped")
	}
	if verdict(t, f, frame("10.1.1.1:1001", "10.1.1.9:80")) != xdpPass {
		t.Fatal("another port dropped")
	}
}

func TestExpiry(t *testing.T) {
	f := load(t)
	bad := frame("10.1.1.1:1000", "10.1.1.9:80")
	f.BlockIP(netip.MustParseAddr("10.1.1.1"), 100*time.Millisecond)
	if verdict(t, f, bad) != xdpDrop {
		t.Fatal("not dropped")
	}
	time.Sleep(150 * time.Millisecond)
	if verdict(t, f, bad) != xdpPass {
		t.Fatal("expired block still applies")
	}
	if n, err := f.Expire(); err != nil || n != 1 {
		t.Fatal(n, err)
	}
}

func TestFragmentsAndMalformed(t *testing.T) {
	f := load(t)
	a, b := netip.MustParseAddr("10.1.1.1"), netip.MustParseAddr("10.1.1.9")
	eth := frame("10.1.1.1:1", "10.1.1.9:2")[:14]
	frag := append(append([]byte(nil), eth...), pktgen.IPv4(a, b, 17, 64, 1, 0x2000, make([]byte, 16))...)
	if verdict(t, f, frag) != xdpPass {
		t.Fatal("fragment dropped with the option off")
	}
	f.SetDropFragments(true)
	if verdict(t, f, frag) != xdpDrop {
		t.Fatal("fragment passed with the option on")
	}
	if verdict(t, f, append(eth, 0x45, 0)) != xdpPass {
		t.Fatal("truncated packet must fail open")
	}
	if s, _ := f.Stats(); s.Malformed != 1 || s.DropFrag != 1 {
		t.Fatalf("%+v", s)
	}
}

// Random input may be refused by the kernel as too short, but the program
// must never return anything but pass or drop.
func FuzzProgram(t *testing.F) {
	t.Add(frame("10.1.1.1:1000", "10.1.1.9:80"))
	t.Add(tagged(frame("[fd00::1]:1", "[fd00::2]:2")))
	f := load(t)
	t.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 14 || len(data) > 3000 {
			return
		}
		ret, _, err := f.Program().Test(data)
		if err == nil && ret != xdpPass && ret != xdpDrop {
			t.Fatalf("verdict %d", ret)
		}
	})
}

// BenchmarkVerdict measures the program's cost per packet inside the kernel.
func BenchmarkVerdict(b *testing.B) {
	for _, c := range []struct {
		name  string
		block bool
	}{{"pass", false}, {"drop", true}} {
		b.Run(c.name, func(b *testing.B) {
			f := load(b)
			if c.block {
				f.BlockIP(netip.MustParseAddr("10.1.1.1"), time.Hour)
			}
			_, per, err := f.Program().Benchmark(frame("10.1.1.1:1000", "10.1.1.9:80"), 1_000_000, nil)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportMetric(float64(per.Nanoseconds()), "kernel-ns/pkt")
		})
	}
}
