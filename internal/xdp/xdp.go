//go:build linux

// Package xdp loads the packet filter into the kernel and writes block entries
// into its maps.
package xdp

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"bastion/internal/engine"
)

// These layouts must match bpf/xdp_filter.c byte for byte.
type blockVal struct {
	ExpiresNs uint64
	Hits      uint64
}

type flowKey struct {
	Src, Dst     [16]byte
	Sport, Dport [2]byte // network byte order
	Proto        uint8
	Pad          [3]byte
}

// Stats are the kernel-side counters, summed over all CPUs.
type Stats struct {
	Pass, DropIP, DropFlow, DropFrag, Malformed, NonIP uint64
}

// Filter is a loaded (and possibly attached) XDP program.
type Filter struct {
	coll *ebpf.Collection
	link link.Link
}

// monotonic reads the clock that bpf_ktime_get_ns uses.
func monotonic() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return uint64(ts.Nano()), nil
}

// Load reads the compiled object and runs it through the kernel verifier.
func Load(objPath string) (*Filter, error) {
	// Kernels before 5.11 charge map memory to RLIMIT_MEMLOCK.
	_ = unix.Setrlimit(unix.RLIMIT_MEMLOCK,
		&unix.Rlimit{Cur: unix.RLIM_INFINITY, Max: unix.RLIM_INFINITY})
	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		return nil, fmt.Errorf("read %s (run 'make bpf' first): %w", objPath, err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load XDP program (are you root?): %w", err)
	}
	return &Filter{coll: coll}, nil
}

// InInitialNetns reports whether we share PID 1's network namespace.
func InInitialNetns() bool {
	self, err1 := os.Readlink("/proc/self/ns/net")
	init, err2 := os.Readlink("/proc/1/ns/net")
	// If it cannot be determined, assume the dangerous case.
	return err1 != nil || err2 != nil || self == init
}

// Attach puts the filter on an interface. generic selects the slower mode that
// works on any driver. The kernel removes the program when this process exits,
// however it exits.
func (f *Filter) Attach(iface string, generic bool) error {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return fmt.Errorf("interface %q: %w", iface, err)
	}
	flags := link.XDPDriverMode
	if generic {
		flags = link.XDPGenericMode
	}
	f.link, err = link.AttachXDP(link.XDPOptions{
		Program: f.coll.Programs["bastion_filter"], Interface: ifc.Index, Flags: flags,
	})
	if err != nil {
		return fmt.Errorf("attach XDP to %s: %w", iface, err)
	}
	return nil
}

// Close detaches the program and frees the maps.
func (f *Filter) Close() error {
	var err error
	if f.link != nil {
		err = f.link.Close()
	}
	f.coll.Close()
	return err
}

func (f *Filter) value(ttl time.Duration) (blockVal, error) {
	now, err := monotonic()
	return blockVal{ExpiresNs: now + uint64(ttl)}, err
}

// BlockIP drops everything from addr for ttl.
func (f *Filter) BlockIP(addr netip.Addr, ttl time.Duration) error {
	v, err := f.value(ttl)
	if err != nil {
		return err
	}
	if addr.Is4() {
		return f.coll.Maps["blocked_v4"].Put(addr.As4(), v)
	}
	return f.coll.Maps["blocked_v6"].Put(addr.As16(), v)
}

func makeKey(id engine.FlowID) flowKey {
	k := flowKey{Src: id.Src.Addr().As16(), Dst: id.Dst.Addr().As16(), Proto: id.Proto}
	sp, dp := id.Src.Port(), id.Dst.Port()
	k.Sport = [2]byte{byte(sp >> 8), byte(sp)}
	k.Dport = [2]byte{byte(dp >> 8), byte(dp)}
	return k
}

// BlockFlow drops one direction of one connection for ttl.
func (f *Filter) BlockFlow(id engine.FlowID, ttl time.Duration) error {
	v, err := f.value(ttl)
	if err != nil {
		return err
	}
	return f.coll.Maps["blocked_flows"].Put(makeKey(id), v)
}

// SetDropFragments chooses whether all IP fragments are dropped.
func (f *Filter) SetDropFragments(on bool) error {
	var v uint32
	if on {
		v = 1
	}
	return f.coll.Maps["config"].Put(uint32(0), v)
}

func expire(m *ebpf.Map, size int, now uint64) (int, error) {
	// Collect first, delete afterwards: deleting while iterating a hash map
	// can restart the iteration.
	var stale [][]byte
	k := make([]byte, size)
	var v blockVal
	it := m.Iterate()
	for it.Next(&k, &v) {
		if v.ExpiresNs <= now {
			stale = append(stale, append([]byte(nil), k...))
		}
	}
	if err := it.Err(); err != nil {
		return 0, err
	}
	for _, s := range stale {
		if err := m.Delete(s); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return 0, err
		}
	}
	return len(stale), nil
}

// Expire deletes lapsed entries. The kernel already ignores them; this frees
// the space.
func (f *Filter) Expire() (int, error) {
	now, err := monotonic()
	if err != nil {
		return 0, err
	}
	total := 0
	for name, size := range map[string]int{
		"blocked_v4": 4, "blocked_v6": 16, "blocked_flows": int(unsafe.Sizeof(flowKey{})),
	} {
		n, err := expire(f.coll.Maps[name], size, now)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// Stats sums the per-CPU counters.
func (f *Filter) Stats() (Stats, error) {
	var sums [6]uint64
	for i := range sums {
		var perCPU []uint64
		if err := f.coll.Maps["stats"].Lookup(uint32(i), &perCPU); err != nil {
			return Stats{}, err
		}
		for _, v := range perCPU {
			sums[i] += v
		}
	}
	return Stats{sums[0], sums[1], sums[2], sums[3], sums[4], sums[5]}, nil
}

// Program exposes the program for test runs.
func (f *Filter) Program() *ebpf.Program { return f.coll.Programs["bastion_filter"] }
