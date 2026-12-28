//go:build linux

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"bastion/internal/capture"
	"bastion/internal/engine"
	"bastion/internal/packet"
	"bastion/internal/xdp"
)

func run(args []string) error {
	var o options
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	o.register(fs)
	iface := fs.String("iface", "", "interface to protect (required)")
	obj := fs.String("obj", "build/xdp_filter.o", "compiled XDP object")
	generic := fs.Bool("generic", false, "use generic XDP (slower, works on any driver)")
	dropFrags := fs.Bool("drop-fragments", false, "drop all IP fragments in the kernel")
	hostNS := fs.Bool("allow-root-netns", false,
		"permit attaching in the machine's main network namespace (a bad rule can cut you off)")
	statsEvery := fs.Duration("stats-every", 0, "print kernel counters at this interval")
	fs.Parse(args)

	if *iface == "" {
		return errors.New("-iface is required; there is deliberately no default")
	}
	if xdp.InInitialNetns() && !*hostNS {
		return errors.New("refusing to filter in the initial network namespace; " +
			"use a test namespace (scripts/netns-up.sh) or pass -allow-root-netns")
	}
	cfg, err := o.config()
	if err != nil {
		return err
	}
	filter, err := xdp.Load(*obj)
	if err != nil {
		return err
	}
	defer filter.Close()
	if err := filter.SetDropFragments(*dropFrags); err != nil {
		return err
	}
	if err := filter.Attach(*iface, *generic); err != nil {
		return err
	}
	// Open the capture after attaching: attaching can reset a link.
	sock, err := capture.Open(*iface)
	if err != nil {
		return err
	}
	defer sock.Close()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	e := engine.New(cfg, filter)
	fmt.Fprintf(os.Stderr, "bastion: protecting %s (%d rules); Ctrl-C to stop\n", *iface, cfg.Rules.Count)

	lastGC, lastStats := time.Now(), time.Now()
	for {
		select {
		case <-stop:
			return report(e, filter, sock, o.showCnt)
		default:
		}
		frame, err := sock.Read()
		if err != nil {
			return fmt.Errorf("capture: %w", err)
		}
		now := time.Now()
		if frame != nil {
			e.Process(frame, packet.LinkEthernet, now)
		}
		if now.Sub(lastGC) > 10*time.Second {
			if _, err := filter.Expire(); err != nil {
				fmt.Fprintln(os.Stderr, "bastion: expiring blocks:", err)
			}
			lastGC = now
		}
		if *statsEvery > 0 && now.Sub(lastStats) >= *statsEvery {
			if s, err := filter.Stats(); err == nil {
				fmt.Fprintf(os.Stderr, "bastion: kernel %+v\n", s)
			}
			lastStats = now
		}
	}
}

func report(e *engine.Engine, f *xdp.Filter, s *capture.Socket, full bool) error {
	k, err := f.Stats()
	if err != nil {
		return err
	}
	seen, drops := s.Stats()
	fmt.Fprintf(os.Stderr,
		"bastion: xdp pass=%d drop_ip=%d drop_flow=%d drop_frag=%d; capture frames=%d lost=%d; events=%d blocks=%d\n",
		k.Pass, k.DropIP, k.DropFlow, k.DropFrag, seen, drops, e.Stats.Events, e.Stats.Blocks)
	if full {
		printStats(e.Stats)
	}
	return nil
}
