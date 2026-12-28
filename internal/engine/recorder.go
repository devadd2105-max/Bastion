package engine

import (
	"net/netip"
	"time"
)

// Recorder is a Blocker that only remembers, for replay and tests.
type Recorder struct {
	IPs   []netip.Addr
	Flows []FlowID
}

// BlockIP implements Blocker.
func (r *Recorder) BlockIP(a netip.Addr, _ time.Duration) error {
	r.IPs = append(r.IPs, a)
	return nil
}

// BlockFlow implements Blocker.
func (r *Recorder) BlockFlow(f FlowID, _ time.Duration) error {
	r.Flows = append(r.Flows, f)
	return nil
}
