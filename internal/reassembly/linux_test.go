package reassembly

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The testdata files hold what real Linux kernels delivered to an application
// for random, contradictory segment sequences (recorded by
// tests/differential.py).
//
// With two competing segments the Linux policy must match exactly. With three
// or more it is an approximation: the kernel keeps segments in a balanced tree
// and what it does can depend on which nodes a new segment passes on the way
// down, which this code does not model. Every such case must still be reported
// as a Conflict, and that is checked here too.
func TestAgainstLinuxKernel(t *testing.T) {
	files, _ := filepath.Glob("testdata/linux_*.json")
	if len(files) == 0 {
		t.Fatal("no recordings")
	}
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var rec struct {
			Kernel string
			Pairs  bool
			Cases  []struct {
				Segments [][]any
				Received string
			}
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		match := map[Policy]int{}
		for i, c := range rec.Cases {
			for _, p := range []Policy{Linux, First, Last} {
				s := &Stream{Policy: p}
				s.Start(1000)
				var got []byte
				var ev Events
				for _, g := range c.Segments {
					out, e := s.Insert(1000+uint32(g[0].(float64)), []byte(g[1].(string)))
					got, ev = append(got, out...), ev|e
				}
				if string(got) == c.Received {
					match[p]++
				} else if rec.Pairs && p == Linux {
					t.Errorf("kernel %s case %d %v: received %q, policy gave %q",
						rec.Kernel, i, c.Segments, c.Received, got)
				}
				// Each segment has its own letter, so any overlap conflicts.
				if ev&Overlap != 0 && ev&Conflict == 0 {
					t.Errorf("case %d policy %d: conflicting overlap not reported", i, p)
				}
			}
		}
		n := len(rec.Cases)
		t.Logf("kernel %s, pairs=%v, %d cases: linux %d, first %d, last %d", rec.Kernel,
			rec.Pairs, n, match[Linux], match[First], match[Last])
		if match[Linux]*10 < n*9 {
			t.Errorf("linux policy matched only %d of %d", match[Linux], n)
		}
	}
}
