package anomaly

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

var (
	src = netip.MustParseAddr("10.0.0.1")
	dst = netip.MustParseAddr("10.0.0.2")
	t0  = time.Unix(1000, 0)
)

func scan(d *Detector, n int, gap time.Duration) (found []Finding) {
	for i := 0; i < n; i++ {
		to := netip.AddrPortFrom(dst, uint16(i+1))
		conn := to.String()
		found = append(found, d.SYN(src, to, conn, t0.Add(time.Duration(i)*gap))...)
		d.Established(src, conn)
	}
	return found
}

func TestPortScan(t *testing.T) {
	if f := scan(New(Defaults()), 100, time.Millisecond); len(f) != 1 || f[0].Kind != "port-scan" {
		t.Fatalf("%v", f)
	}
	// The same ports spread over a long time are not a scan.
	if f := scan(New(Defaults()), 100, time.Second); len(f) != 0 {
		t.Fatalf("slow scan flagged: %v", f)
	}
}

func TestSynFlood(t *testing.T) {
	d, to := New(Defaults()), netip.AddrPortFrom(dst, 80)
	var found []Finding
	for i := 0; i < 500; i++ {
		found = append(found, d.SYN(src, to, fmt.Sprint(i), t0)...)
	}
	if len(found) != 1 || found[0].Kind != "syn-flood" {
		t.Fatalf("%v", found)
	}
}

func TestDNSTunnelAndOrdinaryNames(t *testing.T) {
	d := New(Defaults())
	for i := 0; i < 200; i++ {
		if f := d.DNSQuery(src, fmt.Sprintf("host%d.corp.example.com", i), t0); f != nil {
			t.Fatalf("ordinary names flagged: %v", f)
		}
	}
	var found []Finding
	for i := 0; i < 60; i++ {
		found = append(found, d.DNSQuery(src, fmt.Sprintf("9f3a7c1e5b8d2046%08x.t.evil.test", i*2654435761), t0)...)
	}
	if len(found) != 1 || found[0].Kind != "dns-tunnel" {
		t.Fatalf("%v", found)
	}
}

func TestHTTPErrors(t *testing.T) {
	d := New(Defaults())
	var found []Finding
	for i := 0; i < 100; i++ {
		found = append(found, d.HTTPStatus(src, 404, t0)...)
		found = append(found, d.HTTPStatus(dst, 200, t0)...)
	}
	if len(found) != 1 || found[0].Source != src {
		t.Fatalf("%v", found)
	}
}
