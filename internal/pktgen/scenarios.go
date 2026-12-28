package pktgen

import (
	"fmt"
	"net/netip"

	"bastion/internal/packet"
)

// Scenario is one named sample capture.
type Scenario struct {
	Name, About string
	Build       func(t *Trace)
}

const web = "10.99.0.2:80"

// Scenarios are the attack and evasion samples shipped with the project.
func Scenarios() []Scenario {
	return []Scenario{
		{"clean", "ordinary HTTP, DNS and TLS: should raise no alerts", func(t *Trace) {
			c := t.Dial("10.99.0.1:40000", web)
			c.Send("GET /index.html HTTP/1.1\r\nHost: shop.test\r\n\r\n")
			c.Reply("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
			c.Close()
			t.Add(UDP(netip.MustParseAddrPort("10.99.0.1:5353"), netip.MustParseAddrPort("10.99.0.2:53"),
				DNSQuery(7, "www.example.com", 1)))
			s := t.Dial("10.99.0.1:40001", "10.99.0.2:443")
			s.Send(string(ClientHello("shop.test")))
			s.Close()
		}},
		{"traversal-split", "path traversal split over out-of-order segments", func(t *Trace) {
			c := t.Dial("10.99.0.10:41000", web)
			req := "GET /static/../../etc/passwd HTTP/1.1\r\nHost: shop.test\r\n\r\n"
			c.At(20, req[20:])
			c.At(0, req[:9])
			c.At(9, req[9:20])
			c.CSeq += uint32(len(req))
			c.Close()
		}},
		{"overlap-evasion", "two different copies of the same bytes", func(t *Trace) {
			c := t.Dial("10.99.0.11:41001", web)
			// Held back behind a gap: a decoy arrives, then the real bytes.
			c.At(4, "/index.htm")
			c.At(4, "/etc/passwd HTTP/1.1\r\nHost: shop.test\r\n\r\n")
			c.At(0, "GET ")
		}},
		{"injection-decoys", "bad checksum and forged RST that the server would ignore", func(t *Trace) {
			c := t.Dial("10.99.0.12:41002", web)
			c.Send("GET /cgi?cmd=")
			t.Add(TCP(Segment{Src: c.Client, Dst: c.Server, Seq: c.CSeq, Ack: c.SSeq,
				Flags: packet.ACK, Payload: []byte("harmless"), BadChecksum: true}))
			t.Add(TCP(Segment{Src: c.Client, Dst: c.Server, Seq: c.CSeq + 9999, Flags: packet.RST}))
			c.Send(";cat+/etc/shadow HTTP/1.1\r\nHost: shop.test\r\n\r\n")
		}},
		{"fragmented", "a request split across IP fragments", func(t *Trace) {
			c := t.Dial("10.99.0.13:41003", web)
			l4 := TCPBytes(Segment{Src: c.Client, Dst: c.Server, Seq: c.CSeq, Ack: c.SSeq,
				Flags:   packet.ACK | packet.PSH,
				Payload: []byte("GET /login?user=admin'%20OR%20'1'='1 HTTP/1.1\r\nHost: shop.test\r\n\r\n")})
			src, dst := c.Client.Addr(), c.Server.Addr()
			t.Add(ethernet(src, IPv4(src, dst, packet.ProtoTCP, 64, 77, 5, l4[40:])))
			t.Add(ethernet(src, IPv4(src, dst, packet.ProtoTCP, 64, 77, 0x2000, l4[:40])))
		}},
		{"smuggling", "Content-Length together with Transfer-Encoding", func(t *Trace) {
			c := t.Dial("10.99.0.14:41004", web)
			c.Send("POST / HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 6\r\n" +
				"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\nX")
		}},
		{"bad-tls", "TLS to a listed domain", func(t *Trace) {
			c := t.Dial("10.99.0.15:41005", "10.99.0.2:443")
			hello := string(ClientHello("c2.bad.test"))
			c.Send(hello[:30])
			c.Send(hello[30:])
		}},
		{"dns-tunnel", "data encoded into query names", func(t *Trace) {
			src, dst := netip.MustParseAddrPort("10.99.0.16:5000"), netip.MustParseAddrPort("10.99.0.2:53")
			x := uint64(0x9e3779b97f4a7c15)
			for i := 0; i < 40; i++ {
				x ^= x << 13
				x ^= x >> 7
				x ^= x << 17
				t.Add(UDP(src, dst, DNSQuery(uint16(i), fmt.Sprintf("%016x%016x.exfil.test", x, x*0x2545f4914f6cdd1d), 16)))
			}
		}},
		{"port-scan", "one source probing many ports", func(t *Trace) {
			for port := 1; port <= 40; port++ {
				t.Add(TCP(Segment{Src: netip.MustParseAddrPort("10.99.0.17:45000"),
					Dst: netip.AddrPortFrom(netip.MustParseAddr("10.99.0.2"), uint16(port)),
					Seq: 1, Flags: packet.SYN}))
			}
		}},
	}
}
