package engine_test

import (
	"os"
	"strings"
	"testing"

	"bastion/internal/engine"
	"bastion/internal/packet"
	"bastion/internal/pktgen"
	"bastion/internal/rules"
)

// Bulk transfer through the whole userspace pipeline.
func BenchmarkBulk(b *testing.B) {
	f, err := os.Open("../../rules/default.rules")
	if err != nil {
		b.Fatal(err)
	}
	defer f.Close()
	set, err := rules.Load(f)
	if err != nil {
		b.Fatal(err)
	}
	tr := pktgen.NewTrace()
	c := tr.Dial("10.0.0.1:999", "10.0.0.2:80")
	c.Send("GET / HTTP/1.1\r\n\r\n")
	c.Reply("HTTP/1.1 200 OK\r\nContent-Length: 1448000\r\n\r\n")
	for i := 0; i < 1000; i++ {
		c.Reply(strings.Repeat("abcdefgh", 181))
	}
	var bytes int
	for _, r := range tr.Records {
		bytes += len(r.Data)
	}
	b.SetBytes(int64(bytes))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		e := engine.New(engine.Config{Rules: set}, nil)
		for _, r := range tr.Records {
			e.Process(r.Data, packet.LinkEthernet, r.Time)
		}
	}
}
