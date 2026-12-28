package httpparse

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// parse feeds s in pieces of n bytes and describes every event.
func parse(p *Parser, s string, n int) (out []string, err error) {
	for len(s) > 0 && err == nil {
		k := min(n, len(s))
		var ev []Event
		ev, err = p.Feed([]byte(s[:k]))
		s = s[k:]
		for _, e := range ev {
			if e.Body {
				out = append(out, "body "+string(e.Msg.Body))
			} else {
				out = append(out, fmt.Sprintf("head %s %s %d %v", e.Msg.Method, e.Msg.URI, e.Msg.Status, e.Msg.Anomalies))
			}
		}
	}
	return out, err
}

const pipelined = "GET /a HTTP/1.1\r\nHost: x\r\n\r\n" +
	"POST /b HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello" +
	"POST /c HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\nX-T: 1\r\n\r\n"

// However the bytes are cut up, the result must be identical.
func TestChunkingIndependence(t *testing.T) {
	want := []string{"head GET /a 0 []", "head POST /b 0 []", "body hello", "head POST /c 0 []", "body abcde"}
	for _, n := range []int{1, 2, 3, 7, 1000} {
		got, err := parse(NewRequestParser(), pipelined, n)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("n=%d: %v %q", n, err, got)
		}
	}
}

func TestAnomalies(t *testing.T) {
	for want, req := range map[string]string{
		"cl-and-te":                  "POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
		"conflicting-content-length": "POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n",
		"space-before-colon":         "GET / HTTP/1.1\r\nHost : x\r\n\r\n",
		"obs-fold":                   "GET / HTTP/1.1\r\nA: b\r\n c\r\n\r\n",
		"bare-lf":                    "GET / HTTP/1.1\nHost: x\n\n",
		"bad-content-length":         "POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
		"space-in-uri":               "GET /a b HTTP/1.1\r\n\r\n",
	} {
		got, _ := parse(NewRequestParser(), req, 1000)
		if len(got) == 0 || !strings.Contains(got[0], want) {
			t.Errorf("%s: %q", want, got)
		}
	}
}

func TestResponses(t *testing.T) {
	p := NewResponseParser()
	heads := []bool{true, false}
	p.HeadPending = func() bool { h := heads[0]; heads = heads[1:]; return h }
	got, err := parse(p, "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n"+
		"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno", 1)
	want := []string{"head   200 []", "head   404 []", "body no"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%v %q", err, got)
	}
}

func TestNotHTTPAndLimits(t *testing.T) {
	for _, s := range []string{
		"\x00\x01\x02 binary\r\n",
		"GET /" + strings.Repeat("a", maxHeaderBytes+10),
		"GET / HTTP/1.1\r\n" + strings.Repeat("a: b\r\n", maxHeaders+1),
		"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
	} {
		if _, err := parse(NewRequestParser(), s, 4096); err == nil {
			t.Errorf("accepted %.40q", s)
		}
	}
}

func TestBodyCapAndClose(t *testing.T) {
	p := NewRequestParser()
	got, _ := parse(p, fmt.Sprintf("POST / HTTP/1.1\r\nContent-Length: %d\r\n\r\n%s",
		MaxBody*2, strings.Repeat("z", MaxBody*2)), 4096)
	if len(got) != 2 || len(got[1]) != MaxBody+len("body ") {
		t.Fatalf("%d events", len(got))
	}
	p = NewRequestParser()
	parse(p, "POST / HTTP/1.1\r\nContent-Length: 100\r\n\r\npartial", 1000)
	if ev := p.Close(); len(ev) != 1 || string(ev[0].Msg.Body) != "partial" {
		t.Fatalf("%v", ev)
	}
}

func TestDecodeURI(t *testing.T) {
	for in, want := range map[string]string{
		"/a%2e%2e%2fb":   "/a../b",
		"/%252e%252e%2f": "/../",
		"/100%/%zz":      "/100%/%zz",
	} {
		if got, _ := DecodeURI(in); got != want {
			t.Errorf("%q -> %q want %q", in, got, want)
		}
	}
}

func FuzzParser(f *testing.F) {
	f.Add([]byte(pipelined), true, uint8(3))
	f.Add([]byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n"), false, uint8(1))
	f.Fuzz(func(t *testing.T, data []byte, request bool, step uint8) {
		p := NewResponseParser()
		if request {
			p = NewRequestParser()
		}
		ev, _ := parse(p, string(data), int(step)+1)
		p.Close()
		for _, e := range ev {
			if len(e) > MaxBody+maxHeaderBytes+1024 {
				t.Fatal("unbounded event")
			}
		}
	})
}
