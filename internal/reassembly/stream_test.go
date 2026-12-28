package reassembly

import (
	"bytes"
	"math/rand"
	"testing"
)

func feed(s *Stream, segs ...struct {
	off  uint32
	data string
}) (string, Events) {
	var out []byte
	var ev Events
	for _, g := range segs {
		d, e := s.Insert(100+g.off, []byte(g.data))
		out, ev = append(out, d...), ev|e
	}
	return string(out), ev
}

type seg = struct {
	off  uint32
	data string
}

func newStream(p Policy) *Stream {
	s := &Stream{Policy: p}
	s.Start(100)
	return s
}

func TestOrdering(t *testing.T) {
	cases := map[string][]seg{
		"in order":     {{0, "hello "}, {6, "world"}},
		"reversed":     {{6, "world"}, {0, "hello "}},
		"duplicated":   {{0, "hello "}, {0, "hello "}, {6, "world"}, {6, "world"}},
		"overlapping":  {{3, "lo wor"}, {0, "hello"}, {7, "orld"}},
		"one byte gap": {{0, "hello"}, {6, "world"}, {5, " "}},
	}
	for name, segs := range cases {
		for _, p := range []Policy{Linux, First, Last} {
			got, ev := feed(newStream(p), segs...)
			if got != "hello world" || ev&Conflict != 0 {
				t.Errorf("%s policy %d: got %q events %b", name, p, got, ev)
			}
		}
	}
}

// The same hostile segments must produce a different, predictable stream under
// each policy, and always be reported.
func TestConflictingOverlap(t *testing.T) {
	cases := []struct {
		name               string
		segs               []seg
		linux, first, last string
	}{
		{"same range twice", []seg{{1, "AAAA"}, {1, "BBBB"}, {0, "x"}},
			"xAAAA", "xAAAA", "xBBBB"},
		{"later covers earlier", []seg{{2, "AA"}, {1, "BBBB"}, {0, "x"}},
			"xBBBB", "xBAAB", "xBBBB"},
		{"starts lower", []seg{{3, "AAAA"}, {1, "BBBB"}, {0, "x"}},
			"xBBBBAA", "xBBAAAA", "xBBBBAA"},
		{"starts higher", []seg{{1, "AAAA"}, {3, "BBBB"}, {0, "x"}},
			"xAAAABB", "xAAAABB", "xAABBBB"},
		{"retransmit of delivered data", []seg{{0, "AAAA"}, {0, "BBBB"}},
			"AAAA", "AAAA", "AAAA"},
	}
	for _, c := range cases {
		for p, want := range map[Policy]string{Linux: c.linux, First: c.first, Last: c.last} {
			got, ev := feed(newStream(p), c.segs...)
			if got != want {
				t.Errorf("%s policy %d: got %q want %q", c.name, p, got, want)
			}
			if ev&Conflict == 0 {
				t.Errorf("%s policy %d: conflict not reported", c.name, p)
			}
		}
	}
}

func TestSequenceWrap(t *testing.T) {
	s := &Stream{}
	s.Start(0xfffffffd)
	s.Insert(3, []byte("ghi"))
	out, _ := s.Insert(0xfffffffd, []byte("abcdef"))
	if string(out) != "abcdefghi" {
		t.Fatalf("got %q", out)
	}
}

func TestWindowAndBufferLimits(t *testing.T) {
	s := newStream(Linux)
	if _, ev := s.Insert(100+Window+1, []byte("x")); ev&OutOfWindow == 0 {
		t.Error("far segment accepted")
	}
	chunk := make([]byte, 64<<10)
	var ev Events
	for i := 0; i < 8; i++ {
		_, e := s.Insert(uint32(101+i*len(chunk)), chunk)
		ev |= e
	}
	if ev&BufferFull == 0 || s.Buffered() > MaxBuffered {
		t.Errorf("buffer not bounded: %d bytes, events %b", s.Buffered(), ev)
	}
	// Filling the gap must still work when the buffer is full.
	if out, _ := s.Insert(100, []byte("y")); len(out) < MaxBuffered/2 {
		t.Errorf("full buffer did not drain: %d", len(out))
	}
}

func TestSkipLostData(t *testing.T) {
	s := newStream(Linux)
	s.Insert(105, []byte("world"))
	if out, ev := s.Acked(102); len(out) != 0 || ev != 0 {
		t.Fatal("skipped although the gap was not acknowledged")
	}
	out, ev := s.Acked(110)
	if string(out) != "world" || ev&Gap == 0 {
		t.Fatalf("got %q %b", out, ev)
	}
}

// checkRandom cuts data into random overlapping pieces that agree with each
// other, delivers them in random order, and requires the original back.
func checkRandom(t *testing.T, data []byte, seed int64) {
	if len(data) == 0 || len(data) > 4096 {
		return
	}
	r := rand.New(rand.NewSource(seed))
	type piece struct{ from, to int }
	var pieces []piece
	for at := 0; at < len(data); {
		n := 1 + r.Intn(64)
		pieces = append(pieces, piece{at, min(at+n, len(data))})
		at += n
	}
	for i := r.Intn(20); i > 0; i-- {
		from := r.Intn(len(data))
		pieces = append(pieces, piece{from, min(from+1+r.Intn(200), len(data))})
	}
	r.Shuffle(len(pieces), func(i, j int) { pieces[i], pieces[j] = pieces[j], pieces[i] })
	base := r.Uint32() // exercises wrap-around
	for _, p := range []Policy{Linux, First, Last} {
		s := &Stream{Policy: p}
		s.Start(base)
		var out []byte
		for _, q := range pieces {
			d, ev := s.Insert(base+uint32(q.from), data[q.from:q.to])
			if ev&(Conflict|BufferFull|OutOfWindow) != 0 {
				t.Fatalf("policy %d: unexpected events %b", p, ev)
			}
			out = append(out, d...)
		}
		if !bytes.Equal(out, data) || s.Buffered() != 0 {
			t.Fatalf("policy %d seed %d: got %d bytes want %d, %d buffered",
				p, seed, len(out), len(data), s.Buffered())
		}
	}
}

func TestRandomReassembly(t *testing.T) {
	data := make([]byte, 3000)
	for seed := int64(0); seed < 500; seed++ {
		rand.New(rand.NewSource(seed + 1)).Read(data)
		checkRandom(t, data, seed)
	}
}

func FuzzReassembly(f *testing.F) {
	f.Add([]byte("GET /etc/passwd HTTP/1.1\r\n\r\n"), int64(1))
	f.Fuzz(checkRandom)
}

// Arbitrary, contradictory segments must never panic or break the accounting.
func FuzzHostileSegments(f *testing.F) {
	f.Add([]byte{0, 4, 1, 2, 3, 2, 9, 0, 0}, uint8(0))
	f.Fuzz(func(t *testing.T, script []byte, policy uint8) {
		s := &Stream{Policy: Policy(policy % 3)}
		s.Start(1000)
		var delivered int64
		for i := 0; i+2 < len(script); i += 3 {
			seq := 1000 + uint32(int32(int8(script[i]))) + uint32(delivered)
			data := bytes.Repeat([]byte{script[i+2]}, int(script[i+1]))
			var out []byte
			if script[i+2]%11 == 0 {
				out, _ = s.Acked(seq)
			} else {
				out, _ = s.Insert(seq, data)
			}
			delivered += int64(len(out))
			sum, last, end := 0, int64(0), int64(0)
			for _, p := range s.pending {
				// Ordered, never deliverable, and (except under Linux, which
				// keeps segments whole) never overlapping.
				if len(p.data) == 0 || p.off <= s.delivered || p.off < last ||
					s.Policy != Linux && p.off < end {
					t.Fatalf("pending list invariant broken at %d", p.off)
				}
				last, end = p.off, p.end()
				sum += len(p.data)
			}
			if sum != s.Buffered() {
				t.Fatalf("buffered=%d, actual %d", s.Buffered(), sum)
			}
		}
	})
}
