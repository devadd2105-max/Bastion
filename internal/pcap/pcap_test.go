package pcap

import (
	"bytes"
	"io"
	"testing"
	"time"
)

func TestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	w, err := NewWriter(&buf, 1)
	if err != nil {
		t.Fatal(err)
	}
	want := Record{time.Unix(1700000000, 123000), []byte("frame")}
	if err := w.Write(want); err != nil {
		t.Fatal(err)
	}
	r, err := NewReader(&buf)
	if err != nil || r.LinkType != 1 {
		t.Fatal(err)
	}
	got, err := r.Next()
	if err != nil || !got.Time.Equal(want.Time) || !bytes.Equal(got.Data, want.Data) {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := r.Next(); err != io.EOF {
		t.Fatalf("want EOF, got %v", err)
	}
}

func FuzzReader(f *testing.F) {
	var buf bytes.Buffer
	w, _ := NewWriter(&buf, 1)
	w.Write(Record{time.Unix(1, 0), []byte("abc")})
	f.Add(buf.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := NewReader(bytes.NewReader(data))
		if err != nil {
			return
		}
		for i := 0; i < 100; i++ {
			if _, err := r.Next(); err != nil {
				return
			}
		}
	})
}
