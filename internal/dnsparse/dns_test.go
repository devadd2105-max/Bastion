package dnsparse

import (
	"testing"

	"bastion/internal/pktgen"
)

func TestQuery(t *testing.T) {
	m, err := Parse(pktgen.DNSQuery(7, "WWW.Example.COM", 16))
	if err != nil || m.ID != 7 || m.Response || m.Questions[0].Name != "www.example.com" ||
		TypeName(m.Questions[0].Type) != "TXT" {
		t.Fatalf("%+v %v", m, err)
	}
}

func TestCompression(t *testing.T) {
	msg := pktgen.DNSQuery(1, "example.com", 1)
	msg[2], msg[7] = 0x81, 1
	msg = append(msg, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34)
	m, err := Parse(msg)
	if err != nil || len(m.Answers) != 1 || m.Answers[0].Name != "example.com" || m.Answers[0].DataLen != 4 {
		t.Fatalf("%+v %v", m, err)
	}
}

func TestHostileNames(t *testing.T) {
	header := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for name, tail := range map[string][]byte{
		"pointer to itself":   {0xc0, 12, 0, 1, 0, 1},
		"forward pointer":     {0xc0, 20, 0, 1, 0, 1},
		"label loop":          {1, 'a', 0xc0, 12, 0, 1, 0, 1},
		"reserved label type": {0x80, 0, 0, 1, 0, 1},
		"truncated":           {5, 'a'},
	} {
		if _, err := Parse(append(append([]byte(nil), header...), tail...)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEscaping(t *testing.T) {
	msg := append([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}, 4, 'a', '.', 0x1b, 'b', 0, 0, 1, 0, 1)
	m, err := Parse(msg)
	if err != nil || m.Questions[0].Name != `a\046\027b` {
		t.Fatalf("%q %v", m.Questions[0].Name, err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(pktgen.DNSQuery(1, "a.example.com", 1))
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := Parse(data)
		if err != nil {
			return
		}
		for _, q := range m.Questions {
			if len(q.Name) > 4*255 {
				t.Fatalf("name of %d bytes", len(q.Name))
			}
		}
	})
}
