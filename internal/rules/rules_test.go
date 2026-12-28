package rules

import (
	"os"
	"strings"
	"testing"
)

func TestDefaultRulesLoad(t *testing.T) {
	f, err := os.Open("../../rules/default.rules")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s, err := Load(f)
	if err != nil || s.Count < 10 {
		t.Fatal(s, err)
	}
}

func fields(m map[string]string) Fields {
	return func(n string) []string {
		if v, ok := m[n]; ok {
			return []string{v}
		}
		return nil
	}
}

func TestMatch(t *testing.T) {
	r, err := Parse(`block id=1 severity=high msg="a \"quoted\" msg" when ` +
		`http.uri contains "ADMIN" nocase and http.method equals "POST"`)
	if err != nil {
		t.Fatal(err)
	}
	if r.Message != `a "quoted" msg` || r.Group != "http" || r.Action != Block {
		t.Fatalf("%+v", r)
	}
	if !r.Match(fields(map[string]string{"http.uri": "/admin", "http.method": "POST"})) {
		t.Error("no match")
	}
	if r.Match(fields(map[string]string{"http.uri": "/admin", "http.method": "GET"})) {
		t.Error("matched one of two conditions")
	}
}

func TestErrors(t *testing.T) {
	for _, s := range []string{
		``, `drop id=1 when tcp.payload contains "x"`, `alert when tcp.payload contains "x"`,
		`alert id=1 when tcp.payload contains x`, `alert id=1 when nope contains "x"`,
		`alert id=1 when http.header.* contains "x"`, `alert id=1 when tcp.payload like "x"`,
		`alert id=1 when tcp.payload regex "("`, `alert id=1 when tcp.payload contains ""`,
		`alert id=1 when tcp.payload contains "x" and dns.qname equals "y"`,
		`alert id=1 msg="unterminated when tcp.payload contains "x"`,
		`alert id=1 when tcp.payload contains "x" and`,
	} {
		if _, err := Parse(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	dup := "alert id=1 when tcp.payload contains \"x\"\n"
	if _, err := Load(strings.NewReader(dup + dup)); err == nil {
		t.Error("duplicate id accepted")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(`block id=1 severity=high msg="x" when http.uri regex "a.*b" nocase and http.method equals "GET"`)
	f.Fuzz(func(t *testing.T, s string) {
		r, err := Parse(s)
		if err == nil {
			r.Match(func(string) []string { return []string{s} })
		}
	})
}
