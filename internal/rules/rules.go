// Package rules loads detection rules and matches them against protocol fields.
//
// One rule per line:
//
//	block id=1001 severity=high msg="Path traversal" when http.uri.decoded contains "../"
//	alert id=2001 severity=low msg="x" when dns.qname suffix ".bad.test" and dns.qtype equals "TXT"
//
// Actions: alert (report only), block (drop the source address),
// blockflow (drop this one connection direction).
// Operators: equals, contains, prefix, suffix, regex. Add "nocase" after the
// value to ignore case. All conditions of a rule must hold.
// Regular expressions use Go's RE2 engine, which has no catastrophic
// backtracking, so a hostile input cannot stall the sensor.
package rules

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// Action is what to do on a match.
type Action string

const (
	Alert     Action = "alert"
	Block     Action = "block"
	BlockFlow Action = "blockflow"
)

// Fields that exist, grouped by the moment they become available.
var fieldGroups = map[string]string{
	"http.method": "http", "http.uri": "http", "http.uri.decoded": "http",
	"http.anomaly": "http", "http.header.*": "http",
	"http.body": "http.body",
	"dns.qname": "dns", "dns.qtype": "dns",
	"tls.sni": "tls", "tls.ja3": "tls", "tls.ja4": "tls",
	"tcp.payload": "tcp.payload",
}

// Group returns the event group for a field name, or "" if unknown.
func Group(field string) string {
	if strings.Contains(field, "*") { // the table key below is not a field
		return ""
	}
	if strings.HasPrefix(field, "http.header.") && len(field) > len("http.header.") {
		return fieldGroups["http.header.*"]
	}
	return fieldGroups[field]
}

// Condition compares one field with a value.
type Condition struct {
	Field  string
	Op     string
	Value  string
	NoCase bool
	re     *regexp.Regexp
}

// Rule is a parsed rule.
type Rule struct {
	ID       int
	Action   Action
	Severity string
	Message  string
	Group    string
	Conds    []Condition
}

// Fields supplies the values of a field for the event being examined.
type Fields func(name string) []string

func (c *Condition) match(v string) bool {
	if c.re != nil {
		return c.re.MatchString(v)
	}
	want := c.Value
	if c.NoCase {
		v, want = strings.ToLower(v), strings.ToLower(want)
	}
	switch c.Op {
	case "equals":
		return v == want
	case "contains":
		return strings.Contains(v, want)
	case "prefix":
		return strings.HasPrefix(v, want)
	case "suffix":
		return strings.HasSuffix(v, want)
	}
	return false
}

// Match reports whether every condition is met by some value of its field.
func (r *Rule) Match(f Fields) bool {
next:
	for i := range r.Conds {
		for _, v := range f(r.Conds[i].Field) {
			if r.Conds[i].match(v) {
				continue next
			}
		}
		return false
	}
	return len(r.Conds) > 0
}

// Set is a collection of rules indexed by group.
type Set struct {
	ByGroup map[string][]*Rule
	Count   int
	// MaxStreamPattern is the longest tcp.payload pattern, which tells the
	// engine how many old bytes to keep so matches can span segments.
	MaxStreamPattern int
}

// Match returns the rules of a group that match.
func (s *Set) Match(group string, f Fields) []*Rule {
	var out []*Rule
	for _, r := range s.ByGroup[group] {
		if r.Match(f) {
			out = append(out, r)
		}
	}
	return out
}

// Load reads a rules file.
func Load(r io.Reader) (*Set, error) {
	set := &Set{ByGroup: map[string][]*Rule{}}
	seen := map[int]bool{}
	sc := bufio.NewScanner(r)
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		rule, err := Parse(text)
		if err != nil {
			return nil, fmt.Errorf("rules line %d: %w", line, err)
		}
		if seen[rule.ID] {
			return nil, fmt.Errorf("rules line %d: duplicate id %d", line, rule.ID)
		}
		seen[rule.ID] = true
		set.ByGroup[rule.Group] = append(set.ByGroup[rule.Group], rule)
		set.Count++
		if rule.Group == "tcp.payload" {
			for _, c := range rule.Conds {
				n := len(c.Value)
				if c.re != nil {
					n = 256 // a regex match may be longer than its source
				}
				set.MaxStreamPattern = max(set.MaxStreamPattern, n)
			}
		}
	}
	return set, sc.Err()
}

type token struct {
	text   string
	quoted bool
}

// tokenize splits on spaces and "=", honouring double quotes with the usual
// backslash escapes (\" \\ \r \n \t \xHH).
func tokenize(s string) ([]token, error) {
	var out []token
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case c == ' ' || c == '\t':
			i++
		case c == '#':
			return out, nil
		case c == '=':
			out = append(out, token{text: "="})
			i++
		case c == '"':
			j := i + 1
			for j < len(s) && s[j] != '"' {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(s) {
				return nil, fmt.Errorf("unterminated string")
			}
			v, err := strconv.Unquote(s[i : j+1])
			if err != nil {
				return nil, fmt.Errorf("bad string %s", s[i:j+1])
			}
			out = append(out, token{v, true})
			i = j + 1
		default:
			j := i
			for j < len(s) && !strings.ContainsRune(" \t=\"", rune(s[j])) {
				j++
			}
			out = append(out, token{text: s[i:j]})
			i = j
		}
	}
	return out, nil
}

// Parse parses a single rule.
func Parse(line string) (*Rule, error) {
	toks, err := tokenize(line)
	if err != nil {
		return nil, err
	}
	if len(toks) == 0 {
		return nil, fmt.Errorf("empty rule")
	}
	r := &Rule{Action: Action(toks[0].text), Severity: "medium", ID: -1}
	if r.Action != Alert && r.Action != Block && r.Action != BlockFlow {
		return nil, fmt.Errorf("unknown action %q", toks[0].text)
	}
	i := 1
	for i < len(toks) && !(toks[i].text == "when" && !toks[i].quoted) {
		if i+2 >= len(toks) || toks[i+1].text != "=" {
			return nil, fmt.Errorf("expected key=value near %q", toks[i].text)
		}
		key, val := toks[i].text, toks[i+2].text
		switch key {
		case "id":
			if r.ID, err = strconv.Atoi(val); err != nil || r.ID < 0 {
				return nil, fmt.Errorf("bad id %q", val)
			}
		case "severity":
			r.Severity = val
		case "msg":
			r.Message = val
		default:
			return nil, fmt.Errorf("unknown option %q", key)
		}
		i += 3
	}
	if r.ID < 0 {
		return nil, fmt.Errorf("missing id")
	}
	if i >= len(toks) {
		return nil, fmt.Errorf("missing 'when'")
	}
	i++ // "when"
	for {
		if i+2 >= len(toks) {
			return nil, fmt.Errorf("incomplete condition")
		}
		c := Condition{Field: toks[i].text, Op: toks[i+1].text, Value: toks[i+2].text}
		if !toks[i+2].quoted {
			return nil, fmt.Errorf("value %q must be quoted", c.Value)
		}
		if c.Value == "" {
			return nil, fmt.Errorf("empty value")
		}
		i += 3
		if i < len(toks) && toks[i].text == "nocase" {
			c.NoCase = true
			i++
		}
		switch c.Op {
		case "equals", "contains", "prefix", "suffix":
		case "regex":
			expr := c.Value
			if c.NoCase {
				expr = "(?i)" + expr
			}
			if c.re, err = regexp.Compile(expr); err != nil {
				return nil, fmt.Errorf("bad regex: %w", err)
			}
		default:
			return nil, fmt.Errorf("unknown operator %q", c.Op)
		}
		group := Group(c.Field)
		if group == "" {
			return nil, fmt.Errorf("unknown field %q", c.Field)
		}
		if r.Group != "" && r.Group != group {
			return nil, fmt.Errorf("conditions mix %s and %s fields", r.Group, group)
		}
		r.Group = group
		r.Conds = append(r.Conds, c)
		if i == len(toks) {
			return r, nil
		}
		if toks[i].text != "and" {
			return nil, fmt.Errorf("expected 'and', got %q", toks[i].text)
		}
		i++
	}
}
