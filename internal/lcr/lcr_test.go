package lcr

import (
	"errors"
	"reflect"
	"testing"
)

func mustCompile(t *testing.T, rules ...Rule) *Table {
	t.Helper()
	tb, err := Compile(rules)
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

func single(name, prefix string, peers ...string) Rule {
	var ms []Member
	for _, p := range peers {
		ms = append(ms, Member{Peer: p})
	}
	return Rule{Name: name, Prefix: prefix, Tiers: []Tier{{Priority: 1, Members: ms}}}
}

func TestLongestPrefix(t *testing.T) {
	tb := mustCompile(t, single("uk", "44", "a"), single("uk-mobile", "447700", "b"), single("all", "", "c"))
	for dest, want := range map[string]string{"+447700900123": "uk-mobile", "+442071234567": "uk", "+15550100": "all"} {
		r, ok := tb.Match(Request{Destination: dest})
		if !ok || r.Name != want {
			t.Errorf("%s: got %v want %s", dest, r, want)
		}
	}
}

func TestSelectorsBreakTies(t *testing.T) {
	generic := single("generic", "447700")
	generic.Tiers[0].Members = []Member{{Peer: "g"}}
	sp := single("sponsor", "447700", "s")
	sp.Sponsor = "acme"
	orig := single("orig", "447700", "o")
	orig.OriginatorPrefix = "1555"
	tb := mustCompile(t, generic, sp, orig)
	if r, _ := tb.Match(Request{Destination: "447700900001", Sponsor: "acme"}); r.Name != "sponsor" {
		t.Errorf("got %s", r.Name)
	}
	if r, _ := tb.Match(Request{Destination: "447700900001", Sponsor: "other"}); r.Name != "generic" {
		t.Errorf("got %s", r.Name)
	}
	if r, _ := tb.Match(Request{Destination: "447700900001", Originator: "+15550100"}); r.Name != "orig" {
		t.Errorf("got %s", r.Name)
	}
	ing := single("ing", "447700", "i")
	ing.Ingress = "sip"
	tb = mustCompile(t, generic, ing)
	if r, _ := tb.Match(Request{Destination: "447700900001", Ingress: "smpp"}); r.Name != "generic" {
		t.Errorf("got %s", r.Name)
	}
	if r, _ := tb.Match(Request{Destination: "447700900001", Ingress: "sip"}); r.Name != "ing" {
		t.Errorf("got %s", r.Name)
	}
}

func TestTierOrderAndWeights(t *testing.T) {
	tb := mustCompile(t, Rule{Name: "r", Prefix: "1", Tiers: []Tier{
		{Priority: 2, Members: []Member{{Peer: "backup"}}},
		{Priority: 1, Members: []Member{{Peer: "a", Weight: 3}, {Peer: "b", Weight: 1}}},
	}})
	// rnd=0 picks the first member; rnd close to 1 picks the last.
	got, _, err := tb.Select(Request{Destination: "15550100"}, func() float64 { return 0 })
	if err != nil || !reflect.DeepEqual(got, []string{"a", "b", "backup"}) {
		t.Fatalf("got %v %v", got, err)
	}
	got, _, _ = tb.Select(Request{Destination: "15550100"}, func() float64 { return 0.99 })
	if !reflect.DeepEqual(got, []string{"b", "a", "backup"}) {
		t.Fatalf("got %v", got)
	}
	// Weighted distribution: a (3) should win first place ~75% of the time.
	n, a := 4000, 0
	for i := 0; i < n; i++ {
		o, _, _ := tb.Select(Request{Destination: "15550100"}, nil)
		if o[0] == "a" {
			a++
		}
	}
	if a < n*65/100 || a > n*85/100 {
		t.Errorf("weight skew: a first %d/%d", a, n)
	}
}

func TestNoRouteAndHolder(t *testing.T) {
	var h Holder
	if _, _, err := h.Select(Request{Destination: "1555"}, nil); !errors.Is(err, ErrNoRoute) {
		t.Fatal("want fail-closed before load")
	}
	h.Store(mustCompile(t, single("x", "44", "a")))
	if _, _, err := h.Select(Request{Destination: "1555"}, nil); !errors.Is(err, ErrNoRoute) {
		t.Fatal("want no route")
	}
	h.Store(mustCompile(t, single("x", "1555", "a")))
	if o, _, err := h.Select(Request{Destination: "15550100"}, nil); err != nil || o[0] != "a" {
		t.Fatalf("hot reload: %v %v", o, err)
	}
}

func TestCompileValidation(t *testing.T) {
	for _, r := range []Rule{
		{Prefix: "1", Tiers: []Tier{{Members: []Member{{Peer: "a"}}}}},
		{Name: "x", Prefix: "1"},
		{Name: "x", Prefix: "1a", Tiers: []Tier{{Members: []Member{{Peer: "a"}}}}},
		{Name: "x", Prefix: "1", Tiers: []Tier{{}}},
		{Name: "x", Prefix: "1", Tiers: []Tier{{Members: []Member{{Peer: ""}}}}},
		{Name: "x", Prefix: "1", Tiers: []Tier{{Members: []Member{{Peer: "a", Weight: -1}}}}},
	} {
		if _, err := Compile([]Rule{r}); err == nil {
			t.Errorf("expected error for %+v", r)
		}
	}
}
