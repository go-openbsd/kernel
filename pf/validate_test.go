package pf

// Extracted from claimward/claimward-vpn-server at
// bdfe7401297a79d83515d5bf5107227751f8dfb6 (internal/pf/validate_test.go).

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

func goodPass() Spec {
	return Spec{Action: Pass, Quick: true, Iface: "wg0", AF: 4, Proto: protoTCP, SynOnly: true,
		SrcTable: "tbl", Dst: netip.MustParsePrefix("10.1.0.0/16"), PortLo: 80, PortHi: 90}
}

func goodMatch() Spec {
	return Spec{Action: Match, Iface: "wg0", AF: 6, Proto: protoTCP, MaxMSS: 1300}
}

func TestValidateEachDefect(t *testing.T) {
	tables := []Table{{Name: "tbl"}}
	mut := func(f func(*Spec)) Spec { s := goodPass(); f(&s); return s }
	mutM := func(f func(*Spec)) Spec { s := goodMatch(); f(&s); return s }
	cases := map[string]Spec{
		"not quick":         mut(func(s *Spec) { s.Quick = false }),
		"mss on pass":       mut(func(s *Spec) { s.MaxMSS = 1 }),
		"quick match":       mutM(func(s *Spec) { s.Quick = true }),
		"match without mss": mutM(func(s *Spec) { s.MaxMSS = 0 }),
		"match udp":         mutM(func(s *Spec) { s.Proto = protoUDP }),
		"match with table":  mutM(func(s *Spec) { s.SrcTable = "tbl" }),
		"match with dst":    mutM(func(s *Spec) { s.Dst = netip.MustParsePrefix("10.0.0.0/8") }),
		"unknown action":    mut(func(s *Spec) { s.Action = 9 }),
		"empty iface":       mut(func(s *Spec) { s.Iface = "" }),
		"long iface":        mut(func(s *Spec) { s.Iface = strings.Repeat("a", 16) }),
		"iface with space":  mut(func(s *Spec) { s.Iface = "wg 0" }),
		"family 5":          mut(func(s *Spec) { s.AF = 5 }),
		"protocol 1":        mut(func(s *Spec) { s.Proto, s.SynOnly, s.PortLo, s.PortHi = 1, false, 0, 0 }),
		"undefined table":   mut(func(s *Spec) { s.SrcTable = "nope" }),
		"table with inet6":  mut(func(s *Spec) { s.AF = 6; s.Dst = netip.Prefix{} }),
		"table with any af": mut(func(s *Spec) { s.AF = 0; s.Dst = netip.Prefix{} }),
		"ipv6 dst":          mut(func(s *Spec) { s.Dst = netip.MustParsePrefix("fd00::/8") }),
		"unmasked dst":      mut(func(s *Spec) { s.Dst = netip.MustParsePrefix("10.1.2.3/16") }),
		"dst with any af":   mut(func(s *Spec) { s.AF = 0; s.SrcTable = "" }),
		"ports w/o proto":   mut(func(s *Spec) { s.Proto = 0; s.SynOnly = false }),
		"port 0":            mut(func(s *Spec) { s.PortLo = 0 }),
		"reversed ports":    mut(func(s *Spec) { s.PortLo, s.PortHi = 9, 3 }),
		"syn-only udp":      mut(func(s *Spec) { s.Proto = protoUDP }),
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			if err := (Plan{Tables: tables, Rules: []Spec{s}}).Validate(); err == nil {
				t.Fatalf("%+v accepted", s)
			}
		})
	}
	// The controls: the good specs are accepted, with the neighbours of each
	// defect above (a single port, udp without SYN, no ports at all).
	ok := []Spec{goodPass(), goodMatch(),
		mut(func(s *Spec) { s.PortLo, s.PortHi = 80, 80 }),
		mut(func(s *Spec) { s.Proto, s.SynOnly = protoUDP, false }),
		mut(func(s *Spec) { s.Proto, s.SynOnly, s.PortLo, s.PortHi = 0, false, 0, 0 }),
		{Action: Block, Quick: true, Iface: "wg0"},
	}
	for i, s := range ok {
		if err := (Plan{Tables: tables, Rules: []Spec{s}}).Validate(); err != nil {
			t.Errorf("good spec %d: %v", i, err)
		}
	}
}

func TestValidateTablesAndCounts(t *testing.T) {
	for _, n := range []string{"", strings.Repeat("a", 32), "a b", "a-b", "a;b"} {
		if err := (Plan{Tables: []Table{{Name: n}}}).Validate(); err == nil {
			t.Errorf("table name %q accepted", n)
		}
	}
	if err := (Plan{Tables: []Table{{Name: strings.Repeat("a", 31)}}}).Validate(); err != nil {
		t.Errorf("31-byte name refused: %v", err)
	}
	blocks := make([]Spec, MaxRules+1)
	for i := range blocks {
		blocks[i] = Spec{Action: Block, Quick: true, Iface: "wg0"}
	}
	if err := (Plan{Rules: blocks}).Validate(); err == nil {
		t.Error("MaxRules+1 rules accepted")
	}
	if err := (Plan{Rules: blocks[:MaxRules]}).Validate(); err != nil {
		t.Errorf("MaxRules rules refused: %v", err)
	}
	tabs := make([]Table, MaxTables+1)
	for i := range tabs {
		tabs[i].Name = "t" + strconv.Itoa(i)
	}
	if err := (Plan{Tables: tabs}).Validate(); err == nil {
		t.Error("MaxTables+1 tables accepted")
	}
	if err := (Plan{Tables: tabs[:MaxTables]}).Validate(); err != nil {
		t.Errorf("MaxTables tables refused: %v", err)
	}
}

func TestBlockAll(t *testing.T) {
	p, err := BlockAll("wg0")
	if err != nil || len(p.Rules) != 1 || p.Rules[0].Action != Block {
		t.Fatalf("BlockAll = %+v, %v", p, err)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := BlockAll(""); err == nil {
		t.Fatal("empty interface accepted")
	}
}

func TestValidAnchor(t *testing.T) {
	for _, n := range []string{"a", "my-vpn_1.x", strings.Repeat("a", anchorNameSize-1)} {
		if err := validAnchor(n); err != nil {
			t.Errorf("anchor %q refused: %v", n, err)
		}
	}
	for _, n := range []string{"", strings.Repeat("a", anchorNameSize), "a/b", "a b", "a\"b", "a*", "a\x00b"} {
		if err := validAnchor(n); err == nil {
			t.Errorf("anchor %q accepted", n)
		}
	}
}

// What the kernel would keep once, or not as the IPv4 host it was given, makes
// the read-back disagree with the plan, so Validate refuses it.
func TestValidateRefusesTableDefects(t *testing.T) {
	a := netip.MustParseAddr("10.0.0.1")
	table := func(addrs ...netip.Addr) []Table { return []Table{{Name: "a", Addrs: addrs}} }
	cases := map[string][]Table{
		"table twice":   {{Name: "a"}, {Name: "a"}},
		"address twice": table(a, netip.MustParseAddr("10.0.0.2"), a),
		"ipv6":          table(netip.MustParseAddr("::1")),
		"ipv4-mapped":   table(netip.MustParseAddr("::ffff:10.0.0.1")),
		"unspecified":   table(netip.MustParseAddr("0.0.0.0")),
		"zero value":    table(netip.Addr{}),
	}
	for name, tables := range cases {
		if err := (Plan{Tables: tables}).Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// The same address in two tables is two entries for the kernel.
	two := []Table{{Name: "a", Addrs: []netip.Addr{a}}, {Name: "b", Addrs: []netip.Addr{a}}}
	if err := (Plan{Tables: two}).Validate(); err != nil {
		t.Errorf("one address in two tables: %v", err)
	}
}

func TestValidateBoundsTableAddresses(t *testing.T) {
	a := make([]netip.Addr, MaxAddrs+1)
	for i := range a {
		a[i] = netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
	}
	// Spread over two tables: the bound is on the total.
	split := func(n int) Plan {
		return Plan{Tables: []Table{{Name: "a", Addrs: a[:1]}, {Name: "b", Addrs: a[1:n]}}}
	}
	if err := split(MaxAddrs + 1).Validate(); err == nil || !strings.Contains(err.Error(), "addresses") {
		t.Errorf("MaxAddrs+1 addresses: %v", err)
	}
	if err := split(MaxAddrs).Validate(); err != nil {
		t.Errorf("MaxAddrs addresses refused: %v", err)
	}
}
