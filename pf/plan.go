// Package pf loads rules and tables into one anchor of OpenBSD's pf(4)
// through /dev/pf ioctls, and reads them back. No pfctl is run.
//
// This file is the part that needs no OpenBSD: the description of the rules
// and the validation of every value that will later be copied into a kernel
// structure. The ioctl layer only encodes what a Plan says.
package pf

// Extracted from claimward/claimward-vpn-server at
// bdfe7401297a79d83515d5bf5107227751f8dfb6 (internal/pf/plan.go).

import (
	"fmt"
	"net/netip"
)

// Bounds, checked before any ioctl so that a ruleset the kernel would refuse
// half way through a transaction is a configuration error instead. The kernel's
// own limits are PFR_KTABLE_HIWAT 1000 tables and PFR_KENTRY_HIWAT 200000
// addresses over all tables.
const (
	MaxTables = 900
	MaxRules  = 8192
	MaxAddrs  = 150000

	ifNameSize     = 16 // IFNAMSIZ, with its NUL
	tableNameSize  = 32 // PF_TABLE_NAME_SIZE, with its NUL
	anchorNameSize = 64 // this package's own bound, below MAXPATHLEN
)

// Action of a Spec.
type Action uint8

const (
	Pass Action = iota + 1
	Block
	Match
)

// Spec is one pf rule, independent of the OpenBSD release's struct layout.
type Spec struct {
	Action Action
	// Quick ends evaluation at this rule (pass/block); a match rule is never quick.
	Quick bool
	Iface string
	// AF is 4, 6, or 0 for both families.
	AF int
	// Proto is the IP protocol number: 6 TCP, 17 UDP, 0 any.
	Proto uint8
	// SrcTable names the table the source must be in ("" = any source).
	SrcTable string
	// Dst is the destination prefix; invalid means any.
	Dst netip.Prefix
	// PortLo..PortHi is the destination port range; both 0 means any.
	PortLo, PortHi uint16
	// SynOnly: TCP flags S/SA, only a connection's first packet opens state.
	SynOnly bool
	// MaxMSS, on a match rule, is the max-mss scrub option.
	MaxMSS uint16
}

// Table is a pf table of IPv4 host addresses.
type Table struct {
	Name  string
	Addrs []netip.Addr
}

// Plan is what Applier.Apply loads into the anchor, in order.
type Plan struct {
	Tables []Table
	Rules  []Spec
}

const (
	protoTCP = 6
	protoUDP = 17
)

// BlockAll is the deny-only plan loaded when the real one cannot be verified:
// everything arriving on iface is dropped.
func BlockAll(iface string) (Plan, error) {
	if err := validIface(iface); err != nil {
		return Plan{}, err
	}
	return Plan{Rules: []Spec{{Action: Block, Quick: true, Iface: iface}}}, nil
}

// ifaces are the distinct interfaces the rules of p name, in order.
func (p Plan) ifaces() []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range p.Rules {
		if !seen[r.Iface] {
			seen[r.Iface] = true
			out = append(out, r.Iface)
		}
	}
	return out
}

// fallBack loads, through load, a plan that drops everything arriving on every
// one of ifaces. cause is why it is needed, and is always returned; a failure
// to build or load the deny plan is added to it.
func fallBack(cause error, ifaces []string, load func(Plan) error) error {
	var deny Plan
	for _, n := range ifaces {
		d, err := BlockAll(n)
		if err != nil {
			return fmt.Errorf("%w (and the deny-all fallback failed: %w)", cause, err)
		}
		deny.Rules = append(deny.Rules, d.Rules...)
	}
	if err := load(deny); err != nil {
		return fmt.Errorf("%w (and the deny-all fallback failed: %w)", cause, err)
	}
	return cause
}

// Validate checks every value of the plan that will be copied into a kernel
// structure, so that nothing depends on the kernel refusing it.
func (p Plan) Validate() error {
	if len(p.Tables) > MaxTables || len(p.Rules) > MaxRules {
		return fmt.Errorf("pf: plan exceeds %d tables / %d rules", MaxTables, MaxRules)
	}
	tables := map[string]bool{}
	addrs := 0
	for _, t := range p.Tables {
		if err := validTableName(t.Name); err != nil {
			return err
		}
		if tables[t.Name] {
			return fmt.Errorf("pf: table %q is defined twice", t.Name)
		}
		tables[t.Name] = true
		addrs += len(t.Addrs)
	}
	if addrs > MaxAddrs {
		return fmt.Errorf("pf: %d table addresses exceed the limit of %d", addrs, MaxAddrs)
	}
	// After the bound, so that the sets built here are bounded too. The kernel
	// silently keeps one of two equal addresses, and the read-back would then
	// disagree with the plan.
	for _, t := range p.Tables {
		have := make(map[netip.Addr]bool, len(t.Addrs))
		for _, a := range t.Addrs {
			if !a.Is4() || a.IsUnspecified() {
				return fmt.Errorf("pf: table %s: %v is not an IPv4 host address", t.Name, a)
			}
			if have[a] {
				return fmt.Errorf("pf: table %s: %v is there twice", t.Name, a)
			}
			have[a] = true
		}
	}
	for i, s := range p.Rules {
		if err := s.validate(tables); err != nil {
			return fmt.Errorf("pf: rule %d: %w", i, err)
		}
	}
	return nil
}

func (s Spec) validate(tables map[string]bool) error {
	switch s.Action {
	case Pass, Block:
		if !s.Quick {
			return fmt.Errorf("a pass or block rule must be quick")
		}
		if s.MaxMSS != 0 {
			return fmt.Errorf("max-mss on a pass or block rule")
		}
	case Match:
		if s.Quick || s.MaxMSS == 0 || s.Proto != protoTCP || s.SrcTable != "" || s.Dst.IsValid() {
			return fmt.Errorf("a match rule must be a non-quick TCP max-mss rule")
		}
	default:
		return fmt.Errorf("unknown action %d", s.Action)
	}
	if err := validIface(s.Iface); err != nil {
		return err
	}
	switch s.AF {
	case 0, 4, 6:
	default:
		return fmt.Errorf("address family %d", s.AF)
	}
	if s.Proto != 0 && s.Proto != protoTCP && s.Proto != protoUDP {
		return fmt.Errorf("protocol %d", s.Proto)
	}
	if s.SrcTable != "" {
		if !tables[s.SrcTable] {
			return fmt.Errorf("source table %q is not defined", s.SrcTable)
		}
		if s.AF != 4 {
			return fmt.Errorf("a source table needs inet")
		}
	}
	if s.Dst.IsValid() && (!s.Dst.Addr().Is4() || s.Dst != s.Dst.Masked() || s.AF != 4) {
		return fmt.Errorf("destination %v is not a masked IPv4 prefix", s.Dst)
	}
	if s.PortLo != 0 || s.PortHi != 0 {
		if s.Proto != protoTCP && s.Proto != protoUDP {
			return fmt.Errorf("ports without tcp or udp")
		}
		if s.PortLo == 0 || s.PortHi < s.PortLo {
			return fmt.Errorf("port range %d:%d", s.PortLo, s.PortHi)
		}
	}
	if s.SynOnly && s.Proto != protoTCP {
		return fmt.Errorf("SYN-only on a non-TCP rule")
	}
	return nil
}

// validIface accepts what an interface name is: letters, digits, and the
// trailing unit, shorter than IFNAMSIZ. No pf syntax can be smuggled in because
// the name goes to the kernel as a field, but a malformed name is an error
// here rather than a half-loaded transaction.
func validIface(n string) error {
	if n == "" || len(n) >= ifNameSize {
		return fmt.Errorf("interface name %q is empty or longer than %d bytes", n, ifNameSize-1)
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return fmt.Errorf("interface name %q holds %q", n, c)
		}
	}
	return nil
}

func validTableName(n string) error {
	if n == "" || len(n) >= tableNameSize {
		return fmt.Errorf("table name %q is empty or longer than %d bytes", n, tableNameSize-1)
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return fmt.Errorf("table name %q holds %q", n, c)
		}
	}
	return nil
}

// validAnchor accepts one anchor name, without a path. The empty name is pf's
// main ruleset, which this package must never replace.
func validAnchor(n string) error {
	if n == "" || len(n) >= anchorNameSize {
		return fmt.Errorf("pf: anchor name %q is empty or longer than %d bytes", n, anchorNameSize-1)
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return fmt.Errorf("pf: anchor name %q holds %q", n, c)
		}
	}
	return nil
}

// referencedTables are the tables some rule names as its source. pf deletes a
// table that no rule references when a ruleset is committed (measured on 8.0:
// DIOCRGETADDRS answers ESRCH for one), so only these are loaded and read back.
func (p Plan) referencedTables() []Table {
	used := map[string]bool{}
	for _, r := range p.Rules {
		if r.SrcTable != "" {
			used[r.SrcTable] = true
		}
	}
	var out []Table
	for _, t := range p.Tables {
		if used[t.Name] {
			out = append(out, t)
		}
	}
	return out
}
