package pf

import (
	"fmt"
	"net/netip"
)

// testAnchor is the anchor the tests load into.
const testAnchor = "kerneltest"

// samplePlan is a ruleset with two source tables, TCP and UDP rules with ports,
// a rule without protocol and the final block; mtu > 0 adds the max-mss match
// rules of that MTU. The table names carry the generation.
func samplePlan(gen uint32, mtu int) Plan {
	t0 := fmt.Sprintf("t0_src_g%08x", gen)
	t1 := fmt.Sprintf("t1_src_g%08x", gen)
	p := Plan{Tables: []Table{
		{Name: t0, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3")}},
		{Name: t1, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.4")}},
	}}
	if mtu > 0 {
		p.Rules = append(p.Rules,
			Spec{Action: Match, Iface: "wg0", AF: 4, Proto: protoTCP, MaxMSS: uint16(mtu - 40)},
			Spec{Action: Match, Iface: "wg0", AF: 6, Proto: protoTCP, MaxMSS: uint16(mtu - 60)})
	}
	pass := func(src, dst string, proto uint8, lo, hi uint16) Spec {
		return Spec{Action: Pass, Quick: true, Iface: "wg0", AF: 4, Proto: proto, SrcTable: src,
			Dst: netip.MustParsePrefix(dst), PortLo: lo, PortHi: hi, SynOnly: proto == protoTCP}
	}
	p.Rules = append(p.Rules,
		pass(t0, "192.168.1.0/24", protoTCP, 443, 443),
		pass(t0, "192.168.1.0/24", protoTCP, 8000, 8010),
		pass(t0, "192.168.2.5/32", protoUDP, 53, 53),
		pass(t0, "10.9.0.0/16", 0, 0, 0),
		pass(t1, "192.168.9.0/24", protoTCP, 22, 22),
		Spec{Action: Block, Quick: true, Iface: "wg0"})
	return p
}

// sample is samplePlan as Apply takes it.
func sample(mtu int) func(uint32) (Plan, error) {
	return func(gen uint32) (Plan, error) { return samplePlan(gen, mtu), nil }
}
