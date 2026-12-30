package kern

// Extracted from cloud-boot/guest-init internal/ifnet
// (internal/ifnet/internal/kern/msg_test.go).

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"testing"
)

// request is a route message the builder makes, the shape the kernel echoes.
func request(t testing.TB, dst, gw string, index uint16) []byte {
	t.Helper()
	b, err := RouteRequest(RTMAdd, 7, netip.MustParsePrefix(dst), netip.MustParseAddr(gw), index)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRouteRequestRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		dst, gw string
		index   uint16
		host    bool
	}{
		{"172.16.9.9/16", "10.0.0.254", 0, false},
		{"0.0.0.0/0", "10.0.0.1", 0, false},
		{"192.0.2.1/32", "10.0.0.1", 0, true},
		{"2001:db8:1::/48", "2001:db8::1", 0, false},
		{"::/0", "fe80::1", 5, false},
	} {
		msgs, err := Messages(request(t, tc.dst, tc.gw, tc.index))
		if err != nil || len(msgs) != 1 {
			t.Fatalf("%s: %v %v", tc.dst, msgs, err)
		}
		m := msgs[0]
		dst := netip.MustParsePrefix(tc.dst).Masked()
		a, _, ok := Addr(m.Addrs[RTAXDst])
		gw, index, gwOK := Addr(m.Addrs[RTAXGateway])
		if !ok || !gwOK || a != dst.Addr() || gw != netip.MustParseAddr(tc.gw) || index != tc.index {
			t.Errorf("%s: dst %v gw %v index %d", tc.dst, a, gw, index)
		}
		if host := m.Flags&RTFHost != 0; host != tc.host {
			t.Errorf("%s: host %v", tc.dst, host)
		}
		if !tc.host {
			if bits, ok := PrefixLen(m.Addrs[RTAXNetmask], dst.Addr().Is6()); !ok || bits != dst.Bits() {
				t.Errorf("%s: netmask %d %v", tc.dst, bits, ok)
			}
		}
		if m.Seq != 7 || m.Flags&RTFStatic == 0 {
			t.Errorf("%s: seq %d flags %#x", tc.dst, m.Seq, m.Flags)
		}
	}
}

func TestRouteRequestRefuses(t *testing.T) {
	for _, tc := range []struct {
		dst   netip.Prefix
		gw    netip.Addr
		index uint16
	}{
		{netip.Prefix{}, netip.MustParseAddr("10.0.0.1"), 0},
		{netip.MustParsePrefix("10.0.0.0/8"), netip.Addr{}, 0},
		{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParseAddr("2001:db8::1"), 0},
		{netip.MustParsePrefix("::/0"), netip.MustParseAddr("fe80::1"), 0},
		{netip.MustParsePrefix("::ffff:10.0.0.0/104"), netip.MustParseAddr("2001:db8::1"), 0},
	} {
		if _, err := RouteRequest(RTMAdd, 1, tc.dst, tc.gw, tc.index); err == nil {
			t.Errorf("accepted %v via %v", tc.dst, tc.gw)
		}
	}
}

func TestMessagesRefuses(t *testing.T) {
	good := request(t, "10.1.0.0/16", "10.0.0.1", 0)
	edit := func(f func(b []byte)) []byte {
		b := bytes.Clone(good)
		f(b)
		return b
	}
	for name, b := range map[string][]byte{
		"truncated":     good[:len(good)-1],
		"tail":          append(bytes.Clone(good), 1, 2),
		"zero length":   edit(func(b []byte) { order.PutUint16(b, 0) }),
		"short header":  edit(func(b []byte) { order.PutUint16(b[4:], 8) }),
		"long header":   edit(func(b []byte) { order.PutUint16(b[4:], 0xffff) }),
		"long sockaddr": edit(func(b []byte) { b[SizeofRtMsghdr] = 255 }),
		"missing":       edit(func(b []byte) { order.PutUint32(b[offMsgAddrs:], 0x7fff) }),
		"tiny":          {4, 0, RTMVersion, RTMAdd},
	} {
		if _, err := Messages(b); !errors.Is(err, ErrMessage) {
			t.Errorf("%s: %v", name, err)
		}
	}
	other := edit(func(b []byte) { b[2] = RTMVersion + 1 })
	if msgs, err := Messages(other); !errors.Is(err, ErrMessage) || msgs != nil {
		t.Errorf("another version: %v %v", msgs, err)
	}
	if msgs, err := Messages([]byte{4, 0, RTMVersion, RTMDesync}); order.Uint16([]byte{4, 0}) == 4 && (err != nil || len(msgs) != 1) {
		t.Errorf("desync: %v %v", msgs, err)
	}
}

func TestSockaddrs(t *testing.T) {
	// A netmask the kernel cut short, with no family.
	if n, ok := PrefixLen([]byte{7, 0, 0, 0, 255, 255, 255}, false); !ok || n != 24 {
		t.Errorf("cut mask: %d %v", n, ok)
	}
	if n, ok := PrefixLen(nil, true); !ok || n != 0 {
		t.Errorf("empty mask: %d %v", n, ok)
	}
	if _, ok := PrefixLen([]byte{8, 0, 0, 0, 255, 0, 255, 0}, false); ok {
		t.Error("accepted a mask with a hole")
	}
	dl := []byte{20, AFLink, 3, 0, 6, 4, 6, 0, 'v', 'i', 'o', '0', 1, 2, 3, 4, 5, 6}
	_, name, mac, ok := Link(dl)
	if !ok || name != "vio0" || mac.String() != (net.HardwareAddr{1, 2, 3, 4, 5, 6}).String() {
		t.Errorf("link: %q %v %v", name, mac, ok)
	}
	for _, bad := range [][]byte{nil, dl[:7], dl[:12], {8, AFInet, 0, 0, 0, 0, 0, 0}} {
		if _, _, _, ok := Link(bad); ok {
			t.Errorf("accepted link %v", bad)
		}
		if _, _, ok := Addr(bad[:min(len(bad), 3)]); ok {
			t.Errorf("accepted address %v", bad)
		}
	}
}

func TestRequests(t *testing.T) {
	_, b, err := AliasReq("vio0", netip.MustParsePrefix("10.0.0.5/24"))
	if err != nil || len(b) != SizeofIfAliasReq {
		t.Fatal(err)
	}
	for off, want := range map[int]string{16: "10.0.0.5", 32: "10.0.0.255", 48: "255.255.255.0"} {
		if a, _, ok := Addr(b[off:]); !ok || a.String() != want {
			t.Errorf("at %d: %v, want %s", off, a, want)
		}
	}
	// No broadcast address on a point to point prefix.
	if _, b, err = AliasReq("vio0", netip.MustParsePrefix("10.0.0.4/31")); err != nil || b[32] != 0 {
		t.Errorf("/31: %v %v", b, err)
	}
	req, b, err := AliasReq("vio0", netip.MustParsePrefix("2001:db8::5/64"))
	if err != nil || req != SIOCAIFADDR_IN6 || len(b) != IoctlSize(req) {
		t.Fatal(req, err)
	}
	if n, ok := PrefixLen(b[offIn6AliasMask:offIn6AliasMask+SizeofSockaddrIn6], true); !ok || n != 64 {
		t.Errorf("v6 mask: %d", n)
	}
	long := "abcdefghijklmnop"
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	for name, err := range map[string]error{
		"name":   CheckName(long),
		"nul":    CheckName("a\x00b"),
		"empty":  CheckName(""),
		"mtu":    second(IfreqMTU("vio0", 0)),
		"mtu2":   second(IfreqMTU("vio0", maxInterfaceMTU+1)),
		"mtu3":   second(IfreqMTU(long, 1500)),
		"vnet":   second(IfreqVnetID(long, 1)),
		"mac":    second(IfreqLLAddr("vio0", mac[:5])),
		"mac2":   second(IfreqLLAddr(long, mac)),
		"parent": second(IfParent("vlan0", long)),
		"child":  second(IfParent(long, "vio0")),
		"prefix": third(AliasReq("vio0", netip.Prefix{})),
		"alias4": third(AliasReq(long, netip.MustParsePrefix("10.0.0.1/8"))),
		"alias6": third(AliasReq(long, netip.MustParsePrefix("2001:db8::1/64"))),
		"addr":   second(AddrReq("vio0", netip.Addr{})),
		"addr2":  second(AddrReq(long, netip.MustParseAddr("10.0.0.1"))),
	} {
		if err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	p, err := IfParent("vlan0", "vio0")
	if err != nil || Parent(p) != "vio0" {
		t.Errorf("parent %q %v", Parent(p), err)
	}
}

func second[T any](_ T, err error) error        { return err }
func third[T, U any](_ T, _ U, err error) error { return err }

// FuzzMessages: whatever the bytes, parsing does not panic and what it returns
// lies inside them.
func FuzzMessages(f *testing.F) {
	f.Add(request(f, "172.16.0.0/16", "10.0.0.254", 0))
	f.Add(request(f, "::/0", "fe80::1", 3))
	f.Add([]byte{4, 0, RTMVersion, RTMDesync})
	f.Fuzz(func(t *testing.T, b []byte) {
		msgs, err := Messages(b)
		if err != nil {
			if !errors.Is(err, ErrMessage) {
				t.Fatal(err)
			}
			return
		}
		if len(msgs) > len(b)/4 {
			t.Fatalf("%d messages in %d bytes", len(msgs), len(b))
		}
		for _, m := range msgs {
			for _, sa := range m.Addrs {
				if len(sa) > len(b) {
					t.Fatal("sockaddr outside the buffer")
				}
				Addr(sa)
				PrefixLen(sa, false)
				PrefixLen(sa, true)
				Link(sa)
			}
		}
	})
}
