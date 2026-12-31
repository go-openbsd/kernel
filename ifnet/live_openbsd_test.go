//go:build openbsd && (amd64 || arm64)

package ifnet

import (
	"context"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// The names of the throwaway interfaces. The test refuses to run over one that
// is already there, and touches no other interface.
const (
	liveVether = "vether719"
	liveVLAN   = "vlan719"
)

func live(t *testing.T) *Conn {
	t.Helper()
	if os.Geteuid() != 0 {
		if os.Getenv("KERNEL_REQUIRE_OPENBSD") == "1" {
			t.Fatal("KERNEL_REQUIRE_OPENBSD=1 but not root")
		}
		t.Skip("needs root")
	}
	c, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func find(t *testing.T, c *Conn, name string) (Interface, bool) {
	t.Helper()
	ifs, err := c.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(ifs, func(i Interface) bool { return i.Name == name })
	if i < 0 {
		return Interface{}, false
	}
	return ifs[i], true
}

// create makes a throwaway interface and destroys it when the test ends.
func create(t *testing.T, c *Conn, name string) {
	t.Helper()
	if _, ok := find(t, c, name); ok {
		t.Fatalf("%s exists already: not ours to touch", name)
	}
	if err := c.Create(name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := c.Destroy(name); err != nil {
			t.Error(err)
		}
		if _, ok := find(t, c, name); ok {
			t.Errorf("%s is still there", name)
		}
	})
}

func TestLiveLoopback(t *testing.T) {
	c := live(t)
	lo, ok := find(t, c, "lo0")
	if !ok || !lo.Up() || !lo.Pseudo() || lo.MTU == 0 {
		t.Fatalf("lo0: %v %+v", ok, lo)
	}
	as, err := c.Addresses()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(as, Address{lo.Index, netip.MustParsePrefix("127.0.0.1/8")}) {
		t.Errorf("127.0.0.1/8 not listed: %v", as)
	}
	for _, v6 := range []bool{false, true} {
		rs, err := c.Routes(v6)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("routes v6=%v: %d", v6, len(rs))
	}
}

// The interface of the default route is read, not touched: in the VM these
// tests are meant for, it is the hardware uplink.
func TestLiveUplink(t *testing.T) {
	c := live(t)
	rs, err := c.Routes(false)
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(rs, func(r Route) bool { return r.Dst.Bits() == 0 })
	if at < 0 {
		if os.Getenv("KERNEL_REQUIRE_OPENBSD") == "1" {
			t.Fatal("KERNEL_REQUIRE_OPENBSD=1 but no default route")
		}
		t.Skip("no default route")
	}
	ifs, err := c.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	up := slices.IndexFunc(ifs, func(i Interface) bool { return i.Index == rs[at].Index })
	if up < 0 || ifs[up].Pseudo() {
		t.Fatalf("the interface of the default route, index %d: %+v", rs[at].Index, ifs)
	}
	t.Logf("%s is not Pseudo", ifs[up].Name)
}

func TestLiveVether(t *testing.T) {
	c := live(t)
	w, err := c.Watch()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	create(t, c, liveVether)
	i, ok := find(t, c, liveVether)
	if !ok || len(i.MAC) != 6 {
		t.Fatalf("%s: %v %+v", liveVether, ok, i)
	}
	if !i.Pseudo() {
		t.Errorf("%s is not Pseudo: %+v", liveVether, i)
	}

	mac := net.HardwareAddr{0x02, 0, 0x5e, 0, 0x53, 0x01}
	if err := c.SetMAC(liveVether, mac); err != nil {
		t.Fatal(err)
	}
	if err := c.SetMTU(liveVether, 1400); err != nil {
		t.Fatal(err)
	}
	if err := c.SetUp(liveVether, true); err != nil {
		t.Fatal(err)
	}
	i, _ = find(t, c, liveVether)
	if !i.Up() || i.MTU != 1400 || i.MAC.String() != mac.String() {
		t.Errorf("after the settings: %+v", i)
	}

	// TEST-NET-1 and -2 of RFC 5737, the documentation prefix of RFC 3849.
	v4, v6 := netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("2001:db8:719::1/64")
	for _, p := range []netip.Prefix{v4, v6} {
		if err := c.AddAddress(liveVether, p); err != nil {
			t.Fatal(err)
		}
	}
	as, err := c.Addresses()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []netip.Prefix{v4, v6} {
		if !slices.Contains(as, Address{i.Index, p}) {
			t.Errorf("%s not listed: %v", p, as)
		}
	}
	if _, err := c.AddressFlags6(liveVether, v6.Addr()); err != nil {
		t.Error(err)
	}

	dst, gw := netip.MustParsePrefix("198.51.100.0/24"), netip.MustParseAddr("192.0.2.254")
	listed := func() bool {
		rs, err := c.Routes(false)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(rs, func(r Route) bool {
			return r.Dst == dst && r.Gateway == gw && r.Index == i.Index && r.Static()
		})
	}
	if err := c.AddRoute(dst, gw, 0); err != nil {
		t.Fatal(err)
	}
	if !listed() {
		t.Error("the added route is not listed")
	}
	if err := c.DeleteRoute(dst, gw, 0); err != nil {
		t.Fatal(err)
	}
	if listed() {
		t.Error("the deleted route is still listed")
	}
	if err := c.DeleteRoute(dst, gw, 0); err != nil {
		t.Error("deleting an absent route:", err)
	}

	for _, on := range []bool{true, false} {
		if err := c.SetAutoconf4(liveVether, on); err != nil {
			t.Fatal(err)
		}
		if i, _ = find(t, c, liveVether); i.Autoconf4() != on {
			t.Errorf("autoconf4 %v: %+v", on, i)
		}
		if err := c.SetAutoconf6(liveVether, on); err != nil {
			t.Fatal(err)
		}
		if i, _ = find(t, c, liveVether); i.Autoconf6() != on {
			t.Errorf("autoconf6 %v: %+v", on, i)
		}
	}

	for _, p := range []netip.Prefix{v4, v6} {
		if err := c.DeleteAddress(liveVether, p.Addr()); err != nil {
			t.Error(err)
		}
	}
	if err := c.SetUp(liveVether, false); err != nil {
		t.Fatal(err)
	}
	if i, _ = find(t, c, liveVether); i.Up() {
		t.Errorf("still up: %+v", i)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	want := map[EventKind]bool{AddressAdded: true, AddressRemoved: true, RouteAdded: true, RouteRemoved: true, InterfaceChanged: true}
	for len(want) > 0 {
		e, err := w.Next(ctx)
		if err != nil {
			t.Fatalf("waiting for %v: %v", want, err)
		}
		if e.Kind == Lost {
			t.Fatal("events were dropped")
		}
		delete(want, e.Kind)
	}
}

func TestLiveVLAN(t *testing.T) {
	c := live(t)
	create(t, c, liveVether)
	create(t, c, liveVLAN)
	if err := c.SetVLAN(liveVLAN, liveVether, 719); err != nil {
		t.Fatal(err)
	}
	parent, tag, err := c.VLAN(liveVLAN)
	if err != nil || parent != liveVether || tag != 719 {
		t.Errorf("%q %d %v", parent, tag, err)
	}
	if i, ok := find(t, c, liveVLAN); !ok || !i.Pseudo() {
		t.Errorf("%s is not Pseudo: %v %+v", liveVLAN, ok, i)
	}
	// A refusal of the kernel comes back as its errno.
	if err := c.Create(liveVLAN); err == nil || !strings.Contains(err.Error(), "creating") {
		t.Errorf("creating twice: %v", err)
	}
}
