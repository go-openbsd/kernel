package kern

// Each test here holds one refusal as an assertion, where the code after it
// would otherwise panic. The file sorts first, so that these run before the
// tests that would crash without the refusal they hold.

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// noPanic runs f and reports a panic as a failure of this test.
func noPanic(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		if p := recover(); p != nil {
			t.Errorf("%s crashed: %v", name, p)
		}
	}()
	f()
}

func TestMessageLengthsAreRefusedNotRead(t *testing.T) {
	good := request(t, "10.1.0.0/16", "10.0.0.1", 0)
	edit := func(f func(b []byte)) []byte {
		b := bytes.Clone(good)
		f(b)
		return b
	}
	for name, b := range map[string][]byte{
		"one byte":      {1},
		"zero length":   edit(func(b []byte) { order.PutUint16(b, 0) }),
		"truncated":     good[:len(good)-1],
		"five bytes":    {5, 0, RTMVersion, RTMAdd, 0},
		"short header":  edit(func(b []byte) { order.PutUint16(b[4:], 8) }),
		"long header":   edit(func(b []byte) { order.PutUint16(b[4:], 0xffff) }),
		"missing":       edit(func(b []byte) { order.PutUint32(b[offMsgAddrs:], 0x7fff) }),
		"long sockaddr": edit(func(b []byte) { b[SizeofRtMsghdr] = 255 }),
	} {
		noPanic(t, name, func() {
			if _, err := Messages(b); !errors.Is(err, ErrMessage) {
				t.Errorf("%s: %v", name, err)
			}
		})
	}
}

func TestATailTooShortForALengthIsCalledTrailing(t *testing.T) {
	noPanic(t, "tail", func() {
		if _, err := Messages([]byte{1}); err == nil || !strings.Contains(err.Error(), "trailing") {
			t.Errorf("%v", err)
		}
	})
}

func TestMessageKeepsTheTypeItDoesNotDecode(t *testing.T) {
	msgs, err := Messages([]byte{4, 0, RTMVersion, RTMDesync})
	if err != nil || len(msgs) != 1 || msgs[0].Type != RTMDesync {
		t.Errorf("%v %v", msgs, err)
	}
}

// The kernel writes an empty sockaddr as a whole alignment unit.
func TestMessageStepsOverAnEmptySockaddr(t *testing.T) {
	ifa := []byte{8, AFInet, 0, 0, 10, 0, 0, 1}
	b := make([]byte, SizeofRtMsghdr)
	b = append(append(b, make([]byte, sockaddrAlignBytes)...), ifa...)
	b[2], b[3] = RTMVersion, RTMGet
	order.PutUint16(b, uint16(len(b)))
	order.PutUint16(b[4:], SizeofRtMsghdr)
	order.PutUint32(b[offMsgAddrs:], 1<<RTAXNetmask|1<<RTAXIfa)
	msgs, err := Messages(b)
	if err != nil || len(msgs) != 1 || !bytes.Equal(msgs[0].Addrs[RTAXIfa], ifa) {
		t.Errorf("%v %v", msgs, err)
	}
}

func TestShortSockaddrsAreRefusedNotRead(t *testing.T) {
	for _, sa := range [][]byte{nil, {0}} {
		noPanic(t, "address", func() {
			if a, _, ok := Addr(sa); ok {
				t.Errorf("accepted %v as %v", sa, a)
			}
		})
		noPanic(t, "link", func() {
			if _, _, _, ok := Link(sa); ok {
				t.Errorf("accepted link %v", sa)
			}
		})
	}
}

func TestRouteRequestNamesTheDestinationItRefuses(t *testing.T) {
	bad := netip.PrefixFrom(netip.MustParseAddr("::ffff:10.0.0.0"), 104)
	want := checkPrefix(bad)
	_, err := RouteRequest(RTMAdd, 1, bad, netip.MustParseAddr("10.0.0.1"), 0)
	if want == nil || err == nil || err.Error() != want.Error() {
		t.Errorf("%v, want %v", err, want)
	}
}

func TestRequestsRefuseALongNameBeforeWritingIt(t *testing.T) {
	long := "abcdefghijklmnop"
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	for name, call := range map[string]func() error{
		"mtu":    func() error { return second(IfreqMTU(long, 1500)) },
		"vnet":   func() error { return second(IfreqVnetID(long, 1)) },
		"mac":    func() error { return second(IfreqLLAddr(long, mac)) },
		"parent": func() error { return second(IfParent(long, "vio0")) },
		"alias4": func() error { return third(AliasReq(long, netip.MustParsePrefix("10.0.0.1/8"))) },
		"alias6": func() error { return third(AliasReq(long, netip.MustParsePrefix("2001:db8::1/64"))) },
		"addr":   func() error { return second(AddrReq(long, netip.MustParseAddr("10.0.0.1"))) },
	} {
		noPanic(t, name, func() {
			if err := call(); err == nil {
				t.Errorf("%s accepted", name)
			}
		})
	}
}

func TestClonerCountsAreRefusedBeforeTheListIsRead(t *testing.T) {
	for _, total := range []int32{0, -1, maxCloners + 1} {
		noPanic(t, "count", func() {
			f := &cloneSys{totals: []int32{total}}
			if _, err := ClonerNames(f); !errors.Is(err, ErrMessage) || f.calls != 1 {
				t.Errorf("%d cloners: %v after %d calls", total, err, f.calls)
			}
		})
	}
}

func TestANameWithoutAUnitIsNotCloned(t *testing.T) {
	for _, name := range []string{"vlan", "", "0"} {
		noPanic(t, name, func() {
			if Cloned(name, []string{"vlan", ""}) {
				t.Errorf("%q is cloned", name)
			}
		})
	}
}

func TestRouteRequestRefusesTheGatewayItCannotWrite(t *testing.T) {
	for _, gw := range []netip.Addr{{}, netip.MustParseAddr("::ffff:10.0.0.1")} {
		if _, err := RouteRequest(RTMAdd, 1, netip.MustParsePrefix("2001:db8::/32"), gw, 0); err == nil {
			t.Errorf("accepted the gateway %v", gw)
		}
	}
}
