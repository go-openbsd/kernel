package ifnet

// Extracted from cloud-boot/guest-init internal/ifnet
// (internal/ifnet/ifnet_test.go).

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/go-openbsd/kernel/internal/kern"
)

var ne = binary.NativeEndian

// fake records what would reach the kernel.
type fake struct {
	dumps  map[int32][]byte // by sysctl "what"
	reqs   []uint
	args   [][]byte
	routes [][]byte
	reads  [][]byte
	filter uint32
	closed bool
	// reply fills the argument of a request.
	reply func(req uint, arg []byte) error
	err   error
	// The cloners, answered apart from the other requests; nil means lo alone.
	cloners  []string
	cloneErr error
}

// IfClone answers as if_clone_list of sys/net/if.c does.
func (f *fake) IfClone(r *kern.IfCloneReq) error {
	if f.cloneErr != nil {
		return f.cloneErr
	}
	names := f.cloners
	if names == nil {
		names = []string{"lo"}
	}
	r.Total = int32(len(names))
	if r.Buffer == nil {
		return nil
	}
	const size = 16 // IFNAMSIZ
	dst := unsafe.Slice(r.Buffer, int(r.Count)*size)
	for i, n := range names[:min(len(names), int(r.Count))] {
		copy(dst[i*size:][:size-1], n)
	}
	return nil
}

func (f *fake) Ioctl(_ int, req uint, arg []byte) error {
	if len(arg) != kern.IoctlSize(req) {
		return errors.New("argument size does not match the request")
	}
	f.reqs = append(f.reqs, req)
	if f.reply != nil {
		if err := f.reply(req, arg); err != nil {
			return err
		}
	}
	f.args = append(f.args, slices.Clone(arg))
	return f.err
}

func (f *fake) Sysctl(mib []int32) ([]byte, error) { return f.dumps[mib[4]], f.err }

func (f *fake) WriteRoute(b []byte) error {
	f.routes = append(f.routes, slices.Clone(b))
	return f.err
}

func (f *fake) Watch(filter uint32) (kern.Socket, error) {
	f.filter = filter
	return f, f.err
}

func (f *fake) Read(b []byte, _ time.Duration) (int, error) {
	if len(f.reads) == 0 {
		return 0, f.err
	}
	n := copy(b, f.reads[0])
	f.reads = f.reads[1:]
	return n, nil
}

func (f *fake) Close() error { f.closed = true; return nil }

func TestSetVLANWritesNothingForABadParent(t *testing.T) {
	f := &fake{}
	if err := (&Conn{sys: f}).SetVLAN("vlan5", "vio0\x00x", 42); err == nil {
		t.Error("accepted")
	}
	if len(f.reqs) != 0 {
		t.Errorf("%d requests before the refusal", len(f.reqs))
	}
}

// Run with -race: Next keeps the events of one read for the calls after it.
func TestNextFromSeveralGoroutines(t *testing.T) {
	const n = 8
	f := &fake{}
	var datagram []byte
	for range n {
		datagram = append(datagram, msg(kern.RTMIfInfo, 1, 0, nil)...)
	}
	f.reads = [][]byte{datagram}
	w, err := (&Conn{sys: f}).Watch()
	if err != nil {
		t.Fatal(err)
	}
	// A second read is a lost event: fail it rather than let Next spin.
	f.err = errors.New("read past the only datagram")
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			if _, err := w.Next(context.Background()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()

	w.turn <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := w.Next(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("waiting for its turn: %v", err)
	}
}

func sockaddr(a string) []byte {
	ip := netip.MustParseAddr(a)
	if ip.Is4() {
		v := ip.As4()
		return append([]byte{16, kern.AFInet, 0, 0}, append(v[:], make([]byte, 8)...)...)
	}
	v := ip.As16()
	return append([]byte{28, kern.AFInet6, 0, 0, 0, 0, 0, 0}, append(v[:], make([]byte, 4)...)...)
}

func link(name string, mac net.HardwareAddr) []byte {
	b := []byte{0, kern.AFLink, 0, 0, 6, byte(len(name)), byte(len(mac)), 0}
	b = append(append(b, name...), mac...)
	b[0] = byte(len(b))
	return b
}

// msg builds a route message with a 96 byte header.
func msg(typ uint8, index uint16, flags uint32, addrs map[int][]byte) []byte {
	b := make([]byte, 96)
	b[2], b[3] = kern.RTMVersion, typ
	ne.PutUint16(b[4:], 96)
	ne.PutUint16(b[6:], index)
	ne.PutUint32(b[16:], flags)
	var present uint32
	for i := range kern.RTAXMax {
		if sa, ok := addrs[i]; ok {
			present |= 1 << i
			b = append(b, sa...)
			b = append(b, make([]byte, (8-len(sa)%8)%8)...)
		}
	}
	ne.PutUint32(b[12:], present)
	ne.PutUint16(b, uint16(len(b)))
	return b
}

var hw = net.HardwareAddr{0x52, 0x54, 0, 0, 0, 1}

func TestInterfacesAndAddresses(t *testing.T) {
	ifinfo := msg(kern.RTMIfInfo, 1, FlagUp, map[int][]byte{kern.RTAXIfp: link("vio0", hw)})
	// What sysctl leaves there is not to be believed.
	ne.PutUint32(ifinfo[20:], XFlagAutoconf6)
	ifinfo[24] = 6
	ne.PutUint32(ifinfo[28:], 1450)
	lo := msg(kern.RTMIfInfo, 3, FlagLoopback, map[int][]byte{kern.RTAXIfp: link("lo0", nil)})
	addr := func(a, mask string) []byte {
		return msg(kern.RTMNewAddr, 1, 0, map[int][]byte{kern.RTAXIfa: sockaddr(a), kern.RTAXNetmask: sockaddr(mask)})
	}
	f := &fake{dumps: map[int32][]byte{kern.NetRTIFList: slices.Concat(ifinfo,
		addr("10.0.0.5", "255.255.255.0"), addr("fe80:1::5", "ffff:ffff:ffff:ffff::"), lo)}}
	f.reply = func(req uint, b []byte) error {
		if req == kern.SIOCGIFXFLAGS && string(b[:4]) == "vio0" {
			kern.SetUnionUint16(b, XFlagAutoconf4)
		}
		if string(b[:4]) == "gone" {
			return syscall.ENXIO
		}
		return nil
	}
	f.dumps[kern.NetRTIFList] = append(f.dumps[kern.NetRTIFList],
		msg(kern.RTMIfInfo, 4, 0, map[int][]byte{kern.RTAXIfp: link("gone0", nil)})...)
	c := &Conn{sys: f}
	ifs, err := c.Interfaces()
	if err != nil || len(ifs) != 2 {
		t.Fatal(ifs, err)
	}
	v := ifs[0]
	if v.Name != "vio0" || v.Index != 1 || v.MTU != 1450 || v.Type != 6 || v.MAC.String() != hw.String() ||
		!v.Up() || !v.Autoconf4() || v.Autoconf6() || v.Pseudo() || !ifs[1].Pseudo() || ifs[1].MAC != nil {
		t.Errorf("interfaces: %+v", ifs)
	}
	if !NewInterface(2, "vlan5", hw, 0, XFlagCloned).Pseudo() {
		t.Error("a cloned interface is pseudo")
	}
	// The kernel's extended flags never carry IFXF_CLONED: the cloner list
	// alone tells vlan5 from hardware.
	f.cloners = []string{"lo", "vlan"}
	all := f.dumps[kern.NetRTIFList]
	f.dumps[kern.NetRTIFList] = slices.Concat(ifinfo,
		msg(kern.RTMIfInfo, 2, FlagUp, map[int][]byte{kern.RTAXIfp: link("vlan5", hw)}))
	if got, err := c.Interfaces(); err != nil || len(got) != 2 || got[0].Pseudo() || !got[1].Pseudo() {
		t.Error("cloned by name:", got, err)
	}
	f.cloneErr = syscall.EPERM
	if got, err := c.Interfaces(); !errors.Is(err, syscall.EPERM) || got != nil {
		t.Error("cloners unread:", got, err)
	}
	f.cloneErr = nil
	f.dumps[kern.NetRTIFList] = all
	as, err := c.Addresses()
	want := []Address{
		{1, netip.MustParsePrefix("10.0.0.5/24")},
		// The embedded interface index is taken out.
		{1, netip.MustParsePrefix("fe80::5/64")},
	}
	if err != nil || !slices.Equal(as, want) {
		t.Errorf("addresses: %v %v", as, err)
	}

	f.dumps[kern.NetRTIFList] = addr("10.0.0.5", "255.0.255.0")
	if _, err := c.Addresses(); !errors.Is(err, kern.ErrMessage) {
		t.Errorf("mask with a hole: %v", err)
	}
	f.dumps[kern.NetRTIFList] = msg(kern.RTMIfInfo, 1, 0, nil)
	if _, err := c.Interfaces(); !errors.Is(err, kern.ErrMessage) {
		t.Errorf("nameless interface: %v", err)
	}
	f.dumps[kern.NetRTIFList] = ifinfo
	f.reply = func(uint, []byte) error { return syscall.EPERM }
	if _, err := c.Interfaces(); !errors.Is(err, syscall.EPERM) {
		t.Error("flags unread:", err)
	}
	f.reply, f.err = nil, syscall.EPERM
	if _, err := c.Interfaces(); !errors.Is(err, syscall.EPERM) {
		t.Error(err)
	}
	if _, err := c.Addresses(); !errors.Is(err, syscall.EPERM) {
		t.Error(err)
	}
	if _, err := c.Routes(false); !errors.Is(err, syscall.EPERM) {
		t.Error(err)
	}
}

func TestRoutes(t *testing.T) {
	route := func(flags uint32, dst, gw, mask string) []byte {
		a := map[int][]byte{kern.RTAXDst: sockaddr(dst), kern.RTAXGateway: link("vio0", nil)}
		if gw != "" {
			a[kern.RTAXGateway] = sockaddr(gw)
		}
		if mask != "" {
			a[kern.RTAXNetmask] = sockaddr(mask)
		}
		return msg(kern.RTMGet, 1, flags, a)
	}
	static := uint32(kern.RTFStatic | kern.RTFGateway)
	f := &fake{dumps: map[int32][]byte{kern.NetRTDump: slices.Concat(
		route(static, "0.0.0.0", "10.0.0.1", "0.0.0.0"),
		route(static|kern.RTFHost, "192.0.2.1", "10.0.0.1", ""),
		route(kern.RTFConnected, "10.0.0.0", "", "255.255.255.0"),
		route(static|kern.RTFLocal, "10.0.0.5", "", ""),
		route(static, "2001:db8::", "2001:db8::1", "ffff:ffff::"),
		route(static, "10.9.0.0", "", "255.255.0.0"), // no usable gateway
	)}}
	got, err := (&Conn{sys: f}).Routes(false)
	if err != nil || len(got) != 3 {
		t.Fatal(got, err)
	}
	if got[0].Dst.String() != "0.0.0.0/0" || got[0].Gateway.String() != "10.0.0.1" || !got[0].Static() ||
		got[1].Dst.String() != "192.0.2.1/32" || got[2].Gateway.IsValid() || got[2].Static() {
		t.Errorf("%+v", got)
	}
	got, err = (&Conn{sys: f}).Routes(true)
	if err != nil || len(got) != 1 || got[0].Dst.String() != "2001:db8::/32" {
		t.Error(got, err)
	}
}

func TestSettings(t *testing.T) {
	flags := uint16(0)
	f := &fake{}
	f.reply = func(req uint, b []byte) error {
		switch req {
		case kern.SIOCGIFFLAGS, kern.SIOCGIFXFLAGS:
			kern.SetUnionUint16(b, flags)
		case kern.SIOCGIFPARENT:
			copy(b[16:], "vio0")
		case kern.SIOCGVNETID:
			ne.PutUint64(b[16:], 42)
		case kern.SIOCGIFAFLAG_IN6:
			ne.PutUint32(b[16:], Addr6Autoconf)
		}
		return nil
	}
	c := &Conn{sys: f}
	check := func(what string, err error, reqs ...uint) []byte {
		t.Helper()
		if err != nil || !slices.Equal(f.reqs, reqs) {
			t.Errorf("%s: %x %v", what, f.reqs, err)
		}
		var last []byte
		if len(f.args) > 0 {
			last = f.args[len(f.args)-1]
		}
		f.reqs, f.args = nil, nil
		return last
	}
	b := check("up", c.SetUp("vio0", true), kern.SIOCGIFFLAGS, kern.SIOCSIFFLAGS)
	if kern.UnionUint16(b) != FlagUp {
		t.Error("up", b)
	}
	check("already down", c.SetUp("vio0", false), kern.SIOCGIFFLAGS)
	b = check("autoconf6", c.SetAutoconf6("vio0", true), kern.SIOCGIFXFLAGS, kern.SIOCSIFXFLAGS)
	if kern.UnionUint16(b) != XFlagAutoconf6|kern.IFXFAutoconf6Temp {
		t.Error("autoconf6", b)
	}
	flags = XFlagAutoconf4 | XFlagAutoconf6
	b = check("no autoconf4", c.SetAutoconf4("vio0", false), kern.SIOCGIFXFLAGS, kern.SIOCSIFXFLAGS)
	if kern.UnionUint16(b) != XFlagAutoconf6 {
		t.Error("autoconf4", b)
	}
	check("mtu", c.SetMTU("vio0", 1400), kern.SIOCSIFMTU)
	check("mac", c.SetMAC("vio0", hw), kern.SIOCSIFLLADDR)
	check("create", c.Create("vlan5"), kern.SIOCIFCREATE)
	check("destroy", c.Destroy("vlan5"), kern.SIOCIFDESTROY)
	check("vlan", c.SetVLAN("vlan5", "vio0", 42), kern.SIOCSVNETID, kern.SIOCSIFPARENT)
	parent, tag, err := c.VLAN("vlan5")
	check("read vlan", err, kern.SIOCGIFPARENT, kern.SIOCGVNETID)
	if parent != "vio0" || tag != 42 {
		t.Error(parent, tag)
	}
	n, err := c.AddressFlags6("vio0", netip.MustParseAddr("2001:db8::5"))
	check("address flags", err, kern.SIOCGIFAFLAG_IN6)
	if n != Addr6Autoconf {
		t.Error(n)
	}
	check("add4", c.AddAddress("vio0", netip.MustParsePrefix("10.0.0.5/24")), kern.SIOCAIFADDR)
	check("add6", c.AddAddress("vio0", netip.MustParsePrefix("2001:db8::5/64")), kern.SIOCAIFADDR_IN6)
	check("del4", c.DeleteAddress("vio0", netip.MustParseAddr("10.0.0.5")), kern.SIOCDIFADDR)
	check("del6", c.DeleteAddress("vio0", netip.MustParseAddr("2001:db8::5")), kern.SIOCDIFADDR_IN6)

	f.reply, f.err = nil, syscall.ENXIO
	long := "abcdefghijklmnop"
	v4 := netip.MustParseAddr("10.0.0.5")
	_, _, vlanErr := c.VLAN("vlan5")
	_, flagErr := c.AddressFlags6("vio0", netip.MustParseAddr("::1"))
	for i, err := range []error{
		c.SetUp("vio0", true), c.SetAutoconf4("vio0", true), c.SetMTU("vio0", 1400), c.SetMAC("vio0", hw),
		c.Create("vlan5"), c.Destroy("vlan5"), c.SetVLAN("vlan5", "vio0", 1), vlanErr, flagErr,
		c.AddAddress("vio0", netip.PrefixFrom(v4, 8)), c.DeleteAddress("vio0", v4),
	} {
		if !errors.Is(err, syscall.ENXIO) {
			t.Errorf("%d: %v", i, err)
		}
	}
	f.reqs = nil
	_, v4Err := c.AddressFlags6("vio0", v4)
	_, longErr := c.AddressFlags6(long, netip.MustParseAddr("::1"))
	for i, err := range []error{
		c.SetUp(long, true), c.SetMTU("vio0", -1), c.SetVLAN("vlan5", "vio0", 0), c.SetVLAN("vlan5", "vio0", 4095),
		c.SetVLAN(long, "vio0", 1), c.AddAddress("vio0", netip.Prefix{}), c.DeleteAddress(long, v4), v4Err, longErr,
	} {
		if err == nil {
			t.Errorf("%d accepted", i)
		}
	}
	if len(f.reqs) != 0 {
		t.Errorf("a refused call reached the kernel: %x", f.reqs)
	}
}

func TestStaticRoutes(t *testing.T) {
	f := &fake{}
	c := &Conn{sys: f}
	dst, gw := netip.MustParsePrefix("172.16.0.0/16"), netip.MustParseAddr("10.0.0.254")
	if err := errors.Join(c.AddRoute(dst, gw, 0), c.DeleteRoute(dst, gw, 0)); err != nil {
		t.Fatal(err)
	}
	a, b := f.routes[0], f.routes[1]
	if a[3] != kern.RTMAdd || b[3] != kern.RTMDelete || ne.Uint32(a[28:]) == ne.Uint32(b[28:]) {
		t.Error(a, b)
	}
	f.err = syscall.ESRCH
	if err := c.DeleteRoute(dst, gw, 0); err != nil {
		t.Error("deleting an absent route:", err)
	}
	if err := c.AddRoute(dst, gw, 0); !errors.Is(err, syscall.ESRCH) {
		t.Error(err)
	}
	if c.AddRoute(dst, gw, -1) == nil || c.AddRoute(dst, gw, 1<<16) == nil {
		t.Error("accepted an index out of range")
	}
}

func TestWatch(t *testing.T) {
	f := &fake{reads: [][]byte{
		slices.Concat(msg(kern.RTMDelAddr, 2, 0, nil), msg(kern.RTMChange, 9, 0, nil), msg(kern.RTMNewAddr, 3, 0, nil)),
		msg(kern.RTMDelete, 4, 0, nil),
	}}
	c := &Conn{sys: f}
	w, err := c.Watch()
	if err != nil {
		t.Fatal(err)
	}
	if f.filter&(1<<kern.RTMDelAddr) == 0 || f.filter&(1<<kern.RTMGet) != 0 {
		t.Errorf("filter %#x", f.filter)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	for _, want := range []Event{{AddressRemoved, 2}, {AddressAdded, 3}, {RouteRemoved, 4}} {
		if e, err := w.Next(ctx); err != nil || e != want {
			t.Errorf("%v %v, want %v", e, err, want)
		}
	}
	if _, err := w.Next(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Error(err)
	}
	f.reads = [][]byte{{1, 2}}
	if _, err := w.Next(context.Background()); !errors.Is(err, kern.ErrMessage) {
		t.Error(err)
	}
	f.err = syscall.EBADF
	if _, err := w.Next(context.Background()); !errors.Is(err, syscall.EBADF) {
		t.Error(err)
	}
	if _, err := c.Watch(); err == nil {
		t.Error("watch without a socket")
	}
	if w.Close() != nil || !f.closed {
		t.Error("not closed")
	}
}
