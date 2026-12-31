// Package ifnet reads and changes the network interfaces, addresses and static
// routes of OpenBSD by asking the kernel: ioctl(2), sysctl(2) and route(4). It
// runs no command. Changing anything needs root.
//
// Elsewhere it builds, and Open fails.
package ifnet

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"

	"github.com/go-openbsd/kernel/internal/kern"
)

// ErrUnsupported is what Open returns where the package cannot work.
var ErrUnsupported = errors.New("ifnet: needs OpenBSD on amd64 or arm64")

// ErrRelease is matched, with errors.Is, by what Open returns on an OpenBSD
// release the structures were not verified for.
var ErrRelease = kern.ErrRelease

// Conn talks to the kernel.
type Conn struct {
	sys kern.Sys
	seq atomic.Int32
}

// Interface is one kernel interface.
type Interface struct {
	Index int
	Name  string
	// MAC is nil for an interface with none.
	MAC net.HardwareAddr
	// Type is the IFT_ number.
	Type   uint8
	MTU    int
	flags  uint32
	xflags uint32
}

// NewInterface builds an Interface as Interfaces would, for tests of callers.
func NewInterface(index int, name string, mac net.HardwareAddr, flags, xflags uint32) Interface {
	return Interface{Index: index, Name: name, MAC: mac, flags: flags, xflags: xflags}
}

// Flags and extended flags of an Interface.
const (
	FlagUp            = kern.IFFUp
	FlagLoopback      = kern.IFFLoopback
	XFlagCloned       = kern.IFXFCloned
	XFlagAutoconf4    = kern.IFXFAutoconf4
	XFlagAutoconf6    = kern.IFXFAutoconf6
	xflagAutoconf6All = kern.IFXFAutoconf6 | kern.IFXFAutoconf6Temp
)

// Up reports whether the interface is administratively up.
func (i Interface) Up() bool { return i.flags&FlagUp != 0 }

// Pseudo reports an interface made by software: a loopback or one created by a
// cloner (vlan, carp, trunk, bridge...). Several of those carry the MAC of the
// hardware under them.
//
// The kernel does not tell IFXF_CLONED to programs, so Interfaces sets
// XFlagCloned itself when the name is a cloner's followed by a unit number.
func (i Interface) Pseudo() bool { return i.flags&FlagLoopback != 0 || i.xflags&XFlagCloned != 0 }

// Autoconf4 reports whether dhcpleased(8) is asked to configure it.
func (i Interface) Autoconf4() bool { return i.xflags&XFlagAutoconf4 != 0 }

// Autoconf6 reports whether slaacd(8) is asked to configure it.
func (i Interface) Autoconf6() bool { return i.xflags&XFlagAutoconf6 != 0 }

// Address is one IPv4 or IPv6 address of an interface.
type Address struct {
	Index  int
	Prefix netip.Prefix
}

// Flags of an IPv6 address.
const (
	Addr6Tentative  = 0x02
	Addr6Duplicated = 0x04
	Addr6Autoconf   = 0x40
	Addr6Temporary  = 0x80
)

// Route is one routing table entry. Gateway is the zero Addr when the route is
// to the link itself; a link-local one has no zone, Index names it.
type Route struct {
	Dst      netip.Prefix
	Gateway  netip.Addr
	Index    int
	Priority uint8
	flags    uint32
}

// NewRoute builds a Route as Routes would, for tests of callers.
func NewRoute(dst netip.Prefix, gw netip.Addr, index int, static bool) Route {
	r := Route{Dst: dst, Gateway: gw, Index: index}
	if static {
		r.flags = kern.RTFStatic
	}
	return r
}

// Static reports a route somebody added.
func (r Route) Static() bool { return r.flags&kern.RTFStatic != 0 }

// Routes returns the default routing table's entries of one family, without
// the ones the kernel makes for addresses and neighbours.
func (c *Conn) Routes(v6 bool) ([]Route, error) {
	af := int32(kern.AFInet)
	if v6 {
		af = kern.AFInet6
	}
	msgs, err := c.dump(af, kern.NetRTDump)
	if err != nil {
		return nil, err
	}
	var out []Route
	for _, m := range msgs {
		if m.TableID != 0 || m.Flags&(kern.RTFLocal|kern.RTFBroadcast|kern.RTFCloned) != 0 {
			continue
		}
		dst, _, ok := kern.Addr(m.Addrs[kern.RTAXDst])
		if !ok || dst.Is6() != v6 {
			continue
		}
		bits := dst.BitLen()
		if m.Flags&kern.RTFHost == 0 {
			if bits, ok = kern.PrefixLen(m.Addrs[kern.RTAXNetmask], v6); !ok {
				continue
			}
		}
		r := Route{Dst: netip.PrefixFrom(dst, bits), Index: int(m.Index), Priority: m.Priority, flags: m.Flags}
		if m.Flags&kern.RTFGateway != 0 {
			gw, _, ok := kern.Addr(m.Addrs[kern.RTAXGateway])
			if !ok {
				continue
			}
			r.Gateway = gw
		}
		out = append(out, r)
	}
	return out, nil
}

func (c *Conn) dump(af, what int32) ([]kern.Message, error) {
	b, err := c.sys.Sysctl([]int32{kern.CTLNet, kern.AFRoute, 0, af, what, 0})
	if err != nil {
		return nil, err
	}
	return kern.Messages(b)
}

// Interfaces lists every interface.
func (c *Conn) Interfaces() ([]Interface, error) {
	msgs, err := c.dump(0, kern.NetRTIFList)
	if err != nil {
		return nil, err
	}
	var out []Interface
	for _, m := range msgs {
		if m.Type != kern.RTMIfInfo {
			continue
		}
		_, name, mac, ok := kern.Link(m.Addrs[kern.RTAXIfp])
		if !ok || kern.CheckName(name) != nil {
			return nil, fmt.Errorf("%w: interface %d has no name", kern.ErrMessage, m.Index)
		}
		out = append(out, Interface{Index: int(m.Index), Name: name, MAC: mac, Type: m.IfType,
			MTU: int(m.MTU), flags: m.Flags})
	}
	return c.withXFlags(out)
}

// withXFlags asks for the extended flags of each interface: the listing does
// not carry them. An interface gone since the listing is left out.
//
// SIOCGIFXFLAGS clears IFXF_CLONED from its answer (sys/net/if.c), so the mark
// comes from the list of cloners. Without that list there is no listing: an
// unmarked pseudo-interface would pass for hardware.
func (c *Conn) withXFlags(ifs []Interface) ([]Interface, error) {
	cloners, err := kern.ClonerNames(c.sys)
	if err != nil {
		return nil, fmt.Errorf("reading the interface cloners: %w", err)
	}
	out := ifs[:0]
	for _, i := range ifs {
		b, err := kern.Ifreq(i.Name)
		if err == nil {
			err = c.sys.Ioctl(kern.AFInet, kern.SIOCGIFXFLAGS, b)
		}
		if errors.Is(err, syscall.ENXIO) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: reading the extended flags: %w", i.Name, err)
		}
		i.xflags = uint32(kern.UnionUint16(b))
		if kern.Cloned(i.Name, cloners) {
			i.xflags |= XFlagCloned
		}
		out = append(out, i)
	}
	return out, nil
}

// Addresses lists the IPv4 and IPv6 addresses of every interface.
func (c *Conn) Addresses() ([]Address, error) {
	msgs, err := c.dump(0, kern.NetRTIFList)
	if err != nil {
		return nil, err
	}
	var out []Address
	for _, m := range msgs {
		if m.Type != kern.RTMNewAddr {
			continue
		}
		a, _, ok := kern.Addr(m.Addrs[kern.RTAXIfa])
		if !ok {
			continue
		}
		bits, ok := kern.PrefixLen(m.Addrs[kern.RTAXNetmask], a.Is6())
		if !ok {
			return nil, fmt.Errorf("%w: netmask of %s is not contiguous", kern.ErrMessage, a)
		}
		out = append(out, Address{Index: int(m.Index), Prefix: netip.PrefixFrom(a, bits)})
	}
	return out, nil
}

// AddressFlags6 are the Addr6 flags of an IPv6 address.
func (c *Conn) AddressFlags6(name string, a netip.Addr) (uint32, error) {
	if !a.Is6() {
		return 0, fmt.Errorf("%s is not an IPv6 address", a)
	}
	b, err := kern.AddrReq(name, a)
	if err != nil {
		return 0, err
	}
	if err := c.sys.Ioctl(kern.AFInet6, kern.SIOCGIFAFLAG_IN6, b); err != nil {
		return 0, fmt.Errorf("flags of %s on %s: %w", a, name, err)
	}
	return kern.UnionUint32(b), nil
}

func (c *Conn) ioctl(what, name string, req uint, b []byte, err error) error {
	if err == nil {
		err = c.sys.Ioctl(kern.AFInet, req, b)
	}
	if err != nil {
		return fmt.Errorf("%s: %s: %w", name, what, err)
	}
	return nil
}

func (c *Conn) updateFlags(what, name string, get, set uint, bits, clearBits uint16) error {
	b, err := kern.Ifreq(name)
	if err := c.ioctl("reading "+what, name, get, b, err); err != nil {
		return err
	}
	old := kern.UnionUint16(b)
	// The extended flags are an int, the flags a short; only the low 16 bits
	// are changed, the rest is written back as read.
	now := old&^clearBits | bits
	if now == old {
		return nil
	}
	kern.SetUnionUint16(b, now)
	return c.ioctl("setting "+what, name, set, b, nil)
}

// SetUp brings the interface up or down.
func (c *Conn) SetUp(name string, up bool) error {
	bits, clearBits := uint16(FlagUp), uint16(0)
	if !up {
		bits, clearBits = 0, FlagUp
	}
	return c.updateFlags("flags", name, kern.SIOCGIFFLAGS, kern.SIOCSIFFLAGS, bits, clearBits)
}

// SetAutoconf4 asks or stops asking for IPv4 autoconfiguration.
func (c *Conn) SetAutoconf4(name string, on bool) error {
	return c.autoconf(name, on, XFlagAutoconf4, XFlagAutoconf4)
}

// SetAutoconf6 does the same for IPv6, temporary addresses included.
func (c *Conn) SetAutoconf6(name string, on bool) error {
	return c.autoconf(name, on, xflagAutoconf6All, xflagAutoconf6All)
}

func (c *Conn) autoconf(name string, on bool, set, clearBits uint16) error {
	if on {
		clearBits = 0
	} else {
		set = 0
	}
	return c.updateFlags("autoconfiguration", name, kern.SIOCGIFXFLAGS, kern.SIOCSIFXFLAGS, set, clearBits)
}

// SetMTU sets the interface's MTU.
func (c *Conn) SetMTU(name string, mtu int) error {
	b, err := kern.IfreqMTU(name, mtu)
	return c.ioctl("setting the MTU", name, kern.SIOCSIFMTU, b, err)
}

// SetMAC sets the interface's Ethernet address.
func (c *Conn) SetMAC(name string, mac net.HardwareAddr) error {
	b, err := kern.IfreqLLAddr(name, mac)
	return c.ioctl("setting the MAC", name, kern.SIOCSIFLLADDR, b, err)
}

// Create makes a pseudo-interface such as vlan5.
func (c *Conn) Create(name string) error {
	b, err := kern.Ifreq(name)
	return c.ioctl("creating", name, kern.SIOCIFCREATE, b, err)
}

// Destroy removes a pseudo-interface.
func (c *Conn) Destroy(name string) error {
	b, err := kern.Ifreq(name)
	return c.ioctl("destroying", name, kern.SIOCIFDESTROY, b, err)
}

// SetVLAN gives a vlan interface its tag and parent.
func (c *Conn) SetVLAN(name, parent string, tag int) error {
	if tag < 1 || tag > 4094 {
		return fmt.Errorf("%s: invalid VLAN tag %d", name, tag)
	}
	// Both names are checked before anything is written.
	if err := kern.CheckName(parent); err != nil {
		return err
	}
	b, err := kern.IfreqVnetID(name, int64(tag))
	if err := c.ioctl("setting the tag", name, kern.SIOCSVNETID, b, err); err != nil {
		return err
	}
	b, err = kern.IfParent(name, parent)
	return c.ioctl("setting the parent", name, kern.SIOCSIFPARENT, b, err)
}

// VLAN reads a vlan interface's parent and tag.
func (c *Conn) VLAN(name string) (parent string, tag int, err error) {
	b, err := kern.IfParent(name, "")
	if err := c.ioctl("reading the parent", name, kern.SIOCGIFPARENT, b, err); err != nil {
		return "", 0, err
	}
	parent = kern.Parent(b)
	b, err = kern.Ifreq(name)
	if err := c.ioctl("reading the tag", name, kern.SIOCGVNETID, b, err); err != nil {
		return "", 0, err
	}
	return parent, int(int64(kern.UnionUint64(b))), nil
}

// AddAddress adds an address. It does not replace others.
func (c *Conn) AddAddress(name string, p netip.Prefix) error {
	req, b, err := kern.AliasReq(name, p)
	if err != nil {
		return err
	}
	if err := c.sys.Ioctl(family(p.Addr()), req, b); err != nil {
		return fmt.Errorf("%s: adding %s: %w", name, p, err)
	}
	return nil
}

// DeleteAddress removes an address.
func (c *Conn) DeleteAddress(name string, a netip.Addr) error {
	b, err := kern.AddrReq(name, a)
	if err != nil {
		return err
	}
	req := kern.SIOCDIFADDR
	if a.Is6() {
		req = kern.SIOCDIFADDR_IN6
	}
	if err := c.sys.Ioctl(family(a), req, b); err != nil {
		return fmt.Errorf("%s: deleting %s: %w", name, a, err)
	}
	return nil
}

func family(a netip.Addr) int {
	if a.Is6() {
		return kern.AFInet6
	}
	return kern.AFInet
}

// AddRoute adds a static route. index names the interface of a link-local
// gateway and is ignored otherwise.
func (c *Conn) AddRoute(dst netip.Prefix, gw netip.Addr, index int) error {
	return c.route("adding", kern.RTMAdd, dst, gw, index)
}

// DeleteRoute removes a static route. A route that is not there is not an
// error.
func (c *Conn) DeleteRoute(dst netip.Prefix, gw netip.Addr, index int) error {
	err := c.route("deleting", kern.RTMDelete, dst, gw, index)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

func (c *Conn) route(what string, typ uint8, dst netip.Prefix, gw netip.Addr, index int) error {
	if index < 0 || index > 0xffff {
		return fmt.Errorf("invalid interface index %d", index)
	}
	b, err := kern.RouteRequest(typ, c.seq.Add(1), dst, gw, uint16(index))
	if err == nil {
		err = c.sys.WriteRoute(b)
	}
	if err != nil {
		return fmt.Errorf("%s the route to %s via %s: %w", what, dst, gw, err)
	}
	return nil
}
