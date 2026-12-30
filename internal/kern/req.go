// Parts of this file (the name and MTU bounds, and the ifreq carrying an MTU)
// are adapted from internal/wg/mtu_openbsd.go of
// https://github.com/claimward/claimward-vpn-server at
// 97337ccdedc097ee5607948d15de992f098e5a7f.

package kern

// Extracted from cloud-boot/guest-init internal/ifnet
// (internal/ifnet/internal/kern/req.go).

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

var order = binary.NativeEndian

// CheckName refuses a name the kernel would truncate or cut short.
func CheckName(name string) error {
	if name == "" || len(name) >= ifNameSize || strings.IndexByte(name, 0) >= 0 {
		return fmt.Errorf("invalid interface name %q", name)
	}
	return nil
}

func named(size int, name string) ([]byte, error) {
	if err := CheckName(name); err != nil {
		return nil, err
	}
	b := make([]byte, size)
	copy(b, name)
	return b, nil
}

// Ifreq is a struct ifreq naming an interface, with a zero union.
func Ifreq(name string) ([]byte, error) { return named(SizeofIfreq, name) }

// IfreqMTU is the argument of SIOCSIFMTU.
func IfreqMTU(name string, mtu int) ([]byte, error) {
	if mtu <= 0 || mtu > maxInterfaceMTU {
		return nil, fmt.Errorf("invalid MTU %d", mtu)
	}
	b, err := named(SizeofIfreq, name)
	if err != nil {
		return nil, err
	}
	order.PutUint32(b[ifNameSize:], uint32(mtu))
	return b, nil
}

// IfreqVnetID is the argument of SIOCSVNETID.
func IfreqVnetID(name string, id int64) ([]byte, error) {
	b, err := named(SizeofIfreq, name)
	if err != nil {
		return nil, err
	}
	order.PutUint64(b[ifNameSize:], uint64(id))
	return b, nil
}

// Shorts and integers of the ifreq union.
func UnionUint16(b []byte) uint16       { return order.Uint16(b[ifNameSize:]) }
func SetUnionUint16(b []byte, v uint16) { order.PutUint16(b[ifNameSize:], v) }
func UnionUint32(b []byte) uint32       { return order.Uint32(b[ifNameSize:]) }
func UnionUint64(b []byte) uint64       { return order.Uint64(b[ifNameSize:]) }

// IfreqLLAddr is the argument of SIOCSIFLLADDR.
func IfreqLLAddr(name string, mac net.HardwareAddr) ([]byte, error) {
	if len(mac) != 6 {
		return nil, fmt.Errorf("invalid Ethernet address %q", mac)
	}
	b, err := named(SizeofIfreq, name)
	if err != nil {
		return nil, err
	}
	b[ifNameSize], b[ifNameSize+1] = 6, AFLink
	copy(b[ifNameSize+2:], mac)
	return b, nil
}

// IfParent is a struct if_parent; parent is empty when asking.
func IfParent(name, parent string) ([]byte, error) {
	b, err := named(SizeofIfParent, name)
	if err != nil {
		return nil, err
	}
	if parent != "" {
		if err := CheckName(parent); err != nil {
			return nil, err
		}
		copy(b[ifNameSize:], parent)
	}
	return b, nil
}

// Parent is the parent name of a struct if_parent.
func Parent(b []byte) string {
	name, _, _ := strings.Cut(string(b[ifNameSize:SizeofIfParent]), "\x00")
	return name
}

// putSockaddr writes a struct sockaddr_in or sockaddr_in6 and returns its size.
func putSockaddr(b []byte, a netip.Addr) int {
	if a.Is4() {
		b[0], b[1] = SizeofSockaddrIn, AFInet
		v := a.As4()
		copy(b[4:], v[:])
		return SizeofSockaddrIn
	}
	b[0], b[1] = SizeofSockaddrIn6, AFInet6
	v := a.As16()
	copy(b[8:], v[:])
	return SizeofSockaddrIn6
}

func mask(bits, size int) netip.Addr {
	a, _ := netip.AddrFromSlice(net.CIDRMask(bits, size*8))
	return a
}

func checkPrefix(p netip.Prefix) error {
	if !p.IsValid() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return fmt.Errorf("invalid address %v", p)
	}
	return nil
}

// AliasReq is the argument of SIOCAIFADDR or SIOCAIFADDR_IN6, by the family of
// p. An IPv6 address gets an infinite lifetime.
func AliasReq(name string, p netip.Prefix) (uint, []byte, error) {
	if err := checkPrefix(p); err != nil {
		return 0, nil, err
	}
	a := p.Addr()
	if a.Is4() {
		b, err := named(SizeofIfAliasReq, name)
		if err != nil {
			return 0, nil, err
		}
		putSockaddr(b[ifNameSize:], a)
		m := mask(p.Bits(), 4)
		if p.Bits() < 31 {
			v, mv := a.As4(), m.As4()
			for i := range v {
				v[i] |= ^mv[i]
			}
			putSockaddr(b[ifNameSize+SizeofSockaddrIn:], netip.AddrFrom4(v))
		}
		putSockaddr(b[ifNameSize+2*SizeofSockaddrIn:], m)
		return SIOCAIFADDR, b, nil
	}
	b, err := named(SizeofIn6AliasReq, name)
	if err != nil {
		return 0, nil, err
	}
	putSockaddr(b[ifNameSize:], a)
	putSockaddr(b[offIn6AliasMask:], mask(p.Bits(), 16))
	order.PutUint32(b[offIn6AliasVltime:], infiniteLifetime)
	order.PutUint32(b[offIn6AliasPltime:], infiniteLifetime)
	return SIOCAIFADDR_IN6, b, nil
}

// AddrReq names one address of an interface: the argument of SIOCDIFADDR,
// SIOCDIFADDR_IN6 and SIOCGIFAFLAG_IN6.
func AddrReq(name string, a netip.Addr) ([]byte, error) {
	if err := checkPrefix(netip.PrefixFrom(a, 0)); err != nil {
		return nil, err
	}
	size := SizeofIfreq
	if a.Is6() {
		size = SizeofIn6Ifreq
	}
	b, err := named(size, name)
	if err != nil {
		return nil, err
	}
	putSockaddr(b[ifNameSize:], a)
	return b, nil
}
