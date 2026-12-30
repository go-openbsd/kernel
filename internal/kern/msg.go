package kern

// Extracted from cloud-boot/guest-init internal/ifnet
// (internal/ifnet/internal/kern/msg.go).

import (
	"errors"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
)

// ErrMessage is wrapped by every refusal of a kernel message.
var ErrMessage = errors.New("malformed route message")

// Message is one route(4) message. Fields that its type does not carry are
// zero.
type Message struct {
	Type     uint8
	Index    uint16
	TableID  uint16
	Priority uint8
	Flags    uint32
	// IfType and MTU are those of RTM_IFINFO. Its ifm_xflags is not decoded:
	// sysctl(2) does not fill it.
	IfType uint8
	MTU    uint32
	Seq    int32
	Errno  int32
	// Addrs are the sockaddrs by RTAX index, nil when absent. They point into
	// the parsed buffer.
	Addrs [RTAXMax][]byte
}

// Messages parses the concatenated messages of a sysctl dump or of one read of
// a route socket. A message of another version is an error, since skipping it
// would pass for an empty list. Of types that are not decoded only Type is set.
func Messages(b []byte) ([]Message, error) {
	var out []Message
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, fmt.Errorf("%w: %d trailing bytes", ErrMessage, len(b))
		}
		n := int(order.Uint16(b))
		if n < 4 || n > len(b) {
			return nil, fmt.Errorf("%w: length %d of %d", ErrMessage, n, len(b))
		}
		m := b[:n]
		b = b[n:]
		if m[2] != RTMVersion {
			return nil, fmt.Errorf("%w: version %d", ErrMessage, m[2])
		}
		msg, err := message(m)
		if err != nil {
			return nil, err
		}
		out = append(out, msg)
	}
	return out, nil
}

func message(b []byte) (Message, error) {
	m := Message{Type: b[3]}
	var minimum int
	switch m.Type {
	case RTMIfInfo:
		minimum = minIfMsgLen
	case RTMNewAddr, RTMDelAddr:
		minimum = minIfaMsgLen
	case RTMAdd, RTMDelete, RTMChange, RTMGet:
		minimum = minRouteMsgLen
	default:
		return m, nil
	}
	if len(b) < 6 {
		return m, fmt.Errorf("%w: type %d of %d bytes", ErrMessage, m.Type, len(b))
	}
	hdr := int(order.Uint16(b[4:]))
	if hdr < minimum || hdr > len(b) {
		return m, fmt.Errorf("%w: header length %d in %d bytes of type %d", ErrMessage, hdr, len(b), m.Type)
	}
	m.Index = order.Uint16(b[6:])
	m.TableID = order.Uint16(b[8:])
	m.Flags = order.Uint32(b[offMsgFlags:])
	switch m.Type {
	case RTMIfInfo:
		m.IfType = b[offIfMsgType]
		m.MTU = order.Uint32(b[offIfMsgMTU:])
	case RTMAdd, RTMDelete, RTMChange, RTMGet:
		m.Priority = b[offRtMsgPriority]
		m.Seq = int32(order.Uint32(b[offRtMsgSeq:]))
		m.Errno = int32(order.Uint32(b[offRtMsgErrno:]))
	}
	present := order.Uint32(b[offMsgAddrs:]) & (1<<RTAXMax - 1)
	rest := b[hdr:]
	for ; present != 0; present &= present - 1 {
		i := bits.TrailingZeros32(present)
		if len(rest) == 0 {
			return m, fmt.Errorf("%w: sockaddr %d is missing", ErrMessage, i)
		}
		n := int(rest[0])
		if n > len(rest) {
			return m, fmt.Errorf("%w: sockaddr %d of %d bytes in %d", ErrMessage, i, n, len(rest))
		}
		m.Addrs[i] = rest[:n]
		rest = rest[min(roundup(n), len(rest)):]
	}
	return m, nil
}

func roundup(n int) int {
	if n == 0 {
		return sockaddrAlignBytes
	}
	return (n + sockaddrAlignBytes - 1) &^ (sockaddrAlignBytes - 1)
}

// Addr decodes a sockaddr_in or sockaddr_in6. The kernel keeps the interface
// index of a link-local IPv6 address inside it: it is returned as index and
// cleared from the address.
func Addr(sa []byte) (a netip.Addr, index uint16, ok bool) {
	if len(sa) < 2 {
		return a, 0, false
	}
	switch {
	case sa[1] == AFInet && len(sa) >= 8:
		return netip.AddrFrom4([4]byte(sa[4:8])), 0, true
	case sa[1] == AFInet6 && len(sa) >= 24:
		v := [16]byte(sa[8:24])
		if v[0] == 0xfe && v[1]&0xc0 == 0x80 {
			index = uint16(v[2])<<8 | uint16(v[3])
			v[2], v[3] = 0, 0
		}
		return netip.AddrFrom16(v), index, true
	}
	return a, 0, false
}

// PrefixLen reads a netmask sockaddr for an address of family v6. The kernel
// may cut its trailing zero bytes and leave the family unset. A mask that is
// not contiguous is refused.
func PrefixLen(sa []byte, v6 bool) (int, bool) {
	off, size := 4, 4
	if v6 {
		off, size = 8, 16
	}
	var m [16]byte
	if len(sa) > off {
		copy(m[:size], sa[off:])
	}
	ones, length := net.IPMask(m[:size]).Size()
	return ones, length != 0
}

// Link decodes a sockaddr_dl.
func Link(sa []byte) (index uint16, name string, mac net.HardwareAddr, ok bool) {
	if len(sa) < sockaddrDLDataOff || sa[1] != AFLink {
		return 0, "", nil, false
	}
	n, a := int(sa[5]), int(sa[6])
	data := sa[sockaddrDLDataOff:]
	if n+a > len(data) {
		return 0, "", nil, false
	}
	name = string(data[:n])
	if a > 0 {
		mac = append(net.HardwareAddr(nil), data[n:n+a]...)
	}
	return order.Uint16(sa[2:]), name, mac, true
}

// RouteRequest is the RTM_ADD or RTM_DELETE message of a static route to dst
// through gw. index is the interface of a link-local gateway.
func RouteRequest(typ uint8, seq int32, dst netip.Prefix, gw netip.Addr, index uint16) ([]byte, error) {
	if err := checkPrefix(dst); err != nil {
		return nil, err
	}
	gw = gw.WithZone("")
	if err := checkPrefix(netip.PrefixFrom(gw, 0)); err != nil {
		return nil, err
	}
	if gw.Is4() != dst.Addr().Is4() {
		return nil, fmt.Errorf("gateway %s is not of the family of %s", gw, dst)
	}
	if gw.Is6() && gw.IsLinkLocalUnicast() {
		if index == 0 {
			return nil, fmt.Errorf("gateway %s needs an interface", gw)
		}
		v := gw.As16()
		v[2], v[3] = byte(index>>8), byte(index)
		gw = netip.AddrFrom16(v)
	}
	b := make([]byte, SizeofRtMsghdr+3*32)
	b[2], b[3] = RTMVersion, typ
	order.PutUint16(b[4:], SizeofRtMsghdr)
	present := uint32(1<<RTAXDst | 1<<RTAXGateway)
	flags := uint32(RTFUp | RTFStatic | RTFGateway)
	n := SizeofRtMsghdr
	n += roundup(putSockaddr(b[n:], dst.Masked().Addr()))
	n += roundup(putSockaddr(b[n:], gw))
	if dst.IsSingleIP() {
		flags |= RTFHost
	} else {
		present |= 1 << RTAXNetmask
		n += roundup(putSockaddr(b[n:], mask(dst.Bits(), dst.Addr().BitLen()/8)))
	}
	order.PutUint16(b, uint16(n))
	order.PutUint32(b[offMsgAddrs:], present)
	order.PutUint32(b[offMsgFlags:], flags)
	order.PutUint32(b[offRtMsgSeq:], uint32(seq))
	return b[:n], nil
}
