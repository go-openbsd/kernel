//go:build openbsd && (amd64 || arm64)

package wg

// Extracted from claimward/claimward-vpn-server at
// bdfe7401297a79d83515d5bf5107227751f8dfb6 (internal/wg/wgwrite_openbsd.go).

import (
	"fmt"
	"runtime"
	"unsafe"

	"github.com/go-openbsd/kernel/internal/kern"
	"golang.org/x/sys/unix"
)

// hostLayout is the layout the release's own header gave the generator.
var hostLayout = ioLayout{
	IfaceSize: SizeofWgIfaceIO, IfaceFlags: OffIfaceFlags, IfacePeersCount: OffIfacePeersCount,
	PeerSize: SizeofWgPeerIO, PeerFlags: OffPeerFlags, PeerProto: OffPeerProto, PeerPublic: OffPeerPublic,
	PeerAipsCount: OffPeerAipsCount,
	AipSize:       SizeofWgAipIO, AipAf: OffAipAf, AipCidr: OffAipCidr, AipAddr: OffAipAddr,
}

// dataIO is struct wg_data_io. size_t and the pointer are 64 bits wide on the
// supported ports; TestWGLayoutAgainstC compares its size and offsets with C's.
type dataIO struct {
	Name  [unix.IFNAMSIZ]byte
	Size  uintptr
	Iface *byte
}

// Device reads and programs the peers of a wg(4) interface through SIOCGWG and
// SIOCSWG, the calls ifconfig(8) makes. It needs root. It holds no descriptor:
// each call opens its own socket.
type Device struct{ device string }

// NewDevice names the interface, for example "wg0". It touches nothing: a
// missing or unfit interface is reported by Peers and SetPeers.
func NewDevice(device string) Device { return Device{device: device} }

// osrelease is kern.osrelease; a test replaces it.
var osrelease = func() (string, error) { return unix.Sysctl("kern.osrelease") }

// check refuses a bad name, and a release whose structures were not verified:
// the kernel walks the peers and their addresses with its own sizes, so another
// layout would program other peers than those asked for.
func (w Device) check() error {
	if kern.CheckName(w.device) != nil {
		return fmt.Errorf("wg: bad interface name %q", w.device)
	}
	rel, err := osrelease()
	if err != nil {
		return fmt.Errorf("wg: kern.osrelease: %w", err)
	}
	return kern.CheckRelease("wg", rel, kern.SupportedReleases)
}

// ioctl is one wg ioctl on buf, and the size the kernel answers.
func (w Device) ioctl(fd int, cmd uintptr, buf []byte) (int, error) {
	var req dataIO
	copy(req.Name[:], w.device)
	req.Size = uintptr(len(buf))
	req.Iface = &buf[0]
	e := kern.Ioctl(fd, cmd, unsafe.Pointer(&req))
	runtime.KeepAlive(buf)
	if e != 0 {
		return 0, e
	}
	return int(req.Size), nil
}

// read is SIOCGWG; use sees the answer, which is zeroed when it returns.
func (w Device) read(fd int, use func([]byte) error) error {
	return readGet(hostLayout, w.device, func(buf []byte) (int, error) { return w.ioctl(fd, uintptr(SIOCGWG), buf) }, use)
}

// Peers reads the device with SIOCGWG. The kernel answers with the size it
// needs when the buffer is short, so the read grows and retries, within
// maxReadBytes; peers added meanwhile make it retry again, a few times at most.
// It refuses a release that is not supported.
func (w Device) Peers() ([]Peer, error) {
	if err := w.check(); err != nil {
		return nil, err
	}
	fd, err := kern.OpenSocket(unix.AF_INET, unix.SOCK_DGRAM)
	if err != nil {
		return nil, fmt.Errorf("wg: %w", err)
	}
	defer unix.Close(fd)
	var peers []Peer
	err = w.read(fd, func(buf []byte) (err error) {
		peers, err = decodeGet(hostLayout, buf)
		return err
	})
	if err != nil {
		return nil, err
	}
	return peers, nil
}

// SetPeers adds, replaces or removes peers in one SIOCSWG call. Nothing else of
// the interface changes. At most MaxPeerOps peers, with at most MaxPeerAIPs IPv4
// prefixes each; an added peer's allowed addresses are replaced by those given.
//
// The call is NOT atomic. The kernel applies the operations in order and undoes
// nothing: when it fails, those before the failing one stay applied, and the
// failing peer may exist with its former allowed addresses already removed and
// only part of the new ones. After an error, read Peers and repair.
//
// The interface's own public key is refused (the kernel would skip that peer and
// report success), as is a release that is not supported.
func (w Device) SetPeers(ops []PeerOp) error {
	if err := w.check(); err != nil {
		return err
	}
	buf, err := encodeSet(hostLayout, ops)
	if err != nil {
		return err
	}
	fd, err := kern.OpenSocket(unix.AF_INET, unix.SOCK_DGRAM)
	if err != nil {
		return fmt.Errorf("wg: %w", err)
	}
	defer unix.Close(fd)
	if err := w.read(fd, func(get []byte) error { return refuseOwnKey(hostLayout, get, ops) }); err != nil {
		return err
	}
	if _, err := w.ioctl(fd, uintptr(SIOCSWG), buf); err != nil {
		return fmt.Errorf("wg: SIOCSWG on %s (the peers may be partly applied): %w", w.device, err)
	}
	return nil
}
