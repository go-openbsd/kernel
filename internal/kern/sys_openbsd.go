//go:build openbsd && (amd64 || arm64)

// The ioctl on a datagram socket follows internal/wg/mtu_openbsd.go of
// https://github.com/claimward/claimward-vpn-server at
// 97337ccdedc097ee5607948d15de992f098e5a7f.

package kern

// Extracted from cloud-boot/guest-init internal/ifnet
// (internal/ifnet/internal/kern/sys_openbsd.go).

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

// Native is the running kernel.
//
// Go on OpenBSD calls the kernel through libc: syscall.Syscall honours only
// SYS_IOCTL (see Ioctl) and syscall.Syscall6 only SYS___SYSCTL, which are the
// two used. The other calls are the syscall package's own libc stubs.
type Native struct{}

func (Native) Ioctl(family int, req uint, arg []byte) error {
	if len(arg) == 0 || len(arg) != IoctlSize(req) {
		return fmt.Errorf("ioctl %#x: argument of %d bytes", req, len(arg))
	}
	fd, err := OpenSocket(family, syscall.SOCK_DGRAM)
	if err != nil {
		return fmt.Errorf("socket: %w", err)
	}
	defer syscall.Close(fd)
	errno := Ioctl(fd, uintptr(req), unsafe.Pointer(&arg[0]))
	if errno != 0 {
		return errno
	}
	return nil
}

func (Native) IfClone(r *IfCloneReq) error {
	fd, err := OpenSocket(AFInet, syscall.SOCK_DGRAM)
	if err != nil {
		return fmt.Errorf("socket: %w", err)
	}
	defer syscall.Close(fd)
	// Ioctl pins r, so what the typed r.Buffer points to is on the heap too.
	if errno := Ioctl(fd, uintptr(SIOCIFGCLONERS), unsafe.Pointer(r)); errno != 0 {
		return errno
	}
	return nil
}

// sysctl is the one sysctl(2) of this package. mib must not be empty.
//
// The kernel is given the addresses of mib, old and size as integers, so all
// three are pinned, for the reason told at Ioctl.
func sysctl(mib []int32, old []byte, size *uintptr) error {
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(&mib[0])
	pin.Pin(size)
	var p unsafe.Pointer
	if len(old) > 0 {
		pin.Pin(&old[0])
		p = unsafe.Pointer(&old[0])
	}
	_, _, errno := syscall.Syscall6(syscall.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)),
		uintptr(p), uintptr(unsafe.Pointer(size)), 0, 0)
	runtime.KeepAlive(mib)
	runtime.KeepAlive(old)
	runtime.KeepAlive(size)
	if errno != 0 {
		return errno
	}
	return nil
}

func (Native) Sysctl(mib []int32) ([]byte, error) {
	if len(mib) == 0 {
		return nil, errors.New("sysctl: empty name")
	}
	// The table can grow between sizing and reading it.
	for try := 0; try < 5; try++ {
		var size uintptr
		if err := sysctl(mib, nil, &size); err != nil {
			return nil, fmt.Errorf("sysctl %v: %w", mib, err)
		}
		if size == 0 {
			return nil, nil
		}
		if size > MaxDump {
			break
		}
		b := make([]byte, size+size/8+256)
		size = uintptr(len(b))
		err := sysctl(mib, b, &size)
		if errors.Is(err, syscall.ENOMEM) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("sysctl %v: %w", mib, err)
		}
		if size > uintptr(len(b)) {
			return nil, fmt.Errorf("sysctl %v: %d bytes in a buffer of %d", mib, size, len(b))
		}
		return b[:size], nil
	}
	return nil, fmt.Errorf("sysctl %v: answer too large or unstable", mib)
}

func routeSocket() (int, error) {
	fd, err := OpenSocket(AFRoute, syscall.SOCK_RAW)
	if err != nil {
		return -1, fmt.Errorf("route socket: %w", err)
	}
	return fd, nil
}

func (Native) WriteRoute(msg []byte) error {
	fd, err := routeSocket()
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	_, err = syscall.Write(fd, msg)
	return err
}

func (Native) Watch(filter uint32) (Socket, error) {
	fd, err := routeSocket()
	if err != nil {
		return nil, err
	}
	if err := syscall.SetsockoptInt(fd, AFRoute, RouteMsgFilter, int(filter)); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("route socket filter: %w", err)
	}
	return socket(fd), nil
}

type socket int

func (s socket) Read(b []byte, timeout time.Duration) (int, error) {
	// A zero timeval would block for ever.
	tv := syscall.NsecToTimeval(max(timeout, time.Millisecond).Nanoseconds())
	if err := syscall.SetsockoptTimeval(int(s), syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return 0, err
	}
	n, err := syscall.Read(int(s), b)
	switch {
	case errors.Is(err, syscall.EAGAIN), errors.Is(err, syscall.EINTR):
		return 0, nil
	case errors.Is(err, syscall.ENOBUFS):
		// Messages were lost: the caller must look again.
		if len(b) < 4 {
			return 0, err
		}
		clear(b[:4])
		order.PutUint16(b, 4)
		b[2], b[3] = RTMVersion, RTMDesync
		return 4, nil
	case err != nil:
		return 0, err
	}
	return n, nil
}

func (s socket) Close() error { return syscall.Close(int(s)) }
