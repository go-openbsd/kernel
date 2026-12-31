//go:build openbsd

package kern

import (
	"runtime"
	"syscall"
	"unsafe"
)

// OpenSocket opens a close-on-exec socket.
func OpenSocket(family, typ int) (int, error) {
	return syscall.Socket(family, typ|syscall.SOCK_CLOEXEC, 0)
}

// OpenDevice opens a device node for reading and writing.
func OpenDevice(path string) (int, error) {
	return syscall.Open(path, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
}

// Ioctl is the one ioctl(2) of this module. arg must not be nil.
//
// Some arguments hold pointers to other Go buffers. Those, and arg itself, must
// keep their address until the call returns. Pinning arg makes the compiler
// place it on the heap, hence also whatever a typed pointer field of it refers
// to: a heap object never points into a stack, and the collector does not move
// heap objects. A stack object could move, because syscall.Syscall is not a
// leaf that runs on a fixed stack on OpenBSD. KeepAlive keeps arg, and so the
// buffers it points to, reachable until the kernel is done.
//
// An address a caller stores in arg as an integer is not covered by this.
func Ioctl(fd int, req uintptr, arg unsafe.Pointer) syscall.Errno {
	var pin runtime.Pinner
	pin.Pin(arg)
	defer pin.Unpin()
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(arg))
	runtime.KeepAlive(arg)
	return errno
}
