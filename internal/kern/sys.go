package kern

// Extracted from cloud-boot/guest-init internal/ifnet
// (internal/ifnet/internal/kern/sys.go).

import "time"

// MaxDump bounds a sysctl answer.
const MaxDump = 4 << 20

// Sys is the way into the kernel.
type Sys interface {
	// Ioctl issues req on a datagram socket of the family. len(arg) is the
	// size req encodes, and the kernel may write arg.
	Ioctl(family int, req uint, arg []byte) error
	// IfClone issues SIOCIFGCLONERS, whose argument holds a pointer and so is
	// not bytes.
	IfClone(r *IfCloneReq) error
	// Sysctl reads a node of at most MaxDump bytes.
	Sysctl(mib []int32) ([]byte, error)
	// WriteRoute sends one request on a route socket; the kernel's refusal is
	// the error.
	WriteRoute(msg []byte) error
	// Watch opens a route socket receiving the message types of filter.
	Watch(filter uint32) (Socket, error)
}

// Socket is a route socket being read.
type Socket interface {
	// Read receives one datagram, or returns 0 and no error when none came
	// within timeout.
	Read(b []byte, timeout time.Duration) (int, error)
	Close() error
}
