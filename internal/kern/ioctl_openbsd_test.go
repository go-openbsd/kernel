package kern

import (
	"testing"

	"golang.org/x/sys/unix"
)

// Nor must a socket: the wg, interface and route sockets all come from here.
func TestOpenSocketIsCloseOnExec(t *testing.T) {
	for _, typ := range []int{unix.SOCK_DGRAM, unix.SOCK_STREAM} {
		fd, err := OpenSocket(unix.AF_INET, typ)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil {
			t.Fatal(err)
		}
		if flags&unix.FD_CLOEXEC == 0 {
			t.Errorf("type %d: F_GETFD = %#x, without FD_CLOEXEC", typ, flags)
		}
	}
}

// A device opened here must not survive into a program this one executes.
func TestOpenDeviceIsCloseOnExec(t *testing.T) {
	fd, err := OpenDevice("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil {
		t.Fatal(err)
	}
	if flags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("F_GETFD = %#x, without FD_CLOEXEC", flags)
	}
}
