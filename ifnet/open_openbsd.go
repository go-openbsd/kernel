//go:build openbsd && (amd64 || arm64)

package ifnet

// Extracted from cloud-boot/guest-init internal/ifnet
// (internal/ifnet/open_openbsd.go).

import (
	"fmt"

	"github.com/go-openbsd/kernel/internal/kern"
	"golang.org/x/sys/unix"
)

var osrelease = func() (string, error) { return unix.Sysctl("kern.osrelease") }

// Open returns a Conn to the running kernel. It refuses a release that is not
// one the structures were compared with: an ioctl number carries only the size
// of its argument, so two members that changed places would pass unnoticed.
func Open() (*Conn, error) {
	rel, err := osrelease()
	if err != nil {
		return nil, fmt.Errorf("ifnet: kern.osrelease: %w", err)
	}
	if err := kern.CheckRelease("ifnet", rel, kern.SupportedReleases); err != nil {
		return nil, err
	}
	return &Conn{sys: kern.Native{}}, nil
}
