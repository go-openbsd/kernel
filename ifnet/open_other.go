//go:build !openbsd || (!amd64 && !arm64)

package ifnet

// Extracted from cloud-boot/guest-init internal/ifnet
// (internal/ifnet/open_other.go).

// Open fails: there is no kernel to talk to.
func Open() (*Conn, error) { return nil, ErrUnsupported }
