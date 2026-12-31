//go:build !openbsd || (!amd64 && !arm64)

package ifnet

// Open fails: there is no kernel to talk to.
func Open() (*Conn, error) { return nil, ErrUnsupported }
