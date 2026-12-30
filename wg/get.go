package wg

import "fmt"

// The interface's own public key, in struct wg_interface_io (<net/if_wg.h>);
// TestWGLayoutAgainstC compares both with C.
const (
	offIfacePublic   = 8      // i_public
	wgIfaceHasPublic = 1 << 0 // WG_INTERFACE_HAS_PUBLIC
)

// readGet runs get, which is SIOCGWG into a buffer and answers the size the
// kernel needs, growing the buffer until it fits, and hands the answer to use.
// For root the kernel copies the interface's private key and the preshared keys
// into that buffer, so every buffer is zeroed before it is let go of.
func readGet(l ioLayout, device string, get func([]byte) (int, error), use func([]byte) error) error {
	size := l.IfaceSize + 16*l.PeerSize
	for try := 0; try < 4; try++ {
		buf := make([]byte, size)
		need, done, err := readOnce(l, device, buf, get, use)
		clear(buf)
		if done || err != nil {
			return err
		}
		size = need
	}
	return fmt.Errorf("wg: SIOCGWG on %s: the device kept changing", device)
}

func readOnce(l ioLayout, device string, buf []byte, get func([]byte) (int, error), use func([]byte) error) (need int, done bool, err error) {
	need, err = get(buf)
	if err != nil {
		return 0, false, fmt.Errorf("wg: SIOCGWG on %s: %w", device, err)
	}
	if need > maxReadBytes || need < l.IfaceSize {
		return 0, false, fmt.Errorf("wg: SIOCGWG on %s asks for %d bytes", device, need)
	}
	if need > len(buf) {
		return need, false, nil
	}
	return need, true, use(buf[:need])
}

// refuseOwnKey refuses an operation on the public key of the interface itself,
// which the kernel skips while reporting success. get is what SIOCGWG wrote.
func refuseOwnKey(l ioLayout, get []byte, ops []PeerOp) error {
	if get[l.IfaceFlags]&wgIfaceHasPublic == 0 {
		return nil
	}
	for i, op := range ops {
		if string(op.Public[:]) == string(get[offIfacePublic:offIfacePublic+wgKeyLen]) {
			return fmt.Errorf("wg: peer %d has the interface's own public key, which the kernel would skip", i)
		}
	}
	return nil
}
