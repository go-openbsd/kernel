//go:build openbsd && (amd64 || arm64)

package wg

import (
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// A failed SIOCSWG must say that the peers may be partly applied. SIOCGWG
// works for any user and SIOCSWG only for root, so an unprivileged copy of this
// test reaches the failing call.
func TestSetPeersSaysThePeersMayBePartlyApplied(t *testing.T) {
	const dev = "wg7"
	if os.Getenv("KERNEL_PARTIAL_CHILD") == "1" {
		err := NewDevice(dev).SetPeers([]PeerOp{{Public: key(1), Remove: true}})
		if err == nil || !strings.Contains(err.Error(), "partly applied") {
			t.Fatalf("SetPeers = %v", err)
		}
		return
	}
	requireRoot(t)
	if out, err := exec.Command("ifconfig", dev, "create").CombinedOutput(); err != nil {
		t.Fatalf("ifconfig %s create: %v\n%s", dev, err, out)
	}
	t.Cleanup(func() { exec.Command("ifconfig", dev, "destroy").Run() })
	dir, err := os.MkdirTemp("", "partial")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	self, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	child, err := os.OpenFile(dir+"/child.test", os.O_CREATE|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(child, self)
	if cerr := child.Close(); err != nil || cerr != nil {
		t.Fatal(err, cerr)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(dir+"/child.test", "-test.run=^TestSetPeersSaysThePeersMayBePartlyApplied$", "-test.v")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "KERNEL_PARTIAL_CHILD=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 32767, Gid: 32767}}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("unprivileged child: %v\n%s", err, out)
	}
}
