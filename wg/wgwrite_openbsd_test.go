//go:build openbsd && (amd64 || arm64)

package wg

// Extracted from claimward/claimward-vpn-server at
// bdfe7401297a79d83515d5bf5107227751f8dfb6 (internal/wg/wgwrite_openbsd_test.go).

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		return
	}
	if os.Getenv("KERNEL_REQUIRE_OPENBSD") == "1" {
		t.Fatal("KERNEL_REQUIRE_OPENBSD=1 but not root")
	}
	t.Skip("needs root")
}

// The table the encoder tests ran against on every host is the one the
// generator read from this release's header.
func TestWGLayoutTableIsTheGeneratedOne(t *testing.T) {
	if hostLayout != layout64 {
		t.Fatalf("generated layout %+v differs from the table %+v", hostLayout, layout64)
	}
	if wgKeyLen != WGKeyLen || wgPeerHasPublic != WGPeerHasPublic || wgPeerReplaceAIPs != WGPeerReplaceAIPs ||
		wgPeerRemove != WGPeerRemove || afInet != WGAfInet || WGIfNameSize != 16 {
		t.Fatal("a constant of wgio.go differs from the generated one")
	}
	// Number of SIOCSWG: _IOWR('i', 210, struct wg_data_io): in and out (0xc0),
	// the structure's size, group 'i', number 210.
	if want := uint32(0xc0000000 | SizeofWgDataIO<<16 | 'i'<<8 | 210); SIOCSWG != want {
		t.Fatalf("SIOCSWG = %#x, want %#x", uint32(SIOCSWG), want)
	}
	if SIOCGWG != SIOCSWG+1 {
		t.Fatalf("SIOCGWG = %#x", uint32(SIOCGWG))
	}
	var d dataIO
	if unsafe.Sizeof(d) != SizeofWgDataIO || unsafe.Offsetof(d.Name) != OffDataName ||
		unsafe.Offsetof(d.Size) != OffDataSize || unsafe.Offsetof(d.Iface) != OffDataIface {
		t.Fatalf("dataIO is %d bytes (size at %d, pointer at %d), the kernel's is %d (%d, %d)",
			unsafe.Sizeof(d), unsafe.Offsetof(d.Size), unsafe.Offsetof(d.Iface), SizeofWgDataIO, OffDataSize, OffDataIface)
	}
}

// TestWGLayoutAgainstC compiles a C program against THIS release's
// <net/if_wg.h> and compares every size and offset the encoder uses.
func TestWGLayoutAgainstC(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		if os.Getenv("KERNEL_REQUIRE_OPENBSD") == "1" {
			t.Fatal("KERNEL_REQUIRE_OPENBSD=1 but no C compiler")
		}
		t.Skip("no C compiler")
	}
	type item struct {
		expr string
		want uintptr
	}
	items := []item{
		{"sizeof(struct wg_data_io)", SizeofWgDataIO}, {"offsetof(struct wg_data_io, wgd_name)", OffDataName},
		{"offsetof(struct wg_data_io, wgd_size)", OffDataSize}, {"offsetof(struct wg_data_io, wgd_interface)", OffDataIface},
		{"sizeof(struct wg_interface_io)", SizeofWgIfaceIO}, {"offsetof(struct wg_interface_io, i_flags)", OffIfaceFlags},
		{"offsetof(struct wg_interface_io, i_peers_count)", OffIfacePeersCount}, {"offsetof(struct wg_interface_io, i_peers)", OffIfacePeers},
		{"sizeof(struct wg_peer_io)", SizeofWgPeerIO}, {"offsetof(struct wg_peer_io, p_flags)", OffPeerFlags},
		{"offsetof(struct wg_peer_io, p_protocol_version)", OffPeerProto}, {"offsetof(struct wg_peer_io, p_public)", OffPeerPublic},
		{"offsetof(struct wg_peer_io, p_aips_count)", OffPeerAipsCount}, {"offsetof(struct wg_peer_io, p_aips)", OffPeerAips},
		{"sizeof(struct wg_aip_io)", SizeofWgAipIO}, {"offsetof(struct wg_aip_io, a_af)", OffAipAf},
		{"offsetof(struct wg_aip_io, a_cidr)", OffAipCidr}, {"offsetof(struct wg_aip_io, a_addr)", OffAipAddr},
		{"sizeof(((struct wg_aip_io *)0)->a_af)", 1}, {"sizeof(((struct wg_aip_io *)0)->a_cidr)", 4},
		{"sizeof(((struct wg_peer_io *)0)->p_flags)", 4}, {"sizeof(((struct wg_peer_io *)0)->p_aips_count)", 8},
		{"sizeof(((struct wg_interface_io *)0)->i_peers_count)", 8},
		{"offsetof(struct wg_interface_io, i_public)", offIfacePublic},
		{"sizeof(((struct wg_interface_io *)0)->i_flags)", 1}, {"WG_INTERFACE_HAS_PUBLIC", wgIfaceHasPublic},
		{"WG_PEER_HAS_PUBLIC", WGPeerHasPublic}, {"WG_PEER_REPLACE_AIPS", WGPeerReplaceAIPs},
		{"WG_PEER_REMOVE", WGPeerRemove}, {"WG_KEY_LEN", WGKeyLen}, {"AF_INET", WGAfInet},
	}
	var src strings.Builder
	src.WriteString("#include <sys/types.h>\n#include <sys/ioctl.h>\n#include <sys/socket.h>\n#include <sys/time.h>\n" +
		"#include <net/if.h>\n#include <netinet/in.h>\n#include <net/if_wg.h>\n#include <stddef.h>\n#include <stdio.h>\n" +
		"int main(void) {\n")
	for _, it := range items {
		fmt.Fprintf(&src, "printf(\"%%zu\\n\", (size_t)(%s));\n", it.expr)
	}
	src.WriteString("printf(\"%lu\\n\", (unsigned long)SIOCSWG);\nprintf(\"%lu\\n\", (unsigned long)SIOCGWG);\nreturn 0;\n}\n")
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/l.c", []byte(src.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-o", dir+"/l", dir+"/l.c").CombinedOutput(); err != nil {
		t.Fatalf("cc: %v\n%s", err, out)
	}
	out, err := exec.Command(dir + "/l").Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Fields(string(out))
	if len(got) != len(items)+2 {
		t.Fatalf("the C program printed %d numbers, want %d", len(got), len(items)+2)
	}
	for i, it := range items {
		n, _ := strconv.ParseUint(got[i], 10, 64)
		if uintptr(n) != it.want {
			t.Errorf("%s: C says %d, Go says %d", it.expr, n, it.want)
		}
	}
	for i, want := range []uint32{SIOCSWG, SIOCGWG} {
		n, _ := strconv.ParseUint(got[len(items)+i], 10, 64)
		if uint32(n) != want {
			t.Errorf("ioctl number %d: C says %#x, Go says %#x", i, n, want)
		}
	}
}

// TestPeersOnARealWireGuardInterface: add, replace and remove a peer on a real
// wg(4) created for the test, and read each state back from the kernel -- with
// this package's SIOCGWG reader and by ifconfig(8), which is independent of
// both the writer and the reader.
// Refused before the device is touched: the interface named does not exist.
func TestDeviceRefusesAnUnsupportedRelease(t *testing.T) {
	saved := osrelease
	t.Cleanup(func() { osrelease = saved })
	for name, c := range map[string]struct {
		rel  string
		err  error
		want string
	}{
		"release": {rel: "7.8", want: "not supported"},
		"sysctl":  {err: os.ErrPermission, want: "kern.osrelease"},
	} {
		osrelease = func() (string, error) { return c.rel, c.err }
		_, perr := NewDevice("wg719").Peers()
		serr := NewDevice("wg719").SetPeers([]PeerOp{{Remove: true}})
		for _, err := range []error{perr, serr} {
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v", name, err)
			}
			// Only the release refusal is ErrRelease, not a sysctl failure.
			if got := errors.Is(err, ErrRelease); got != (c.err == nil) {
				t.Errorf("%s: errors.Is(%v, ErrRelease) = %v", name, err, got)
			}
		}
	}
	osrelease = saved
	if _, err := NewDevice("wg0\x00x").Peers(); err == nil || !strings.Contains(err.Error(), "bad interface name") {
		t.Errorf("name with a NUL: %v", err)
	}
}

func TestSetPeersRefusesTheInterfaceKey(t *testing.T) {
	requireRoot(t)
	const dev = "wg8"
	priv, _ := wgtypes.GeneratePrivateKey()
	if out, err := exec.Command("ifconfig", dev, "create", "wgkey", priv.String()).CombinedOutput(); err != nil {
		t.Fatalf("ifconfig %s create: %v\n%s", dev, err, out)
	}
	t.Cleanup(func() { exec.Command("ifconfig", dev, "destroy").Run() })
	err := NewDevice(dev).SetPeers([]PeerOp{{Public: priv.PublicKey()}})
	if err == nil || !strings.Contains(err.Error(), "own public key") {
		t.Fatalf("SetPeers = %v", err)
	}
}

func TestPeersOnARealWireGuardInterface(t *testing.T) {
	requireRoot(t)
	const dev = "wg9"
	if out, err := exec.Command("ifconfig", dev, "create").CombinedOutput(); err != nil {
		t.Fatalf("ifconfig %s create: %v\n%s", dev, err, out)
	}
	t.Cleanup(func() { exec.Command("ifconfig", dev, "destroy").Run() })

	d := NewDevice(dev)
	k1, _ := wgtypes.GeneratePrivateKey()
	k2, _ := wgtypes.GeneratePrivateKey()
	p1, p2 := k1.PublicKey(), k2.PublicKey()

	add := func(k wgtypes.Key, ip string) error {
		return d.SetPeers([]PeerOp{{Public: k, AIPs: []netip.Prefix{netip.PrefixFrom(netip.MustParseAddr(ip), 32)}}})
	}
	remove := func(k wgtypes.Key) error {
		return d.SetPeers([]PeerOp{{Public: k, Remove: true}})
	}
	if err := add(p1, "10.80.0.5"); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := add(p2, "10.80.0.6"); err != nil {
		t.Fatalf("add 2: %v", err)
	}
	has := func(k wgtypes.Key, ip string) bool {
		t.Helper()
		ps, err := d.Peers()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range ps {
			if p.PublicKey == k {
				return len(p.AllowedIPs) == 1 && p.AllowedIPs[0].String() == ip+"/32"
			}
		}
		return false
	}
	if !has(p1, "10.80.0.5") || !has(p2, "10.80.0.6") {
		ps, _ := d.Peers()
		ifc, _ := exec.Command("ifconfig", dev).CombinedOutput()
		t.Fatalf("a peer added is not on the device with its address\nPeers sees %d peer(s): %+v\nifconfig:\n%s", len(ps), ps, ifc)
	}
	if out, _ := exec.Command("ifconfig", dev).CombinedOutput(); !strings.Contains(string(out), "10.80.0.5/32") ||
		!strings.Contains(string(out), p1.String()) {
		t.Errorf("ifconfig does not show the peer:\n%s", out)
	}
	// Replace: the same key with another address leaves one address.
	if err := add(p1, "10.80.0.9"); err != nil {
		t.Fatal(err)
	}
	if !has(p1, "10.80.0.9") {
		t.Error("an added peer did not replace its address")
	}
	// Remove: p1 goes, p2 stays; removing an absent peer is not an error.
	if err := remove(p1); err != nil {
		t.Fatal(err)
	}
	if has(p1, "10.80.0.9") {
		t.Error("a removed peer is still on the device")
	}
	if !has(p2, "10.80.0.6") {
		t.Error("removing one peer removed another")
	}
	if err := remove(p1); err != nil {
		t.Errorf("removing an absent peer: %v", err)
	}
	// A device that is not there is an error, not a silent success.
	bad := NewDevice("wg98")
	if err := bad.SetPeers([]PeerOp{{Public: key(1), Remove: true}}); err == nil {
		t.Error("SIOCSWG on a missing interface succeeded")
	}
	if _, err := bad.Peers(); err == nil {
		t.Error("SIOCGWG on a missing interface succeeded")
	}
}
