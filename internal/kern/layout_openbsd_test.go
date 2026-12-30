//go:build openbsd && (amd64 || arm64)

// The method (a C program printing what the headers say, compared with the
// constants) is adapted from internal/wg/wgwrite_openbsd_test.go of
// https://github.com/claimward/claimward-vpn-server at
// 97337ccdedc097ee5607948d15de992f098e5a7f.

package kern

// Extracted from cloud-boot/guest-init internal/ifnet
// (internal/ifnet/internal/kern/layout_openbsd_test.go).

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unsafe"
)

// TestLayoutAgainstC needs the base system compiler. Cross-compiled, run it on
// the target: GOOS=openbsd go test -c ./internal/kern
// With KERNEL_REQUIRE_OPENBSD=1 a missing compiler is a failure.
func TestLayoutAgainstC(t *testing.T) {
	if _, err := exec.LookPath("cc"); err != nil {
		if os.Getenv("KERNEL_REQUIRE_OPENBSD") == "1" {
			t.Fatal("KERNEL_REQUIRE_OPENBSD=1 but no C compiler")
		}
		t.Skip("no C compiler")
	}
	type check struct {
		c    string
		want uint64
	}
	v := func(c string, want uint) check { return check{c, uint64(want)} }
	checks := []check{
		v("sizeof(struct ifreq)", SizeofIfreq),
		v("sizeof(struct if_parent)", SizeofIfParent),
		v("sizeof(struct ifaliasreq)", SizeofIfAliasReq),
		v("sizeof(struct in6_aliasreq)", SizeofIn6AliasReq),
		v("sizeof(struct in6_ifreq)", SizeofIn6Ifreq),
		v("sizeof(struct rt_msghdr)", SizeofRtMsghdr),
		v("sizeof(struct sockaddr_in)", SizeofSockaddrIn),
		v("sizeof(struct sockaddr_in6)", SizeofSockaddrIn6),
		v("offsetof(struct in6_aliasreq, ifra_dstaddr)", offIn6AliasDst),
		v("offsetof(struct in6_aliasreq, ifra_prefixmask)", offIn6AliasMask),
		v("offsetof(struct in6_aliasreq, ifra_flags)", offIn6AliasFlags),
		v("offsetof(struct in6_aliasreq, ifra_lifetime.ia6t_vltime)", offIn6AliasVltime),
		v("offsetof(struct in6_aliasreq, ifra_lifetime.ia6t_pltime)", offIn6AliasPltime),
		v("offsetof(struct rt_msghdr, rtm_addrs)", offMsgAddrs),
		v("offsetof(struct if_msghdr, ifm_addrs)", offMsgAddrs),
		v("offsetof(struct ifa_msghdr, ifam_addrs)", offMsgAddrs),
		v("offsetof(struct rt_msghdr, rtm_flags)", offMsgFlags),
		v("offsetof(struct if_msghdr, ifm_flags)", offMsgFlags),
		v("offsetof(struct rt_msghdr, rtm_index)", 6),
		v("offsetof(struct if_msghdr, ifm_index)", 6),
		v("offsetof(struct ifa_msghdr, ifam_index)", 6),
		v("offsetof(struct rt_msghdr, rtm_tableid)", 8),
		v("offsetof(struct if_msghdr, ifm_data.ifi_type)", offIfMsgType),
		v("offsetof(struct if_msghdr, ifm_data.ifi_mtu)", offIfMsgMTU),
		v("offsetof(struct rt_msghdr, rtm_priority)", offRtMsgPriority),
		v("offsetof(struct rt_msghdr, rtm_seq)", offRtMsgSeq),
		v("offsetof(struct rt_msghdr, rtm_errno)", offRtMsgErrno),
		v("offsetof(struct sockaddr_dl, sdl_data)", sockaddrDLDataOff),
		v("offsetof(struct sockaddr_dl, sdl_index)", 2),
		v("offsetof(struct sockaddr_dl, sdl_nlen)", 5),
		v("offsetof(struct sockaddr_dl, sdl_alen)", 6),
		v("offsetof(struct sockaddr_in, sin_addr)", 4),
		v("offsetof(struct sockaddr_in6, sin6_addr)", 8),
		v("IFNAMSIZ", ifNameSize),
		v("ND6_INFINITE_LIFETIME", infiniteLifetime),
		v("AF_INET", AFInet), v("AF_ROUTE", AFRoute), v("AF_LINK", AFLink), v("AF_INET6", AFInet6),
		v("CTL_NET", CTLNet), v("NET_RT_DUMP", NetRTDump), v("NET_RT_IFLIST", NetRTIFList),
		v("SIOCSIFFLAGS", SIOCSIFFLAGS), v("SIOCGIFFLAGS", SIOCGIFFLAGS),
		v("SIOCDIFADDR", SIOCDIFADDR), v("SIOCAIFADDR", SIOCAIFADDR),
		v("SIOCSIFLLADDR", SIOCSIFLLADDR), v("SIOCIFDESTROY", SIOCIFDESTROY),
		v("SIOCIFCREATE", SIOCIFCREATE), v("SIOCSIFMTU", SIOCSIFMTU),
		v("SIOCSIFXFLAGS", SIOCSIFXFLAGS), v("SIOCGIFXFLAGS", SIOCGIFXFLAGS),
		v("SIOCSVNETID", SIOCSVNETID), v("SIOCGVNETID", SIOCGVNETID),
		v("SIOCSIFPARENT", SIOCSIFPARENT), v("SIOCGIFPARENT", SIOCGIFPARENT),
		v("SIOCDIFADDR_IN6", SIOCDIFADDR_IN6), v("SIOCAIFADDR_IN6", SIOCAIFADDR_IN6),
		v("SIOCGIFAFLAG_IN6", SIOCGIFAFLAG_IN6),
		v("SIOCIFGCLONERS", SIOCIFGCLONERS),
		v("sizeof(struct if_clonereq)", SizeofIfCloneReq),
		v("sizeof(struct if_clonereq)", uint(unsafe.Sizeof(IfCloneReq{}))),
		v("offsetof(struct if_clonereq, ifcr_total)", uint(unsafe.Offsetof(IfCloneReq{}.Total))),
		v("offsetof(struct if_clonereq, ifcr_count)", uint(unsafe.Offsetof(IfCloneReq{}.Count))),
		v("offsetof(struct if_clonereq, ifcr_buffer)", uint(unsafe.Offsetof(IfCloneReq{}.Buffer))),
		v("IFF_UP", IFFUp), v("IFF_LOOPBACK", IFFLoopback), v("IFF_RUNNING", IFFRunning),
		v("IFXF_CLONED", IFXFCloned), v("IFXF_AUTOCONF6TEMP", IFXFAutoconf6Temp),
		v("IFXF_AUTOCONF6", IFXFAutoconf6), v("IFXF_AUTOCONF4", IFXFAutoconf4),
		v("RTM_VERSION", RTMVersion), v("RTM_ADD", RTMAdd), v("RTM_DELETE", RTMDelete),
		v("RTM_CHANGE", RTMChange), v("RTM_GET", RTMGet), v("RTM_NEWADDR", RTMNewAddr),
		v("RTM_DELADDR", RTMDelAddr), v("RTM_IFINFO", RTMIfInfo), v("RTM_DESYNC", RTMDesync),
		v("RTAX_DST", RTAXDst), v("RTAX_GATEWAY", RTAXGateway), v("RTAX_NETMASK", RTAXNetmask),
		v("RTAX_IFP", RTAXIfp), v("RTAX_IFA", RTAXIfa), v("RTAX_MAX", RTAXMax),
		v("RTF_UP", RTFUp), v("RTF_GATEWAY", RTFGateway), v("RTF_HOST", RTFHost),
		v("RTF_STATIC", RTFStatic), v("RTF_CLONED", RTFCloned), v("RTF_LOCAL", RTFLocal),
		v("RTF_BROADCAST", RTFBroadcast), v("RTF_CONNECTED", RTFConnected),
		v("ROUTE_MSGFILTER", RouteMsgFilter),
	}
	var src strings.Builder
	src.WriteString(`#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/sockio.h>
#include <sys/sysctl.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/in_var.h>
#include <netinet6/in6_var.h>
#include <netinet6/nd6.h>
#include <stddef.h>
#include <stdio.h>
int main(void) {
`)
	for _, c := range checks {
		fmt.Fprintf(&src, "\tprintf(\"%%llu\\n\", (unsigned long long)(%s));\n", c.c)
	}
	src.WriteString("\treturn 0;\n}\n")
	dir := t.TempDir()
	c, bin := filepath.Join(dir, "l.c"), filepath.Join(dir, "l")
	if err := os.WriteFile(c, []byte(src.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cc", "-o", bin, c).CombinedOutput(); err != nil {
		t.Fatalf("cc: %v\n%s", err, out)
	}
	out, err := exec.Command(bin).Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Fields(string(out))
	if len(got) != len(checks) {
		t.Fatalf("%d values for %d checks", len(got), len(checks))
	}
	for i, c := range checks {
		n, err := strconv.ParseUint(got[i], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if n != c.want {
			t.Errorf("%s = %d in C, %d here", c.c, n, c.want)
		}
	}
}
