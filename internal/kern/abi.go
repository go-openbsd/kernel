// Package kern is the OpenBSD kernel layer: ioctl request numbers, structure
// layouts, ifreq encoding, route(4) messages and the ways into the kernel.
//
// Everything but the system calls builds everywhere, so that it is tested and
// fuzzed on any platform. The numbers and layouts are those of 64-bit OpenBSD
// (amd64 and arm64 agree); TestLayoutAgainstC checks them against the headers
// of the release it runs on.
package kern

// Extracted from cloud-boot/guest-init internal/ifnet
// (internal/ifnet/internal/kern/abi.go).

// Structure sizes.
const (
	SizeofIfreq        = 32
	SizeofIfParent     = 32
	SizeofIfAliasReq   = 64
	SizeofIn6AliasReq  = 128
	SizeofIn6Ifreq     = 288
	SizeofRtMsghdr     = 96
	SizeofSockaddrIn   = 16
	SizeofSockaddrIn6  = 28
	offIn6AliasDst     = 44
	offIn6AliasMask    = 72
	offIn6AliasFlags   = 100
	offIn6AliasVltime  = 120
	offIn6AliasPltime  = 124
	offMsgAddrs        = 12
	offMsgFlags        = 16
	offIfMsgType       = 24
	offIfMsgMTU        = 28
	offRtMsgSeq        = 28
	offRtMsgErrno      = 32
	offRtMsgPriority   = 10
	minIfMsgLen        = 32
	minIfaMsgLen       = 24
	minRouteMsgLen     = 40
	infiniteLifetime   = 0xffffffff
	ifNameSize         = 16
	maxInterfaceMTU    = 1 << 20
	sockaddrDLDataOff  = 8
	sockaddrAlignBytes = 8
)

const (
	iocOut = 0x40000000
	iocIn  = 0x80000000
)

func iow(n, size uint) uint  { return iocIn | size<<16 | 'i'<<8 | n }
func iowr(n, size uint) uint { return iocIn | iocOut | size<<16 | 'i'<<8 | n }

// IoctlSize is the argument size a request number encodes.
func IoctlSize(req uint) int { return int(req >> 16 & 0x1fff) }

// Interface ioctl requests.
var (
	SIOCSIFFLAGS     = iow(16, SizeofIfreq)
	SIOCGIFFLAGS     = iowr(17, SizeofIfreq)
	SIOCDIFADDR      = iow(25, SizeofIfreq)
	SIOCAIFADDR      = iow(26, SizeofIfAliasReq)
	SIOCSIFLLADDR    = iow(31, SizeofIfreq)
	SIOCIFDESTROY    = iow(121, SizeofIfreq)
	SIOCIFCREATE     = iow(122, SizeofIfreq)
	SIOCSIFMTU       = iow(127, SizeofIfreq)
	SIOCSIFXFLAGS    = iow(157, SizeofIfreq)
	SIOCGIFXFLAGS    = iowr(158, SizeofIfreq)
	SIOCSVNETID      = iow(166, SizeofIfreq)
	SIOCGVNETID      = iowr(167, SizeofIfreq)
	SIOCSIFPARENT    = iow(178, SizeofIfParent)
	SIOCGIFPARENT    = iowr(179, SizeofIfParent)
	SIOCDIFADDR_IN6  = iow(25, SizeofIn6Ifreq)
	SIOCAIFADDR_IN6  = iow(26, SizeofIn6AliasReq)
	SIOCGIFAFLAG_IN6 = iowr(73, SizeofIn6Ifreq)
)

// Address families and sysctl names.
const (
	AFInet  = 2
	AFRoute = 17
	AFLink  = 18
	AFInet6 = 24

	CTLNet      = 4
	NetRTDump   = 1
	NetRTIFList = 3
)

// Interface flags, extended flags and types.
const (
	IFFUp       = 0x1
	IFFLoopback = 0x8
	IFFRunning  = 0x40

	IFXFCloned        = 0x2
	IFXFAutoconf6Temp = 0x4
	IFXFAutoconf6     = 0x20
	IFXFAutoconf4     = 0x80
)

// route(4) messages.
const (
	RTMVersion = 5
	RTMMaxSize = 2048

	RTMAdd     = 0x1
	RTMDelete  = 0x2
	RTMChange  = 0x3
	RTMGet     = 0x4
	RTMNewAddr = 0xc
	RTMDelAddr = 0xd
	RTMIfInfo  = 0xe
	RTMDesync  = 0x10

	RTAXDst     = 0
	RTAXGateway = 1
	RTAXNetmask = 2
	RTAXIfp     = 4
	RTAXIfa     = 5
	RTAXMax     = 15

	RTFUp        = 0x1
	RTFGateway   = 0x2
	RTFHost      = 0x4
	RTFStatic    = 0x800
	RTFCloned    = 0x10000
	RTFLocal     = 0x200000
	RTFBroadcast = 0x400000
	RTFConnected = 0x800000

	// RouteMsgFilter is the ROUTE_MSGFILTER socket option.
	RouteMsgFilter = 1
)
