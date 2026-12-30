# kernel

Pure-Go access to OpenBSD kernel interfaces (ioctl, route socket),
CGO_ENABLED=0: network interfaces, addresses, routes, pf and WireGuard.
No external command is run by the library code.

## Packages

### `pf`

Loads tables and rules into one anchor of [pf(4)](https://man.openbsd.org/pf.4)
through `/dev/pf`, in one transaction, and reads them back.

```go
a := pf.NewApplier("myprogram")
err := a.Apply(func(gen uint32) (pf.Plan, error) {
	// gen differs on every load: put it in table names.
	return pf.BlockAll("wg0")
})
```

- A `Plan` expresses only what the package can encode: quick `pass` and `block`
  rules, non-quick TCP `max-mss` rules, IPv4 host tables. `Plan.Validate`
  checks every value before any ioctl, and refuses two tables of one name and
  a table address that is not IPv4, is `0.0.0.0` or appears twice. A plan
  refused there leaves the rules loaded before in force.
- `Apply` refuses a release other than those in `SupportedReleases`. It refuses
  unless, for every interface of the plan, the main ruleset calls the anchor
  and `set skip` is not on it; the deny-all it loads after a failure covers
  every one of those interfaces, and a failure to load it is part of the error.
- The anchor call must restrict nothing but the direction, the address family
  and the interface: any other criterion (`on !`, `rdomain`, `tagged`,
  `probability`, `user`, ...) is refused. Rules placed before the call, such as
  a `pass quick`, are not examined. The package does not edit `pf.conf`: the
  administrator adds `anchor "myprogram"` there.
- The anchor name has no path: nested anchors are not supported. The main
  ruleset is never replaced.

### `wg`

Reads and changes the peers of an existing
[wg(4)](https://man.openbsd.org/wg.4) interface through `SIOCGWG` and `SIOCSWG`.

```go
d := wg.NewDevice("wg0")
peers, err := d.Peers()
err = d.SetPeers([]wg.PeerOp{{
	Public: key,
	AIPs:   []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
}})
```

One call carries at most `MaxPeerOps` peers of `MaxPeerAIPs` IPv4 addresses
each.

It does not create the interface, nor set its key, port or addresses.

`SetPeers` is **not atomic**: the kernel applies the operations in order and
does not undo them. After an error the earlier ones are in force and the one
that failed may have lost its previous addresses; read `Peers` to know the
state. The interface's own public key is refused, because the kernel would
skip it and report success. Buffers that receive the private key and the
pre-shared keys are zeroed after use. Both methods refuse a release other than
the supported ones.

### `ifnet`

Lists interfaces and IPv4/IPv6 addresses, adds and removes addresses and
routes, sets the MTU, link state and autoconfiguration, creates vlan
interfaces and reports route socket events, through ioctl, sysctl and the
route socket.

```go
c, err := ifnet.Open()
ifs, err := c.Interfaces()
err = c.AddAddress("vether0", netip.MustParsePrefix("192.0.2.1/24"))
```

Changes need root. On other systems `Open` returns `ErrUnsupported`. On
OpenBSD it fails on a release other than the supported ones: an ioctl number
carries only the size of its argument, so a changed layout can go unnoticed.
`errors.Is(err, ifnet.ErrRelease)` recognises that refusal; `pf.ErrRelease` and
`wg.ErrRelease` are the same value.

The kernel does not report `IFXF_CLONED` to programs, so `Interface.Pseudo`
recognises a pseudo-interface by its name: a cloner the kernel lists
(`ifconfig -C`) followed by a unit number. `Interfaces` fails when that list
cannot be read.

`pf` and `wg` need root for their kernel calls. On other systems only their
portable parts are built (plan description and validation in `pf`, peer types
in `wg`); `Applier` and `Device` do not exist there.

## Supported versions

The `pf` and `wg` structures are generated from each release's own
`<net/pfvar.h>` and `<net/if_wg.h>` (see `pf/abigen` and `wg/abigen`). The
`ifnet` ones are written by hand in `internal/kern`, and a test compares their
sizes, offsets and request numbers with what the C compiler says.

The releases are 7.9 and 8.0. The check reads `kern.osrelease`, which a
-current system shares with a release: -current is not supported and is not
detected.

| Target | Status |
| --- | --- |
| OpenBSD 7.9 arm64 | tests run as root in a VM; generated files identical to the committed ones |
| OpenBSD 7.9 and 8.0, amd64 | cross-build and vet checked; tests declared in CI, not yet run |
| OpenBSD 8.0 arm64 | cross-build and vet checked; tests declared in CI, not yet run |

## Tests

On OpenBSD, as root, with `KERNEL_REQUIRE_OPENBSD=1` so that a skipped test
is a failure. The `pf` tests replace the main ruleset and create interfaces:
run them on a disposable machine only. They use `pfctl` as an observer.

The `ifnet` live tests change only `lo0` reads and two interfaces they create
and destroy, `vether719` and `vlan719`, with documentation addresses; they
refuse to run if either already exists. The `internal/kern` layout test needs
the base system's `cc`.

Not tested: `ifnet` on amd64 or 8.0, DHCP and SLAAC autoconfiguration against
a real server, and hardware interfaces.

## Origin

`pf` and `wg` were extracted from
[claimward/claimward-vpn-server](https://github.com/claimward/claimward-vpn-server).

## License

BSD-3-Clause, see [LICENSE](LICENSE).
