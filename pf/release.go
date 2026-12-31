package pf

// Extracted from claimward/claimward-vpn-server at
// bdfe7401297a79d83515d5bf5107227751f8dfb6 (internal/pf/release.go).

import "github.com/go-openbsd/kernel/internal/kern"

// SupportedReleases are the OpenBSD releases whose pf ioctl ABI was generated
// and diffed byte for byte by the pfabi CI lane (7.9 and 8.0 share one
// struct pf_rule layout). Any other release is refused: a different layout
// would be encoded silently wrong, and a program that mis-encodes its own
// firewall is worse than one that does not start.
var SupportedReleases = append([]string(nil), kern.SupportedReleases...)

// ErrRelease is matched, with errors.Is, by the error that refuses a release.
var ErrRelease = kern.ErrRelease

// CheckRelease refuses every kern.osrelease that is not in SupportedReleases.
// The value is compared whole: "7.9" is accepted, "7.9.1", "7.10" and "" are
// not.
func CheckRelease(osrelease string) error {
	return kern.CheckRelease("pf", osrelease, SupportedReleases)
}
