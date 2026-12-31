package kern

import (
	"errors"
	"fmt"
)

// ErrRelease is matched, with errors.Is, by the error that refuses a release.
var ErrRelease = errors.New("not supported")

// SupportedReleases are the OpenBSD releases whose kernel structures were
// generated or compared with the release's own headers, in CI. The kernel does
// not check the layout of most of what is passed to it, so every package that
// passes a structure refuses any other release.
var SupportedReleases = []string{"7.9", "8.0"}

// CheckRelease refuses every kern.osrelease that is not in supported. The value
// is compared whole: "7.9" is accepted, "7.9.1", "7.10" and "" are not. pkg
// prefixes the error.
func CheckRelease(pkg, osrelease string, supported []string) error {
	for _, r := range supported {
		if osrelease == r {
			return nil
		}
	}
	return fmt.Errorf("%s: OpenBSD %q is %w (only %v: the kernel structures are verified per release)", pkg, osrelease, ErrRelease, supported)
}
