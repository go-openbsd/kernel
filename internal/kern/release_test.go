package kern

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckRelease(t *testing.T) {
	for _, r := range SupportedReleases {
		if err := CheckRelease("x", r, SupportedReleases); err != nil {
			t.Errorf("%q: %v", r, err)
		}
	}
	for _, r := range []string{"", "7.8", "7.9.1", "7.10", "7.9 ", "8.1"} {
		err := CheckRelease("x", r, SupportedReleases)
		if !errors.Is(err, ErrRelease) || !strings.HasPrefix(err.Error(), "x: OpenBSD") {
			t.Errorf("%q: %v", r, err)
		}
	}
}
