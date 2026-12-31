//go:build openbsd && (amd64 || arm64)

package ifnet

import (
	"errors"
	"strings"
	"testing"
)

func TestOpenRefusesAnUnsupportedRelease(t *testing.T) {
	saved := osrelease
	defer func() { osrelease = saved }()

	osrelease = func() (string, error) { return "7.8", nil }
	if c, err := Open(); !errors.Is(err, ErrRelease) || errors.Is(err, ErrUnsupported) || c != nil || !strings.Contains(err.Error(), "7.8") {
		t.Errorf("7.8: %v %v", c, err)
	}
	boom := errors.New("boom")
	osrelease = func() (string, error) { return "", boom }
	if _, err := Open(); !errors.Is(err, boom) || errors.Is(err, ErrRelease) {
		t.Errorf("sysctl failing: %v", err)
	}
	osrelease = saved
	if _, err := Open(); err != nil {
		t.Errorf("this host: %v", err)
	}
}
