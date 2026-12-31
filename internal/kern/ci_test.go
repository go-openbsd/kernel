package kern

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The C layout tests and the generators run in CI only for the releases of its
// matrices: a release added to SupportedReleases must be added there too.
func TestCIChecksEverySupportedRelease(t *testing.T) {
	b, err := os.ReadFile("../../.github/workflows/ci.yml")
	if os.IsNotExist(err) {
		t.Skip("not in a checkout") // the test binary run in an OpenBSD VM
	}
	if err != nil {
		t.Fatal(err)
	}
	matrices := regexp.MustCompile(`release: \[([^\]]*)\]`).FindAllStringSubmatch(string(b), -1)
	if len(matrices) != 2 {
		t.Fatalf("%d release matrices, want those of the openbsd and abi jobs", len(matrices))
	}
	want := "'" + strings.Join(SupportedReleases, "', '") + "'"
	for _, m := range matrices {
		if m[1] != want {
			t.Errorf("matrix [%s], SupportedReleases [%s]", m[1], want)
		}
	}
}
