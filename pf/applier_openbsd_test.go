//go:build openbsd && (amd64 || arm64)

package pf

// Extracted from claimward/claimward-vpn-server at
// bdfe7401297a79d83515d5bf5107227751f8dfb6 (internal/pf/applier_openbsd_test.go).

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The tests below run in the CI's OpenBSD VM, as root, against the real pf
// (KERNEL_REQUIRE_OPENBSD=1). pfctl is used here ONLY as an observer and to set the
// administrator's pf.conf; the code under test never runs it.

func pfctl(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("pfctl", args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("pfctl %v: %v\n%s", args, err, out.String())
	}
	return out.String()
}

// flushAnchor empties an anchor; pfctl fails on one that does not exist yet,
// which is the state to reach, so the error is ignored.
func flushAnchor(name string) {
	_ = exec.Command("pfctl", "-a", name, "-F", "all").Run()
}

// pfHost is a root session with pf on, or a skip; main is the main ruleset it
// leaves in force, and the original is restored at the end.
func pfHost(t *testing.T) {
	t.Helper()
	_, err := exec.LookPath("pfctl")
	requireVM(t, "no pfctl in PATH", err == nil)
	requireVM(t, "not root", os.Geteuid() == 0)
	if _, err := os.Stat(devPF); err != nil {
		requireVM(t, devPF+" is absent", false)
	}
	_ = exec.Command("pfctl", "-e").Run() // "already enabled" is an error we do not care about
	if out, err := exec.Command("pfctl", "-si").CombinedOutput(); err != nil || !strings.Contains(string(out), "Status: Enabled") {
		t.Fatalf("pf is not enabled: %v\n%s", err, out)
	}
}

func setMain(t *testing.T, conf string) {
	t.Helper()
	pfctl(t, conf, "-f", "-")
	t.Cleanup(func() {
		pfctl(t, "anchor \"kerneltest\"\npass\n", "-f", "-")
		flushAnchor(testAnchor)
	})
}

func ensureIface(t *testing.T, name string) {
	t.Helper()
	if exec.Command("ifconfig", name).Run() == nil {
		return
	}
	if out, err := exec.Command("ifconfig", name, "create").CombinedOutput(); err != nil {
		requireVM(t, "cannot create "+name+": "+string(out), false)
	}
	t.Cleanup(func() { _ = exec.Command("ifconfig", name, "destroy").Run() })
}

func TestApplyLoadsAndReadsBack(t *testing.T) {
	pfHost(t)
	ensureIface(t, "wg0")
	setMain(t, "anchor \"kerneltest\"\npass\n")

	a := NewApplier(testAnchor)
	if err := a.Apply(sample(1390)); err != nil {
		t.Fatal(err)
	}
	rules := pfctl(t, "", "-a", testAnchor, "-sr")
	for _, want := range []string{
		"block drop in quick on wg0 all",
		"max-mss 1350",
		"max-mss 1330",
		"pass in quick on wg0 inet proto tcp from <t0_src_g",
		"to 192.168.1.0/24 port = 443 flags S/SA",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("pfctl -sr lacks %q:\n%s", want, rules)
		}
	}
	tables := pfctl(t, "", "-a", testAnchor, "-sT")
	if !strings.Contains(tables, "t0_src_g") || !strings.Contains(tables, "t1_src_g") {
		t.Errorf("pfctl -sT:\n%s", tables)
	}
}

func TestApplyReplacesThePreviousLoad(t *testing.T) {
	pfHost(t)
	ensureIface(t, "wg0")
	setMain(t, "anchor \"kerneltest\"\npass\n")

	a := NewApplier(testAnchor)
	if err := a.Apply(sample(1390)); err != nil {
		t.Fatal(err)
	}
	first := pfctl(t, "", "-a", testAnchor, "-sT")
	if err := a.Apply(func(gen uint32) (Plan, error) {
		// One table no rule names, and the deny rule.
		return Plan{
			Tables: []Table{{Name: fmt.Sprintf("t0_src_g%08x", gen), Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.9")}}},
			Rules:  []Spec{{Action: Block, Quick: true, Iface: "wg0"}},
		}, nil
	}); err != nil {
		t.Fatal(err)
	}
	// The second ruleset names no table: pf keeps none, and says so by exit
	// status or an empty list.
	secondOut, _ := exec.Command("pfctl", "-a", testAnchor, "-sT").CombinedOutput()
	second := string(secondOut)
	if first == second {
		t.Fatalf("the table generation did not change:\n%s", second)
	}
	if strings.Contains(second, "t1_src_g") {
		t.Errorf("a table of the first load survived:\n%s", second)
	}
	rulesOut, _ := exec.Command("pfctl", "-a", testAnchor, "-sr").CombinedOutput()
	rules := string(rulesOut)
	if strings.Contains(rules, "192.168.1.0/24") {
		t.Errorf("a rule of the first load survived:\n%s", rules)
	}
}

func TestApplyRefusesWhenTheMainRulesetDoesNotCallTheAnchor(t *testing.T) {
	pfHost(t)
	ensureIface(t, "wg0")
	flushAnchor(testAnchor)
	for name, conf := range map[string]string{
		"absent":     "pass\n",
		"other name": "anchor \"other\"\npass\n",
		"restricted": "anchor \"kerneltest\" proto tcp\npass\n",
		"to a host":  "anchor \"kerneltest\" to 192.0.2.1\npass\n",
		"inbound":    "anchor \"kerneltest\" in\npass\n",
		// Restrictions decodeRule does not model.
		"all but wg0": "anchor \"kerneltest\" on ! wg0\npass\n",
		"rdomain":     "anchor \"kerneltest\" on rdomain 0\npass\n",
		"rtable":      "anchor \"kerneltest\" rtable 0\npass\n",
		"received on": "anchor \"kerneltest\" received-on lo0\npass\n",
		"tagged":      "anchor \"kerneltest\" tagged FOO\npass\n",
		"probability": "anchor \"kerneltest\" probability 50%\npass\n",
		"user":        "anchor \"kerneltest\" proto tcp user root\npass\n",
		"tos":         "anchor \"kerneltest\" tos 0x10\npass\n",
		"prio":        "anchor \"kerneltest\" prio 3\npass\n",
	} {
		t.Run(name, func(t *testing.T) {
			setMain(t, conf)
			err := NewApplier(testAnchor).Apply(sample(0))
			if err == nil || !strings.Contains(err.Error(), "anchor") {
				t.Fatalf("Apply = %v", err)
			}
			// An anchor never created is the expected state after a refusal: pfctl
			// then says "Anchor does not exist" (and exits 0).
			out, _ := exec.Command("pfctl", "-a", testAnchor, "-sr").CombinedOutput()
			if rules := strings.TrimSpace(string(out)); rules != "" && !strings.Contains(rules, "Anchor does not exist") {
				t.Errorf("a refused Apply loaded rules:\n%s", rules)
			}
		})
	}
}

func TestApplyRefusesSetSkipOnTheInterface(t *testing.T) {
	pfHost(t)
	ensureIface(t, "wg0")
	flushAnchor(testAnchor)
	for name, conf := range map[string]string{
		"interface": "set skip on wg0\nanchor \"kerneltest\"\npass\n",
		"group":     "set skip on wg\nanchor \"kerneltest\"\npass\n",
	} {
		t.Run(name, func(t *testing.T) {
			setMain(t, conf)
			err := NewApplier(testAnchor).Apply(sample(0))
			if err == nil || !strings.Contains(err.Error(), "set skip") {
				t.Fatalf("Apply = %v", err)
			}
		})
	}
}

// A label, `quick` and the counters of a rule that has been evaluated restrict
// nothing: such an anchor call is accepted.
func TestApplyAcceptsAHarmlessAnchorCall(t *testing.T) {
	pfHost(t)
	ensureIface(t, "wg0")
	flushAnchor(testAnchor)
	for name, conf := range map[string]string{
		"label": "anchor \"kerneltest\" label \"x\"\npass\n",
		"quick": "anchor \"kerneltest\" quick\npass\n",
		"on":    "anchor \"kerneltest\" on wg0\npass\n",
	} {
		t.Run(name, func(t *testing.T) {
			setMain(t, conf)
			_ = exec.Command("ping", "-c", "1", "-w", "1", "127.0.0.1").Run()
			if err := NewApplier(testAnchor).Apply(sample(0)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// twoIfaces is a plan whose rules are on wg0 and on wg1.
func twoIfaces(uint32) (Plan, error) {
	return Plan{Rules: []Spec{
		{Action: Block, Quick: true, Iface: "wg0"},
		{Action: Block, Quick: true, Iface: "wg1"},
	}}, nil
}

func TestApplyChecksEveryInterfaceOfThePlan(t *testing.T) {
	pfHost(t)
	ensureIface(t, "wg0")
	ensureIface(t, "wg1")
	flushAnchor(testAnchor)
	for name, c := range map[string]struct{ conf, want string }{
		"anchor on the first only": {"anchor \"kerneltest\" on wg0\npass\n", "anchor"},
		"second skipped":           {"set skip on wg1\nanchor \"kerneltest\"\npass\n", "set skip on` applies to wg1"},
	} {
		t.Run(name, func(t *testing.T) {
			setMain(t, c.conf)
			err := NewApplier(testAnchor).Apply(twoIfaces)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Apply = %v", err)
			}
		})
	}
	t.Run("one anchor call each", func(t *testing.T) {
		setMain(t, "anchor \"kerneltest\" on wg0\nanchor \"kerneltest\" on wg1\npass\n")
		if err := NewApplier(testAnchor).Apply(twoIfaces); err != nil {
			t.Fatal(err)
		}
	})
}

// A ruleset larger than maxReadRules is refused before it is read.
func TestReadRulesRefusesAHugeRuleset(t *testing.T) {
	pfHost(t)
	t.Cleanup(func() { flushAnchor(testAnchor) })
	var conf strings.Builder
	for i := 1; i <= maxReadRules+1; i++ {
		fmt.Fprintf(&conf, "pass in quick on lo0 inet proto tcp to port %d\n", i)
	}
	pfctl(t, conf.String(), "-o", "none", "-a", testAnchor, "-f", "-")
	fd, err := NewApplier(testAnchor).open()
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if rules, err := readRules(fd, testAnchor); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("readRules = %d rules, %v", len(rules), err)
	}
}

func TestApplyRefusesAnUnsupportedRelease(t *testing.T) {
	a := &Applier{
		anchor: testAnchor,
		sysctl: func(string) (string, error) { return "7.8", nil },
		open: func() (int, error) {
			t.Fatal("/dev/pf was opened on an unsupported release")
			return -1, nil
		},
	}
	if err := a.Apply(sample(0)); err == nil || !strings.Contains(err.Error(), "7.8") {
		t.Fatalf("Apply = %v", err)
	}
}

func TestApplyRefusesWhenSysctlFails(t *testing.T) {
	boom := errors.New("boom")
	a := &Applier{anchor: testAnchor, sysctl: func(string) (string, error) { return "", boom }}
	if err := a.Apply(sample(0)); !errors.Is(err, boom) {
		t.Fatalf("Apply = %v", err)
	}
}

// An anchor name that is not one plain name is refused before the host is
// looked at: the empty one would replace the main ruleset.
func TestApplyRefusesABadAnchorName(t *testing.T) {
	for _, name := range []string{"", "a/b", "a b", strings.Repeat("a", 64)} {
		a := &Applier{
			anchor: name,
			sysctl: func(string) (string, error) {
				t.Fatalf("anchor %q: the host was asked for its release", name)
				return "", nil
			},
		}
		if err := a.Apply(sample(0)); err == nil || !strings.Contains(err.Error(), "anchor") {
			t.Errorf("anchor %q: Apply = %v", name, err)
		}
	}
}

// The comparison between what was loaded and what the kernel reports must
// notice every field of a rule.
func TestCheckRuleNoticesEachField(t *testing.T) {
	base := Spec{Action: Pass, Quick: true, Iface: "wg0", AF: 4, Proto: protoTCP, SrcTable: "t", Dst: netip.MustParsePrefix("10.0.0.0/8"), PortLo: 1, PortHi: 2, SynOnly: true}
	good := decodedRule{Spec: base, Direction: PF_IN, KeepState: PF_STATE_NORMAL}
	if err := checkRule(good, base); err != nil {
		t.Fatalf("an exact match was refused: %v", err)
	}
	mut := map[string]func(*decodedRule){
		"action":      func(d *decodedRule) { d.Action = Block },
		"quick":       func(d *decodedRule) { d.Quick = false },
		"iface":       func(d *decodedRule) { d.Iface = "wg1" },
		"af":          func(d *decodedRule) { d.AF = 0 },
		"proto":       func(d *decodedRule) { d.Proto = protoUDP },
		"table":       func(d *decodedRule) { d.SrcTable = "u" },
		"dst":         func(d *decodedRule) { d.Dst = netip.MustParsePrefix("10.0.0.0/9") },
		"port lo":     func(d *decodedRule) { d.PortLo = 2 },
		"port hi":     func(d *decodedRule) { d.PortHi = 3 },
		"syn":         func(d *decodedRule) { d.SynOnly = false },
		"direction":   func(d *decodedRule) { d.Direction = 0 },
		"keep state":  func(d *decodedRule) { d.KeepState = 0 },
		"anchor call": func(d *decodedRule) { d.AnchorCall = "x" },
		"scrub":       func(d *decodedRule) { d.ScrubFlags = PFSTATE_SCRUB_TCP },
		"mss":         func(d *decodedRule) { d.MaxMSS = 1200 },
	}
	for name, f := range mut {
		d := good
		f(&d)
		if checkRule(d, base) == nil {
			t.Errorf("a rule that differs in %s was accepted", name)
		}
	}
	any := Spec{Action: Pass, Quick: true, Iface: "wg0", AF: 4, Dst: netip.MustParsePrefix("0.0.0.0/0")}
	if err := checkRule(decodedRule{Spec: Spec{Action: Pass, Quick: true, Iface: "wg0", AF: 4}, Direction: PF_IN, KeepState: PF_STATE_NORMAL}, any); err != nil {
		t.Errorf("0.0.0.0/0 against the kernel's any: %v", err)
	}
	mss := Spec{Action: Match, Iface: "wg0", AF: 4, Proto: protoTCP, MaxMSS: 1300}
	if err := checkRule(decodedRule{Spec: mss, Direction: PF_IN, ScrubFlags: PFSTATE_SCRUB_TCP}, mss); err == nil {
		t.Error("a max-mss rule carrying scrub flags was accepted")
	}
	if err := checkRule(decodedRule{Spec: mss, Direction: PF_IN}, mss); err != nil {
		t.Errorf("a correct max-mss rule: %v", err)
	}
}

func TestCheckTable(t *testing.T) {
	a1, a2 := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	e1, _ := addrOf(a1)
	e2, _ := addrOf(a2)
	tab := Table{Name: "t", Addrs: []netip.Addr{a2, a1}}
	if err := checkTable([]PfrAddr{e1, e2}, tab); err != nil {
		t.Fatalf("same set, other order: %v", err)
	}
	if checkTable([]PfrAddr{e1}, tab) == nil {
		t.Error("a missing address was accepted")
	}
	if checkTable([]PfrAddr{e1, e1}, tab) == nil {
		t.Error("a duplicated address was accepted")
	}
	bad := e2
	bad.Net = 24
	if checkTable([]PfrAddr{e1, bad}, tab) == nil {
		t.Error("a /24 entry was accepted")
	}
	bad = e2
	bad.Not = 1
	if checkTable([]PfrAddr{e1, bad}, tab) == nil {
		t.Error("a negated entry was accepted")
	}
}
