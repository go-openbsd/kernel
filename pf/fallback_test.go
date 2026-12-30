package pf

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestPlanIfaces(t *testing.T) {
	p := Plan{Rules: []Spec{{Iface: "wg1"}, {Iface: "wg0"}, {Iface: "wg1"}}}
	if got := p.ifaces(); !slices.Equal(got, []string{"wg1", "wg0"}) {
		t.Errorf("ifaces = %v", got)
	}
}

func TestFallBackDeniesEveryInterfaceAndReportsItsOwnFailure(t *testing.T) {
	cause := errors.New("read-back differs")
	var loaded Plan
	err := fallBack(cause, []string{"wg0", "wg1"}, func(p Plan) error { loaded = p; return nil })
	if err != cause {
		t.Errorf("fallback loaded: err = %v", err)
	}
	want := []Spec{{Action: Block, Quick: true, Iface: "wg0"}, {Action: Block, Quick: true, Iface: "wg1"}}
	if !slices.Equal(loaded.Rules, want) || len(loaded.Tables) != 0 {
		t.Errorf("fallback plan %+v", loaded)
	}
	if err := loaded.Validate(); err != nil {
		t.Errorf("fallback plan is invalid: %v", err)
	}

	lost := errors.New("load refused")
	err = fallBack(cause, []string{"wg0"}, func(Plan) error { return lost })
	if !errors.Is(err, cause) || !errors.Is(err, lost) || !strings.Contains(err.Error(), "fallback failed") {
		t.Errorf("load failure: err = %v", err)
	}

	err = fallBack(cause, []string{"not an interface"}, func(Plan) error {
		t.Error("an unbuilt plan was loaded")
		return nil
	})
	if !errors.Is(err, cause) || !strings.Contains(err.Error(), "fallback failed") {
		t.Errorf("build failure: err = %v", err)
	}
}
