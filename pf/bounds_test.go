package pf

import "testing"

// A rule with nothing else that needs a family: only the family check can
// refuse it.
func TestValidateRefusesAnUnknownFamilyAlone(t *testing.T) {
	s := Spec{Action: Block, Quick: true, Iface: "wg0", AF: 5}
	if err := (Plan{Rules: []Spec{s}}).Validate(); err == nil {
		t.Error("address family 5 accepted")
	}
}
