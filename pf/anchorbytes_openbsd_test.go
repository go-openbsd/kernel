//go:build openbsd && (amd64 || arm64)

package pf

import (
	"encoding/binary"
	"testing"
)

// Each restriction anchorUnrestricted refuses, set alone on an otherwise
// unrestricted rule. pf.conf cannot express all of them on an anchor rule.
func TestAnchorUnrestrictedRefusesEachRestriction(t *testing.T) {
	plain := make([]byte, SizeofPfiocRule)
	binary.NativeEndian.PutUint32(rd(plain, mRtableid), ^uint32(0))
	binary.NativeEndian.PutUint32(rd(plain, mOnrdomain), ^uint32(0))
	for _, m := range []member{mNatAddrType, mRdrAddrType, mRouteAddrType} {
		rd(plain, m)[0] = PF_ADDR_NONE
	}
	if !anchorUnrestricted(plain) {
		t.Fatal("the unrestricted rule is refused")
	}
	for name, m := range map[string]member{
		"rtableid": mRtableid, "onrdomain": mOnrdomain,
		"nat-to": mNatAddrType, "rdr-to": mRdrAddrType, "route-to": mRouteAddrType,
	} {
		b := append([]byte(nil), plain...)
		clear(rd(b, m))
		if m == mNatAddrType || m == mRdrAddrType || m == mRouteAddrType {
			rd(b, m)[0] = PF_ADDR_NONE + 1
		}
		if anchorUnrestricted(b) {
			t.Errorf("%s: accepted", name)
		}
	}
	free := make([]bool, SizeofPfRule)
	for _, m := range append([]member{mRtableid, mOnrdomain, mNatAddrType, mRdrAddrType, mRouteAddrType}, anchorFreeMembers...) {
		for i := m.Off; i < m.Off+m.Size; i++ {
			free[i] = true
		}
	}
	accepted := 0
	for i := range free {
		if free[i] {
			continue
		}
		b := append([]byte(nil), plain...)
		b[OffIocRule+i] = 1
		if anchorUnrestricted(b) {
			accepted++
		}
	}
	if accepted != 0 {
		t.Errorf("%d unlisted bytes of pf_rule can be set without a refusal", accepted)
	}
}
