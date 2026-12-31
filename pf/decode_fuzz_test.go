//go:build openbsd && (amd64 || arm64)

package pf

import (
	"slices"
	"testing"
)

// FuzzDecodeRule overwrites part of a rule the encoder built, so that the fuzzer
// starts from buffers the decoder accepts. The decoder must not panic, must not
// write to the buffer, and what it accepts must be an IPv4 destination or none.
func FuzzDecodeRule(f *testing.F) {
	var bases [][]byte
	for i, s := range encoderCorpus() {
		b, err := encodeRule(s, testAnchor, 7, nil)
		if err != nil {
			f.Fatal(err)
		}
		bases = append(bases, b)
		f.Add(uint8(i), uint16(0), []byte{})
		f.Add(uint8(i), uint16(OffIocRule+mAction.Off), []byte{0xff})
		f.Add(uint8(i), uint16(OffIocRule+mDst.Off), []byte{1, 2, 3, 4})
	}
	f.Fuzz(func(t *testing.T, base uint8, off uint16, patch []byte) {
		b := slices.Clone(bases[int(base)%len(bases)])
		copy(b[int(off)%len(b):], patch)
		before := slices.Clone(b)
		d, err := decodeRule(b)
		anchorUnrestricted(b)
		if !slices.Equal(b, before) {
			t.Fatal("the buffer was written to")
		}
		if err == nil && d.Dst.IsValid() && !d.Dst.Addr().Is4() {
			t.Fatalf("destination %v", d.Dst)
		}
		if _, err := decodeRule(b[:len(b)-1]); err == nil {
			t.Fatal("a short buffer was accepted")
		}
		if anchorUnrestricted(b[:len(b)-1]) {
			t.Fatal("a short buffer is unrestricted")
		}
	})
}
