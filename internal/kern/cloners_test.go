package kern

import (
	"errors"
	"slices"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

// cloneSys answers SIOCIFGCLONERS as if_clone_list of sys/net/if.c does.
type cloneSys struct {
	Sys
	names []string
	// raw, when set, is copied out instead of names.
	raw []byte
	// totals are what successive calls report; the last one stays.
	totals []int32
	calls  int
	// failAt is the call, counted from 1, that fails.
	failAt int
}

func (f *cloneSys) IfClone(r *IfCloneReq) error {
	f.calls++
	if f.calls == f.failAt {
		return syscall.EPERM
	}
	total := int32(len(f.names))
	if len(f.totals) > 0 {
		total = f.totals[min(f.calls, len(f.totals))-1]
	}
	r.Total = total
	if r.Buffer == nil {
		return nil
	}
	if r.Count < 0 {
		return syscall.EINVAL
	}
	dst := unsafe.Slice(r.Buffer, int(r.Count)*ifNameSize)
	if f.raw != nil {
		copy(dst, f.raw)
		return nil
	}
	for i, n := range f.names[:min(len(f.names), int(r.Count))] {
		slot := dst[i*ifNameSize:][:ifNameSize]
		clear(slot)
		copy(slot[:ifNameSize-1], n)
	}
	return nil
}

func TestClonerNames(t *testing.T) {
	names := []string{"lo", "vlan", "abcdefghijklmno"}
	got, err := ClonerNames(&cloneSys{names: names})
	if err != nil || !slices.Equal(got, names) {
		t.Fatal(got, err)
	}
	// It grew between the two calls, once.
	f := &cloneSys{names: names, totals: []int32{2, 3}}
	if got, err := ClonerNames(f); err != nil || !slices.Equal(got, names) || f.calls != 4 {
		t.Error("grown once:", got, err, f.calls)
	}
	// It shrank: only what the kernel wrote is read.
	if got, err := ClonerNames(&cloneSys{names: names[:2], totals: []int32{3, 2}}); err != nil || !slices.Equal(got, names[:2]) {
		t.Error("shrunk:", got, err)
	}
	for what, f := range map[string]*cloneSys{
		"none":           {},
		"negative":       {totals: []int32{-1}},
		"too many":       {totals: []int32{maxCloners + 1}},
		"gone":           {names: names, totals: []int32{3, 0}},
		"empty name":     {names: []string{"lo", ""}},
		"no terminator":  {names: names[:1], raw: []byte(strings.Repeat("a", ifNameSize))},
		"always growing": {names: names, totals: []int32{1, 2, 2, 3, 3, 4, 4, 5, 5, 6}},
	} {
		if got, err := ClonerNames(f); err == nil || got != nil {
			t.Error(what, got, err)
		}
	}
	for _, at := range []int{1, 2} {
		if _, err := ClonerNames(&cloneSys{names: names, failAt: at}); !errors.Is(err, syscall.EPERM) {
			t.Error("call", at, err)
		}
	}
}

// Whatever the kernel leaves in the buffer and as a count, the names that come
// out fit their slots.
func FuzzClonerNames(f *testing.F) {
	f.Add([]byte("lo\x00"), int32(1))
	f.Add([]byte(strings.Repeat("a", 2*ifNameSize)), int32(2))
	f.Fuzz(func(t *testing.T, raw []byte, total int32) {
		names, err := ClonerNames(&cloneSys{raw: append([]byte{}, raw...), totals: []int32{total}})
		if err != nil {
			return
		}
		if len(names) != int(total) || len(names) > maxCloners {
			t.Fatal(len(names), total)
		}
		for _, n := range names {
			if n == "" || len(n) >= ifNameSize {
				t.Fatalf("name %q", n)
			}
		}
	})
}

func TestCloned(t *testing.T) {
	cloners := []string{"lo", "vlan", "vether", "tun"}
	for name, want := range map[string]bool{
		"lo0": true, "vlan719": true, "vether0": true, "tun10": true,
		"vio0": false, "em0": false, "vlanx0": false, "vla0": false, "xlo0": false,
		"l0": false, "vlan": false, "0": false, "": false, "vlan01": false,
		"vlan0a": false, "vlan1.2": false,
	} {
		if got := Cloned(name, cloners); got != want {
			t.Errorf("Cloned(%q) = %v", name, got)
		}
	}
}
