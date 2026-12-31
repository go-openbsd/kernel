package wg

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// Every buffer handed to the kernel is zero once readGet returns, whatever the
// path: the kernel writes private and preshared keys into it.
func TestReadGetZeroesEveryBuffer(t *testing.T) {
	l := layout64
	first := l.IfaceSize + 16*l.PeerSize
	lost := errors.New("lost")
	for name, c := range map[string]struct {
		need []int // what each call answers
		err  error // from the last call
		use  error
		want string
	}{
		"fits":      {need: []int{l.IfaceSize}},
		"use fails": {need: []int{l.IfaceSize}, use: lost, want: "lost"},
		"grows":     {need: []int{first + 1, first + 1}},
		"ioctl":     {need: []int{first + 1, 0}, err: lost, want: "lost"},
		"too much":  {need: []int{maxReadBytes + 1}, want: "asks for"},
		"too short": {need: []int{1}, want: "asks for"},
		"changing":  {need: []int{first + 1, first + 2, first + 3, first + 4}, want: "kept changing"},
	} {
		t.Run(name, func(t *testing.T) {
			var bufs [][]byte
			err := readGet(l, "wg0", func(b []byte) (int, error) {
				for i := range b {
					b[i] = 0xaa
				}
				bufs = append(bufs, b)
				if len(bufs) == len(c.need) && c.err != nil {
					return 0, c.err
				}
				return c.need[len(bufs)-1], nil
			}, func(b []byte) error {
				if b[0] != 0xaa {
					t.Error("zeroed before it was used")
				}
				return c.use
			})
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("err = %v", err)
			}
			if len(bufs) != len(c.need) {
				t.Fatalf("%d calls", len(bufs))
			}
			for i, b := range bufs {
				if !bytes.Equal(b, make([]byte, len(b))) {
					t.Errorf("buffer %d is not zeroed", i)
				}
			}
		})
	}
}

func TestRefuseOwnKey(t *testing.T) {
	l := layout64
	get := make([]byte, l.IfaceSize)
	own := [wgKeyLen]byte{1, 2, 3}
	copy(get[offIfacePublic:], own[:])
	ops := []PeerOp{{Public: [wgKeyLen]byte{9}}, {Public: own, Remove: true}}
	// Without the flag the field means nothing.
	if err := refuseOwnKey(l, get, ops); err != nil {
		t.Errorf("no public key: %v", err)
	}
	get[l.IfaceFlags] = wgIfaceHasPublic
	if err := refuseOwnKey(l, get, ops); err == nil || !strings.Contains(err.Error(), "peer 1") {
		t.Errorf("own key: %v", err)
	}
	if err := refuseOwnKey(l, get, ops[:1]); err != nil {
		t.Errorf("another key: %v", err)
	}
}
