package wg

// Each test here holds one branch of readGet as an assertion. The file sorts
// first, so that these run before the tests that would crash without it.

import (
	"errors"
	"strings"
	"testing"
)

// getFixed answers need and lost for ever, and reports what readGet did.
func getFixed(need int, lost error) (calls, used int, err error) {
	err = readGet(layout64, "wg0", func([]byte) (int, error) {
		calls++
		return need, lost
	}, func(b []byte) error {
		used = len(b)
		return nil
	})
	return calls, used, err
}

func TestReadGetStopsAtTheFirstAnswer(t *testing.T) {
	calls, _, err := getFixed(layout64.IfaceSize, nil)
	if err != nil || calls != 1 {
		t.Errorf("fits: %v after %d calls", err, calls)
	}
	lost := errors.New("lost")
	calls, used, err := getFixed(layout64.IfaceSize, lost)
	if !errors.Is(err, lost) || calls != 1 || used != 0 {
		t.Errorf("failed ioctl: %v after %d calls, %d bytes used", err, calls, used)
	}
}

func TestReadGetRefusesAnImpossibleSize(t *testing.T) {
	for _, need := range []int{1, maxReadBytes + 1} {
		calls, used, err := getFixed(need, nil)
		if err == nil || !strings.Contains(err.Error(), "asks for") || calls != 1 || used != 0 {
			t.Errorf("%d: %v after %d calls, %d bytes used", need, err, calls, used)
		}
	}
}

func TestReadGetGrowsBeforeItHandsOverTheAnswer(t *testing.T) {
	defer func() {
		if p := recover(); p != nil {
			t.Errorf("readGet crashed: %v", p)
		}
	}()
	need := layout64.IfaceSize + 16*layout64.PeerSize + 1
	calls, used, err := getFixed(need, nil)
	if err != nil || calls != 2 || used != need {
		t.Errorf("%v after %d calls, %d bytes used", err, calls, used)
	}
}
