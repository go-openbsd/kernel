package ifnet

// Each test here holds one refusal by what it does, not by a crash further on.
// The file sorts first, so that these assertions run before the tests that
// would panic or block without the refusal they hold.

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/go-openbsd/kernel/internal/kern"
)

// spy records the family of every ioctl, the refused ones included.
type spy struct {
	fake
	families []int
}

func (s *spy) Ioctl(family int, req uint, arg []byte) error {
	s.families = append(s.families, family)
	return s.fake.Ioctl(family, req, arg)
}

// failing is a Conn whose kernel refuses one request and accepts the others.
func failing(req uint) (*Conn, *spy) {
	s := &spy{}
	s.reply = func(r uint, _ []byte) error {
		if r == req {
			return syscall.EPERM
		}
		return nil
	}
	return &Conn{sys: s}, s
}

func TestEveryRefusalOfTheKernelStopsTheCall(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  uint
		call func(*Conn) error
		reqs []uint
	}{
		{"create", kern.SIOCIFCREATE, func(c *Conn) error { return c.Create("vlan5") },
			[]uint{kern.SIOCIFCREATE}},
		{"reading the flags", kern.SIOCGIFFLAGS, func(c *Conn) error { return c.SetUp("vio0", true) },
			[]uint{kern.SIOCGIFFLAGS}},
		{"setting the tag", kern.SIOCSVNETID, func(c *Conn) error { return c.SetVLAN("vlan5", "vio0", 42) },
			[]uint{kern.SIOCSVNETID}},
		{"reading the parent", kern.SIOCGIFPARENT, func(c *Conn) error { _, _, err := c.VLAN("vlan5"); return err },
			[]uint{kern.SIOCGIFPARENT}},
		{"reading the tag", kern.SIOCGVNETID, func(c *Conn) error { _, _, err := c.VLAN("vlan5"); return err },
			[]uint{kern.SIOCGIFPARENT, kern.SIOCGVNETID}},
	} {
		c, s := failing(tc.req)
		if err := tc.call(c); !errors.Is(err, syscall.EPERM) {
			t.Errorf("%s: %v", tc.name, err)
		}
		if !slices.Equal(s.reqs, tc.reqs) {
			t.Errorf("%s: requests %x, want %x", tc.name, s.reqs, tc.reqs)
		}
	}
}

func TestRefusedArgumentsNeverReachTheKernel(t *testing.T) {
	long := "abcdefghijklmnop"
	for name, call := range map[string]func(*Conn) error{
		"flags of an IPv4 address": func(c *Conn) error {
			_, err := c.AddressFlags6("vio0", netip.MustParseAddr("10.0.0.5"))
			return err
		},
		"flags on a long name": func(c *Conn) error {
			_, err := c.AddressFlags6(long, netip.MustParseAddr("::1"))
			return err
		},
		"delete on a long name": func(c *Conn) error {
			return c.DeleteAddress(long, netip.MustParseAddr("10.0.0.5"))
		},
	} {
		s := &spy{}
		if err := call(&Conn{sys: s}); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(s.families) != 0 {
			t.Errorf("%s: %d ioctls", name, len(s.families))
		}
	}
}

func TestAddressRequestsUseTheSocketOfTheirFamily(t *testing.T) {
	s := &spy{}
	c := &Conn{sys: s}
	if err := errors.Join(
		c.AddAddress("vio0", netip.MustParsePrefix("10.0.0.5/24")),
		c.AddAddress("vio0", netip.MustParsePrefix("2001:db8::5/64")),
		c.DeleteAddress("vio0", netip.MustParseAddr("10.0.0.5")),
		c.DeleteAddress("vio0", netip.MustParseAddr("2001:db8::5")),
	); err != nil {
		t.Fatal(err)
	}
	want := []int{kern.AFInet, kern.AFInet6, kern.AFInet, kern.AFInet6}
	if !slices.Equal(s.families, want) {
		t.Errorf("families %v, want %v", s.families, want)
	}
}

func TestRouteIndexOutOfRangeWritesNothing(t *testing.T) {
	f := &fake{}
	dst, gw := netip.MustParsePrefix("172.16.0.0/16"), netip.MustParseAddr("10.0.0.254")
	for _, index := range []int{-1, 1 << 16} {
		if err := (&Conn{sys: f}).AddRoute(dst, gw, index); err == nil {
			t.Errorf("index %d accepted", index)
		}
	}
	if len(f.routes) != 0 {
		t.Errorf("%d routes written", len(f.routes))
	}
}

// script answers each Read with its next step, then with one event for ever, so
// that a Next that goes on after a failure returns instead of blocking.
type script struct {
	fake
	steps []func([]byte) (int, error)
}

func (s *script) Watch(uint32) (kern.Socket, error) { return s, nil }

func (s *script) Read(b []byte, _ time.Duration) (int, error) {
	if len(s.steps) == 0 {
		return copy(b, msg(kern.RTMIfInfo, 1, 0, nil)), nil
	}
	step := s.steps[0]
	s.steps = s.steps[1:]
	return step(b)
}

func TestNextReturnsTheFailureOfARead(t *testing.T) {
	for name, tc := range map[string]struct {
		step func([]byte) (int, error)
		want error
	}{
		"socket":  {func([]byte) (int, error) { return 0, syscall.EBADF }, syscall.EBADF},
		"message": {func(b []byte) (int, error) { return copy(b, []byte{1, 2, 3, 4}), nil }, kern.ErrMessage},
	} {
		w, err := (&Conn{sys: &script{steps: []func([]byte) (int, error){tc.step}}}).Watch()
		if err != nil {
			t.Fatal(err)
		}
		if e, err := w.Next(context.Background()); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v %v", name, e, err)
		}
	}
}

func TestWatchReturnsTheFailureToOpen(t *testing.T) {
	f := &fake{err: syscall.EMFILE}
	if w, err := (&Conn{sys: f}).Watch(); w != nil || !errors.Is(err, syscall.EMFILE) {
		t.Errorf("%v %v", w, err)
	}
}

func TestNextReadsNothingOnceTheContextEnded(t *testing.T) {
	w, err := (&Conn{sys: &script{}}).Watch()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// Next picks at random between its turn and the ended context.
	for range 64 {
		if e, err := w.Next(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("%v %v", e, err)
		}
	}
}
