package ifnet

// Extracted from cloud-boot/guest-init internal/ifnet
// (internal/ifnet/watch.go).

import (
	"context"
	"time"

	"github.com/go-openbsd/kernel/internal/kern"
)

// EventKind is what changed.
type EventKind int

// The kinds of Event.
const (
	AddressAdded EventKind = iota
	AddressRemoved
	RouteAdded
	RouteRemoved
	InterfaceChanged
	// Lost means events were dropped: look at everything again.
	Lost
)

// Event says that something changed; the state is read back with the Conn.
type Event struct {
	Kind  EventKind
	Index int
}

var kinds = map[uint8]EventKind{
	kern.RTMNewAddr: AddressAdded,
	kern.RTMDelAddr: AddressRemoved,
	kern.RTMAdd:     RouteAdded,
	kern.RTMDelete:  RouteRemoved,
	kern.RTMIfInfo:  InterfaceChanged,
	kern.RTMDesync:  Lost,
}

// Watcher receives the kernel's address, route and interface events.
type Watcher struct {
	sock kern.Socket
	// turn holds one token while a Next runs: pending is its alone. A channel,
	// so that a Next waiting for its turn still sees its context end.
	turn    chan struct{}
	pending []Event
}

// Watch starts collecting events. Open it before the change whose effects are
// awaited, so that none is missed.
func (c *Conn) Watch() (*Watcher, error) {
	var filter uint32
	for typ := range kinds {
		filter |= 1 << typ
	}
	s, err := c.sys.Watch(filter)
	if err != nil {
		return nil, err
	}
	return &Watcher{sock: s, turn: make(chan struct{}, 1)}, nil
}

// Next blocks until an event, or returns ctx's error. It may be called from
// several goroutines; each event goes to one of them.
func (w *Watcher) Next(ctx context.Context) (Event, error) {
	select {
	case w.turn <- struct{}{}:
	case <-ctx.Done():
		return Event{}, ctx.Err()
	}
	defer func() { <-w.turn }()
	buf := make([]byte, kern.RTMMaxSize)
	for len(w.pending) == 0 {
		if err := ctx.Err(); err != nil {
			return Event{}, err
		}
		// The read is bounded so that a cancellation is noticed.
		timeout := time.Second
		if d, ok := ctx.Deadline(); ok {
			timeout = min(timeout, time.Until(d))
		}
		n, err := w.sock.Read(buf, timeout)
		if err != nil {
			return Event{}, err
		}
		msgs, err := kern.Messages(buf[:n])
		if err != nil {
			return Event{}, err
		}
		for _, m := range msgs {
			if k, ok := kinds[m.Type]; ok {
				w.pending = append(w.pending, Event{Kind: k, Index: int(m.Index)})
			}
		}
	}
	e := w.pending[0]
	w.pending = w.pending[1:]
	return e, nil
}

// Close releases the socket.
func (w *Watcher) Close() error { return w.sock.Close() }
