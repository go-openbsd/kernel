package kern

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// IfCloneReq is struct if_clonereq of net/if.h, what SIOCIFGCLONERS takes.
type IfCloneReq struct {
	// Total is written by the kernel: how many cloners there are.
	Total int32
	// Count is the room in Buffer, in names of IFNAMSIZ bytes.
	Count int32
	// Buffer receives the names; nil asks for Total alone.
	Buffer *byte
}

// SizeofIfCloneReq is the size of struct if_clonereq.
const SizeofIfCloneReq = 16

// SIOCIFGCLONERS lists the names of the interface cloners.
var SIOCIFGCLONERS = iowr(120, SizeofIfCloneReq)

// maxCloners bounds the count the kernel returns; a GENERIC kernel has a few
// dozen.
const maxCloners = 512

// ClonerNames lists the interface cloners, as ifconfig -C does. A list that
// cannot be read whole is an error, and so is an empty one: OpenBSD always has
// the loopback cloner.
func ClonerNames(s Sys) ([]string, error) {
	// The list can grow between sizing and reading it.
	for try := 0; try < 5; try++ {
		var size IfCloneReq
		if err := s.IfClone(&size); err != nil {
			return nil, fmt.Errorf("counting the cloners: %w", err)
		}
		n := size.Total
		if n <= 0 || n > maxCloners {
			return nil, fmt.Errorf("%w: %d cloners", ErrMessage, n)
		}
		b := make([]byte, int(n)*ifNameSize)
		r := IfCloneReq{Count: n, Buffer: &b[0]}
		if err := s.IfClone(&r); err != nil {
			return nil, fmt.Errorf("listing the cloners: %w", err)
		}
		if r.Total > n {
			continue
		}
		if r.Total <= 0 {
			return nil, fmt.Errorf("%w: %d cloners", ErrMessage, r.Total)
		}
		names := make([]string, r.Total)
		for i := range names {
			name, _, ended := bytes.Cut(b[i*ifNameSize:][:ifNameSize], []byte{0})
			if !ended || len(name) == 0 {
				return nil, fmt.Errorf("%w: cloner %d has no name", ErrMessage, i)
			}
			names[i] = string(name)
		}
		return names, nil
	}
	return nil, errors.New("the list of cloners keeps growing")
}

// Cloned reports that name is one of the cloners' names followed by a unit
// number, split as if_clone_lookup of sys/net/if.c does: the cloner's name is
// everything before the first digit, and the unit has no leading zero.
func Cloned(name string, cloners []string) bool {
	at := strings.IndexAny(name, "0123456789")
	if at <= 0 {
		return false
	}
	unit := name[at:]
	if strings.Trim(unit, "0123456789") != "" || len(unit) > 1 && unit[0] == '0' {
		return false
	}
	return slices.Contains(cloners, name[:at])
}
