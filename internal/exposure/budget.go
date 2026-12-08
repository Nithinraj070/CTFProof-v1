// Package exposure contains policy-independent primitives for bounded,
// redaction-safe release-content inspection.
package exposure

import "ctfproof.local/ctfproof/internal/limits"

// Budget accounts for inspected text bytes across one complete release.
// Create one trusted Budget per inspection and share it across every text
// source, including archive members. Repository data cannot change its limit.
type Budget struct {
	used uint64
}

func NewBudget() *Budget { return &Budget{} }

// TryReserve charges bytes before inspection. Failed reservations do not
// change the counter, and subtraction-based checking avoids integer overflow.
func (b *Budget) TryReserve(size uint64) bool {
	if b == nil || b.used > limits.MaxTextBytes || size > limits.MaxTextBytes-b.used {
		return false
	}
	b.used += size
	return true
}

func (b *Budget) Used() uint64 {
	if b == nil {
		return 0
	}
	return b.used
}

func (b *Budget) Remaining() uint64 {
	if b == nil || b.used >= limits.MaxTextBytes {
		return 0
	}
	return limits.MaxTextBytes - b.used
}
