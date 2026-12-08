package exposure

import (
	"math"
	"testing"

	"ctfproof.local/ctfproof/internal/limits"
)

func TestBudgetIsCumulativeAndAcceptsExactBoundary(t *testing.T) {
	budget := NewBudget()
	firstSource := limits.MaxTextBytes - 7
	if !budget.TryReserve(firstSource) {
		t.Fatal("first source reservation was rejected")
	}
	if !budget.TryReserve(7) {
		t.Fatal("exact aggregate boundary was rejected")
	}
	if budget.Used() != limits.MaxTextBytes || budget.Remaining() != 0 {
		t.Fatalf("exact boundary counters are wrong: used=%d remaining=%d", budget.Used(), budget.Remaining())
	}
	if budget.TryReserve(1) {
		t.Fatal("reservation beyond the release-wide limit succeeded")
	}
	if budget.Used() != limits.MaxTextBytes {
		t.Fatalf("rejected reservation changed usage: %d", budget.Used())
	}
}

func TestBudgetRejectsOverLimitWithoutSpendingRemainingBytes(t *testing.T) {
	budget := NewBudget()
	if !budget.TryReserve(limits.MaxTextBytes - 1) {
		t.Fatal("initial reservation was rejected")
	}
	if budget.TryReserve(2) {
		t.Fatal("over-limit reservation succeeded")
	}
	if budget.Used() != limits.MaxTextBytes-1 || budget.Remaining() != 1 {
		t.Fatalf("failed reservation altered the shared budget: used=%d remaining=%d", budget.Used(), budget.Remaining())
	}
	if !budget.TryReserve(1) || budget.Remaining() != 0 {
		t.Fatal("remaining byte could not be reserved after a rejected request")
	}
}

func TestBudgetFailsClosedForOverflowShapedState(t *testing.T) {
	budget := &Budget{used: math.MaxUint64}
	if budget.TryReserve(0) || budget.TryReserve(1) {
		t.Fatal("invalid over-limit state accepted a reservation")
	}
	if budget.Remaining() != 0 || budget.Used() != math.MaxUint64 {
		t.Fatalf("invalid state was not preserved as fail-closed: used=%d remaining=%d", budget.Used(), budget.Remaining())
	}
}

func TestNilBudgetFailsClosed(t *testing.T) {
	var budget *Budget
	if budget.TryReserve(0) || budget.Used() != 0 || budget.Remaining() != 0 {
		t.Fatal("nil budget did not fail closed")
	}
}
