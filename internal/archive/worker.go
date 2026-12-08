package archive

import (
	"context"
	"time"

	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/limits"
)

// Allowance carries only trusted, parent-computed remaining release budgets.
// The worker rejects values outside the fixed profile even if a caller passes
// an invalid allowance.
type Allowance struct {
	RemainingEntries   uint32
	EntryOutputLimit   uint64
	RemainingOutput    uint64
	PriorCompressed    uint64
	PriorOutput        uint64
	RemainingWorkerCPU time.Duration
}

func (a Allowance) valid(inputBytes uint64) bool {
	return inputBytes > 0 && inputBytes <= limits.MaxArchiveInputBytes &&
		a.RemainingEntries <= limits.MaxArchiveEntries &&
		a.EntryOutputLimit <= limits.MaxArchiveEntryOutputBytes &&
		a.RemainingOutput <= limits.MaxTotalArchiveOutputBytes &&
		a.PriorCompressed <= limits.MaxTotalArchiveInputBytes &&
		a.PriorOutput <= limits.MaxTotalArchiveOutputBytes &&
		a.RemainingWorkerCPU > 0 && a.RemainingWorkerCPU <= limits.WorkerCPUTime
}

func (a Allowance) parserBudget() requestBudget {
	return requestBudget{
		inputBytes:       limits.MaxArchiveInputBytes,
		remainingEntries: a.RemainingEntries,
		entryOutputLimit: a.EntryOutputLimit,
		remainingOutput:  a.RemainingOutput,
		priorCompressed:  a.PriorCompressed,
		priorOutput:      a.PriorOutput,
		entryRatio:       limits.MaxArchiveExpansionRatio,
		aggregateRatio:   limits.MaxArchiveExpansionRatio,
	}
}

// Inspect runs the fixed strict parser in the trusted Windows worker. Every
// non-nil failure leaves the archive incomplete; there is no in-process
// fallback.
func Inspect(ctx context.Context, data []byte, allowance Allowance) (Stats, FailureCode, time.Duration) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(data) == 0 || !allowance.valid(uint64(len(data))) {
		return Stats{}, FailureResourceLimit, 0
	}
	return inspectInWorker(ctx, data, allowance)
}

type ContentRequest struct {
	Policy    []byte
	Digest    [32]byte
	SourceID  uint32
	Location  string
	Allowance exposure.ContentAllowance
}

type ContentResult struct {
	Members   []exposure.MemberScan
	Allowance exposure.ContentAllowance
}

func InspectContent(ctx context.Context, data []byte, allowance Allowance, request ContentRequest) (Stats, FailureCode, time.Duration, ContentResult) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(data) == 0 || !allowance.valid(uint64(len(data))) || request.SourceID == 0 || request.SourceID > limits.MaxFiles ||
		len(request.Policy) == 0 || len(request.Policy) > limits.MaxManifestBytes || request.Digest == ([32]byte{}) {
		return Stats{}, FailureResourceLimit, 0, ContentResult{}
	}
	if _, ok := exposure.NewContentAllowance(request.Allowance.Text.Used(), request.Allowance.Findings); !ok {
		return Stats{}, FailureResourceLimit, 0, ContentResult{}
	}
	// Parse only bounded directory/layout metadata in the parent. The worker
	// independently verifies the whole archive, including decompression.
	expected, compressed, failure := strictDirectory(data, allowance.RemainingEntries)
	if failure != FailureNone {
		return Stats{}, failure, 0, ContentResult{}
	}
	return inspectContentInWorker(ctx, data, allowance, request, expected, compressed)
}
