package validation

import (
	"context"
	"errors"

	"ctfproof.local/ctfproof/internal/limits"
	"ctfproof.local/ctfproof/internal/securefs"
	"ctfproof.local/ctfproof/internal/snapshot"
)

// ErrDiscoveryCapture is returned whenever a verified immutable snapshot
// cannot be made from the metadata-only discovery. It contains no path or
// source content.
var ErrDiscoveryCapture = errors.New("verified source snapshot could not be captured")

// CaptureDiscoverySnapshot recaptures every discovered source through the
// secure root-relative handles and returns only the verified immutable bytes.
// It does not apply a manifest or owner policy and does not issue a validation
// capability. Discovery and capture observe individual files, not an atomic
// whole-directory snapshot.
func CaptureDiscoverySnapshot(ctx context.Context, discovery Discovery) (snapshot.Snapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, limits.OperationDeadline)
	defer cancel()
	if ctx.Err() != nil || !discovery.valid() || !discovery.Complete || discovery.rootPath == "" {
		return snapshot.Snapshot{}, ErrDiscoveryCapture
	}

	root, err := securefs.OpenRoot(discovery.rootPath)
	if err != nil {
		return snapshot.Snapshot{}, ErrDiscoveryCapture
	}
	closed := false
	defer func() {
		if !closed {
			_ = root.Close()
		}
	}()
	if !discovery.MatchesRoot(root) || ctx.Err() != nil {
		return snapshot.Snapshot{}, ErrDiscoveryCapture
	}

	candidates, _, _, complete := inventory(ctx, root, nil)
	if !complete || ctx.Err() != nil || !discovery.matchesInventory(root, candidates) {
		return snapshot.Snapshot{}, ErrDiscoveryCapture
	}

	captured := make([]securefs.CapturedFile, 0, len(candidates))
	var total uint64
	for _, name := range candidates {
		if ctx.Err() != nil {
			return snapshot.Snapshot{}, ErrDiscoveryCapture
		}
		fingerprint, exists := discovery.fingerprints[name]
		if !exists || fingerprint.Size() > limits.MaxFileBytes || total > limits.MaxSourceBytes || fingerprint.Size() > limits.MaxSourceBytes-total {
			return snapshot.Snapshot{}, ErrDiscoveryCapture
		}
		remaining := limits.MaxSourceBytes - total
		captureLimit := limits.MaxFileBytes
		if remaining < captureLimit {
			captureLimit = remaining
		}
		item, captureErr := root.Capture(name, captureLimit)
		if captureErr != nil || !fingerprint.Equal(item.Fingerprint()) || item.Size() > limits.MaxFileBytes ||
			total > limits.MaxSourceBytes || item.Size() > limits.MaxSourceBytes-total {
			return snapshot.Snapshot{}, ErrDiscoveryCapture
		}
		total += item.Size()
		captured = append(captured, item)
	}

	finalCandidates, _, _, finalComplete := inventory(ctx, root, nil)
	if !finalComplete || ctx.Err() != nil || !discovery.matchesInventory(root, finalCandidates) {
		return snapshot.Snapshot{}, ErrDiscoveryCapture
	}
	snap, err := snapshot.New(captured, limits.MaxSourceBytes)
	if err != nil || !snap.Verify() || ctx.Err() != nil {
		return snapshot.Snapshot{}, ErrDiscoveryCapture
	}
	if err := root.Close(); err != nil {
		closed = true
		return snapshot.Snapshot{}, ErrDiscoveryCapture
	}
	closed = true
	if ctx.Err() != nil {
		return snapshot.Snapshot{}, ErrDiscoveryCapture
	}
	return snap, nil
}
