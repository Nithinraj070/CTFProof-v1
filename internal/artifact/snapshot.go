package artifact

import (
	"ctfproof.local/ctfproof/internal/snapshot"
	"errors"
)

var ErrSnapshot = errors.New("artifact snapshot is invalid or incomplete")

type SourceCandidate struct {
	SourceID   uint32
	Size       uint64
	Digest     [32]byte `json:"-"`
	Candidates []Candidate
}

type SnapshotCandidates struct {
	RegistryVersion string
	SnapshotDigest  [32]byte
	Sources         []SourceCandidate
}

// ProbeSnapshot accepts only a verified immutable V1 capture and returns
// opaque IDs plus bounded format hints. Paths and source bytes never leave the
// capture boundary. Candidate results cannot create inspection eligibility.
func (r Registry) ProbeSnapshot(captured snapshot.Snapshot) (SnapshotCandidates, error) {
	result := SnapshotCandidates{RegistryVersion: RegistryVersion}
	if !captured.Verify() {
		return result, ErrSnapshot
	}
	entries, err := captured.Entries()
	if err != nil || len(entries) == 0 || len(entries) > 1000 {
		return result, ErrSnapshot
	}
	result.SnapshotDigest = captured.Digest()
	result.Sources = make([]SourceCandidate, 0, len(entries))
	for index, entry := range entries {
		prefix := entry.Prefix(uint64(MaxProbeBytes))
		if uint64(len(prefix)) > entry.Size() {
			return SnapshotCandidates{}, ErrSnapshot
		}
		candidates := r.Identify(entry.Name(), prefix)
		result.Sources = append(result.Sources, SourceCandidate{SourceID: uint32(index + 1), Size: entry.Size(), Digest: entry.SHA256(), Candidates: candidates})
	}
	return result, nil
}
