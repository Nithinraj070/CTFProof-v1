// Package packaging defines the read-only seam for a future package writer.
// This first vertical slice deliberately contains no ZIP writer or publisher.
package packaging

import (
	"context"
	"errors"
	"io"

	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/snapshot"
	"ctfproof.local/ctfproof/internal/validation"
)

var ErrPublicationNotImplemented = errors.New("package publication is not implemented")

// SnapshotSource can only be implemented inside this package. The constructor
// below accepts the opaque validation capability, never caller-set coverage.
type SnapshotSource interface {
	Digest() [32]byte
	Entries() ([]snapshot.Entry, error)
	packagingSource()
}

type source struct {
	snapshot snapshot.Snapshot
	digest   [32]byte
}

func FromValidation(capability validation.Capability) (SnapshotSource, error) {
	if !exposure.V1DetectorSetComplete() {
		return nil, validation.ErrIncomplete
	}
	snap, err := capability.SnapshotForPackaging()
	if err != nil || !snap.Verify() {
		return nil, validation.ErrIncomplete
	}
	return source{snapshot: snap, digest: snap.Digest()}, nil
}

func (s source) Digest() [32]byte { return s.digest }
func (s source) Entries() ([]snapshot.Entry, error) {
	if !s.snapshot.Verify() || s.snapshot.Digest() != s.digest {
		return nil, validation.ErrIncomplete
	}
	return s.snapshot.Entries()
}
func (source) packagingSource() {}

// Publisher is the future write boundary. No production implementation is
// provided in this vertical slice.
type Publisher interface {
	Publish(context.Context, SnapshotSource, io.Writer) error
}
