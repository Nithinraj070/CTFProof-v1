package inspectionpolicy

import (
	"errors"

	"ctfproof.local/ctfproof/internal/artifact"
	"ctfproof.local/ctfproof/internal/snapshot"
)

var ErrInvalidCoverage = errors.New("V2 coverage evidence is invalid or incomplete")

// ProfileOutcome is parent-authored. A complete outcome is accepted only when
// Result carries the private validation capability from the artifact worker
// response validator. Failure dispositions can only make coverage incomplete.
type ProfileOutcome struct {
	SourceID       uint32
	ProfileVersion string
	Result         artifact.Result
	Failure        artifact.Disposition
}

type ProfileCoverage struct {
	version     string
	disposition artifact.Disposition
}

func (p ProfileCoverage) Version() string                   { return p.version }
func (p ProfileCoverage) Disposition() artifact.Disposition { return p.disposition }

type SourceCoverage struct {
	sourceID    uint32
	disposition Disposition
	profiles    []ProfileCoverage
}

func (s SourceCoverage) SourceID() uint32         { return s.sourceID }
func (s SourceCoverage) Disposition() Disposition { return s.disposition }
func (s SourceCoverage) Profiles() []ProfileCoverage {
	return append([]ProfileCoverage(nil), s.profiles...)
}

// Coverage is a derived, opaque summary. Its zero value never represents
// complete coverage or release eligibility.
type Coverage struct {
	snapshotDigest [32]byte
	scopeDigest    [32]byte
	records        []SourceCoverage
	complete       bool
	valid          bool
}

func (Coverage) String() string          { return "inspectionpolicy.Coverage<derived>" }
func (Coverage) GoString() string        { return "inspectionpolicy.Coverage<derived>" }
func (c Coverage) Complete() bool        { return c.valid && c.complete }
func (c Coverage) ReleaseEligible() bool { return false }
func (c Coverage) Records() []SourceCoverage {
	if !c.valid {
		return nil
	}
	result := make([]SourceCoverage, len(c.records))
	for i, record := range c.records {
		result[i] = record
		result[i].profiles = append([]ProfileCoverage(nil), record.profiles...)
	}
	return result
}
func (c Coverage) SnapshotDigest() [32]byte {
	if !c.valid {
		return [32]byte{}
	}
	return c.snapshotDigest
}
func (c Coverage) ScopeDigest() [32]byte {
	if !c.valid {
		return [32]byte{}
	}
	return c.scopeDigest
}

// ReconcileCoverage accounts for every declared source and every selected
// player-facing profile. Author-only files remain explicitly excluded. A
// missing, failed, unsupported or malformed outcome makes coverage incomplete.
// Even complete coverage is analysis-only and can never grant eligibility.
func (b Bound) ReconcileCoverage(snap snapshot.Snapshot, outcomes []ProfileOutcome) (Coverage, error) {
	coverage := Coverage{}
	if !b.verify() || !b.Verify(snap) {
		return coverage, ErrInvalidCoverage
	}
	coverage.snapshotDigest = b.snapshotDigest
	coverage.scopeDigest = b.scopeDigest
	coverage.records = make([]SourceCoverage, len(b.sources))
	expected := make(map[profileKey]struct{})
	locations := make(map[profileKey]struct{})
	for i, source := range b.sources {
		record := SourceCoverage{sourceID: source.id, disposition: source.disposition}
		for _, version := range source.profiles {
			record.profiles = append(record.profiles, ProfileCoverage{version: version, disposition: artifact.DispositionNotInspected})
			key := profileKey{sourceID: source.id, version: version}
			expected[key] = struct{}{}
			locations[key] = struct{}{}
		}
		coverage.records[i] = record
	}
	registryProfiles := make(map[string]artifact.Profile)
	for _, profile := range artifact.NewRegistry().Profiles() {
		registryProfiles[profile.Version] = profile
	}
	for _, outcome := range outcomes {
		key := profileKey{sourceID: outcome.SourceID, version: outcome.ProfileVersion}
		if _, ok := expected[key]; !ok {
			return Coverage{}, ErrInvalidCoverage
		}
		if _, duplicate := locations[key]; !duplicate {
			return Coverage{}, ErrInvalidCoverage
		}
		delete(locations, key)
		profile := registryProfiles[outcome.ProfileVersion]
		var disposition artifact.Disposition
		if outcome.Result.Validated() {
			if outcome.Failure != artifact.DispositionNotInspected || outcome.Result.SourceID() != outcome.SourceID || outcome.Result.Handler() != outcome.ProfileVersion || outcome.Result.Format() != profile.Format ||
				outcome.Result.SnapshotDigest() != b.snapshotDigest || outcome.Result.ScopeDigest() != b.scopeDigest || outcome.Result.PolicyDigest() != b.policyDigest {
				return Coverage{}, ErrInvalidCoverage
			}
			disposition = artifact.DispositionFullyInspected
		} else {
			disposition = outcome.Failure
			if disposition != artifact.DispositionNotInspected && disposition != artifact.DispositionPartial && disposition != artifact.DispositionUnsupported && disposition != artifact.DispositionFailed {
				return Coverage{}, ErrInvalidCoverage
			}
		}
		for sourceIndex := range coverage.records {
			record := &coverage.records[sourceIndex]
			if record.sourceID != outcome.SourceID {
				continue
			}
			for profileIndex := range record.profiles {
				if record.profiles[profileIndex].version == outcome.ProfileVersion {
					record.profiles[profileIndex].disposition = disposition
				}
			}
		}
	}
	coverage.complete = len(locations) == 0
	if coverage.complete {
		for _, record := range coverage.records {
			for _, profile := range record.profiles {
				if profile.disposition != artifact.DispositionFullyInspected {
					coverage.complete = false
				}
			}
		}
	}
	coverage.valid = true
	return coverage, nil
}

type profileKey struct {
	sourceID uint32
	version  string
}
