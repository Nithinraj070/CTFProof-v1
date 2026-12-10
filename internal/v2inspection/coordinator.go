// Package v2inspection contains the parent-owned V2 orchestration boundary.
// The current coordinator performs bounded preflight only. No parser profile
// is activated until its OS isolation requirements are verified.
package v2inspection

import (
	"context"
	"encoding/json"
	"errors"

	"ctfproof.local/ctfproof/internal/artifact"
	"ctfproof.local/ctfproof/internal/inspectionpolicy"
	"ctfproof.local/ctfproof/internal/snapshot"
)

var ErrIncomplete = errors.New("V2 inspection is incomplete")

const RequiredIsolationWindowsAppContainer = "windows-appcontainer-job"

type ResourceProfile struct {
	MaxInputBytes  uint64
	MaxOutputBytes uint64
	MaxEntries     uint64
	MaxFindings    uint32
	MaxResponse    uint32
}

// Registration describes one compile-time-known profile. The registry carries
// metadata only; it does not dynamically load handler code.
type Registration struct {
	format            artifact.Format
	version           string
	variants          []string
	surfaces          []string
	limitations       []string
	resources         ResourceProfile
	requiredIsolation string
	active            bool
}

func (r Registration) Format() artifact.Format    { return r.format }
func (r Registration) Version() string            { return r.version }
func (r Registration) Variants() []string         { return append([]string(nil), r.variants...) }
func (r Registration) Surfaces() []string         { return append([]string(nil), r.surfaces...) }
func (r Registration) Limitations() []string      { return append([]string(nil), r.limitations...) }
func (r Registration) Resources() ResourceProfile { return r.resources }
func (r Registration) RequiredIsolation() string  { return r.requiredIsolation }
func (r Registration) Active() bool               { return r.active }

type Registry struct{ profiles []Registration }

// NewRegistry builds only the reviewed built-in profile table. All entries are
// inactive by design until their individual security prerequisites pass.
func NewRegistry() Registry {
	base := artifact.NewRegistry().Profiles()
	profiles := make([]Registration, 0, len(base))
	for _, profile := range base {
		profiles = append(profiles, Registration{
			format: profile.Format, version: profile.Version,
			variants:    append([]string(nil), profile.Extensions...),
			surfaces:    append([]string(nil), profile.Surfaces...),
			limitations: []string{"candidate identification is not structural validation", "profile execution is disabled pending verified OS isolation"},
			resources: ResourceProfile{MaxInputBytes: profile.Limits.MaxInputBytes, MaxOutputBytes: profile.Limits.MaxOutputBytes,
				MaxEntries: profile.Limits.MaxEntries, MaxFindings: profile.Limits.MaxFindings, MaxResponse: profile.Limits.MaxResponseSize},
			requiredIsolation: RequiredIsolationWindowsAppContainer,
			active:            false,
		})
	}
	return Registry{profiles: profiles}
}

func (r Registry) Profiles() []Registration {
	profiles := make([]Registration, len(r.profiles))
	for i, profile := range r.profiles {
		profiles[i] = profile
		profiles[i].variants = append([]string(nil), profile.variants...)
		profiles[i].surfaces = append([]string(nil), profile.surfaces...)
		profiles[i].limitations = append([]string(nil), profile.limitations...)
	}
	return profiles
}

type Coordinator struct{ registry Registry }

func NewCoordinator() Coordinator { return Coordinator{registry: NewRegistry()} }

type ProfileStatus struct {
	version     string
	disposition artifact.Disposition
	reasonCode  string
}

func (s ProfileStatus) Version() string                   { return s.version }
func (s ProfileStatus) Disposition() artifact.Disposition { return s.disposition }
func (s ProfileStatus) ReasonCode() string                { return s.reasonCode }

type SourceStatus struct {
	sourceID    uint32
	disposition inspectionpolicy.Disposition
	candidates  []artifact.Candidate
	profiles    []ProfileStatus
}

func (s SourceStatus) SourceID() uint32                          { return s.sourceID }
func (s SourceStatus) Disposition() inspectionpolicy.Disposition { return s.disposition }
func (s SourceStatus) Candidates() []artifact.Candidate {
	return append([]artifact.Candidate(nil), s.candidates...)
}
func (s SourceStatus) Profiles() []ProfileStatus { return append([]ProfileStatus(nil), s.profiles...) }

// Report is an opaque parent-created preflight report. It contains no source
// paths, raw bytes, policy values or matched values. It intentionally cannot
// assert completed scanning or release eligibility.
type Report struct {
	snapshotDigest   [32]byte
	policyDigest     [32]byte
	scopeDigest      [32]byte
	sources          []SourceStatus
	coverageComplete bool
	detectionRun     bool
	releaseEligible  bool
	valid            bool
}

func (Report) String() string   { return "v2inspection.Report<redacted>" }
func (Report) GoString() string { return "v2inspection.Report<redacted>" }
func (r Report) SnapshotDigest() [32]byte {
	if !r.valid {
		return [32]byte{}
	}
	return r.snapshotDigest
}
func (r Report) PolicyDigest() [32]byte {
	if !r.valid {
		return [32]byte{}
	}
	return r.policyDigest
}
func (r Report) ScopeDigest() [32]byte {
	if !r.valid {
		return [32]byte{}
	}
	return r.scopeDigest
}
func (r Report) Sources() []SourceStatus {
	if !r.valid {
		return nil
	}
	out := make([]SourceStatus, len(r.sources))
	for i, source := range r.sources {
		out[i] = source
		out[i].candidates = append([]artifact.Candidate(nil), source.candidates...)
		out[i].profiles = append([]ProfileStatus(nil), source.profiles...)
	}
	return out
}
func (r Report) CoverageComplete() bool { return r.valid && r.coverageComplete }
func (r Report) DetectionRun() bool     { return r.valid && r.detectionRun }
func (r Report) ReleaseEligible() bool  { return r.valid && r.releaseEligible }

func (r Report) MarshalJSON() ([]byte, error) {
	type safeProfile struct {
		Version     string               `json:"version"`
		Disposition artifact.Disposition `json:"disposition"`
		ReasonCode  string               `json:"reason_code"`
	}
	type safeSource struct {
		SourceID    uint32                       `json:"source_id"`
		Disposition inspectionpolicy.Disposition `json:"disposition"`
		Candidates  []artifact.Candidate         `json:"candidates"`
		Profiles    []safeProfile                `json:"profiles"`
	}
	type safeReport struct {
		Schema           string       `json:"schema"`
		Sources          []safeSource `json:"sources"`
		CoverageComplete bool         `json:"coverage_complete"`
		DetectionRun     bool         `json:"detection_run"`
		ReleaseEligible  bool         `json:"release_eligible"`
	}
	if !r.valid {
		return json.Marshal(safeReport{Schema: "ctfproof.report/v2"})
	}
	result := safeReport{Schema: "ctfproof.report/v2", CoverageComplete: r.CoverageComplete(), DetectionRun: r.DetectionRun(), ReleaseEligible: r.ReleaseEligible(), Sources: make([]safeSource, len(r.sources))}
	for i, source := range r.sources {
		entry := safeSource{SourceID: source.sourceID, Disposition: source.disposition, Candidates: append([]artifact.Candidate(nil), source.candidates...), Profiles: make([]safeProfile, len(source.profiles))}
		for j, profile := range source.profiles {
			entry.Profiles[j] = safeProfile{Version: profile.version, Disposition: profile.disposition, ReasonCode: profile.reasonCode}
		}
		result.Sources[i] = entry
	}
	return json.Marshal(result)
}

// Inspect verifies and binds all inputs, then performs bounded format
// identification only. Since no profile is currently active, every selected
// player-facing profile remains not_inspected or unsupported. Detection and
// eligibility remain false rather than treating absent worker results as clean.
func (c Coordinator) Inspect(ctx context.Context, policy inspectionpolicy.Policy, bound inspectionpolicy.Bound, snap snapshot.Snapshot) (Report, error) {
	report := Report{}
	if ctx == nil || !snap.Verify() {
		return report, ErrIncomplete
	}
	policyDigest, err := policy.CanonicalDigest()
	if err != nil {
		return report, ErrIncomplete
	}
	boundPolicyDigest, err := bound.PolicyDigest()
	if err != nil || boundPolicyDigest != policyDigest || !bound.Verify(snap) {
		return report, ErrIncomplete
	}
	if _, err := policy.DetectorRules(); err != nil {
		return report, ErrIncomplete
	}
	if snap.FileCount() == 0 || snap.FileCount() > 1000 {
		return report, ErrIncomplete
	}
	boundSnapshot, err := bound.SnapshotDigest()
	if err != nil || boundSnapshot != snap.Digest() {
		return report, ErrIncomplete
	}
	boundScope, err := bound.ScopeDigest()
	if err != nil {
		return report, ErrIncomplete
	}
	entries, err := snap.Entries()
	if err != nil || len(entries) != int(snap.FileCount()) {
		return report, ErrIncomplete
	}
	budget, err := artifact.NewBudget(artifact.BudgetLimits{InputBytes: artifact.MaxSourceBytes, OutputBytes: artifact.MaxStreamBytes,
		Items: artifact.MaxWorkerItems, Findings: artifact.MaxFindings, ResponseBytes: artifact.MaxResponseBytes})
	if err != nil {
		return report, ErrIncomplete
	}
	registry := c.registry
	if len(registry.profiles) == 0 {
		registry = NewRegistry()
	}
	registered := make(map[string]Registration, len(registry.profiles))
	for _, profile := range registry.profiles {
		if profile.version == "" || registered[profile.version].version != "" {
			return report, ErrIncomplete
		}
		registered[profile.version] = profile
	}
	candidatesByID := make(map[uint32][]artifact.Candidate, len(entries))
	profileIDs := make(map[string]artifact.Profile, len(artifact.NewRegistry().Profiles()))
	identifier := artifact.NewRegistry()
	for _, profile := range identifier.Profiles() {
		profileIDs[profile.Version] = profile
	}
	for i, entry := range entries {
		if err := ctx.Err(); err != nil {
			return report, ErrIncomplete
		}
		if budget.ChargeItem(1) != nil {
			return report, ErrIncomplete
		}
		prefixBytes := uint64(artifact.MaxProbeBytes)
		if entry.Size() < prefixBytes {
			prefixBytes = entry.Size()
		}
		if budget.ChargeInput(prefixBytes) != nil {
			return report, ErrIncomplete
		}
		prefix := entry.Prefix(prefixBytes)
		if uint64(len(prefix)) != prefixBytes {
			return report, ErrIncomplete
		}
		candidatesByID[uint32(i+1)] = identifier.Identify(entry.Name(), prefix)
	}
	profilesOutcomes := make([]inspectionpolicy.ProfileOutcome, 0, len(entries))
	report = Report{snapshotDigest: snap.Digest(), policyDigest: policyDigest, scopeDigest: boundScope,
		sources: make([]SourceStatus, 0, len(entries)), valid: true}
	for i := range entries {
		if ctx.Err() != nil {
			return incompleteReport(report), ErrIncomplete
		}
		sourceID := uint32(i + 1)
		source, ok := bound.Resolve(sourceID)
		if !ok {
			return Report{}, ErrIncomplete
		}
		status := SourceStatus{sourceID: sourceID, disposition: source.Disposition(), candidates: candidatesByID[sourceID]}
		if source.Disposition() == inspectionpolicy.DispositionPlayerFacing {
			for _, version := range source.Profiles() {
				registration, exists := registered[version]
				profile, profileExists := profileIDs[version]
				disposition, reason := artifact.DispositionUnsupported, "profile_unregistered"
				if exists && profileExists {
					identified := false
					for _, candidate := range status.candidates {
						if candidate.Format == registration.format {
							identified = true
							break
						}
					}
					if !identified {
						reason = "format_not_identified"
					} else if !registration.active {
						disposition, reason = artifact.DispositionNotInspected, "parser_isolation_unverified"
					} else if !profile.Enabled {
						disposition, reason = artifact.DispositionNotInspected, "profile_disabled"
					} else {
						disposition, reason = artifact.DispositionFailed, "handler_unavailable"
					}
				}
				status.profiles = append(status.profiles, ProfileStatus{version: version, disposition: disposition, reasonCode: reason})
				profilesOutcomes = append(profilesOutcomes, inspectionpolicy.ProfileOutcome{SourceID: sourceID, ProfileVersion: version, Failure: disposition})
			}
		}
		report.sources = append(report.sources, status)
	}
	coverage, err := bound.ReconcileCoverage(snap, profilesOutcomes)
	if err != nil {
		return incompleteReport(report), ErrIncomplete
	}
	// A policy with no player-facing profile has no inspection evidence. Do not
	// let the empty-outcome case appear complete by vacuous truth.
	report.coverageComplete = len(profilesOutcomes) > 0 && coverage.Complete()
	// No V2 handlers are activated, and default eligibility is intentionally closed.
	report.detectionRun = false
	report.releaseEligible = false
	return report, nil
}

func incompleteReport(report Report) Report {
	report.coverageComplete = false
	report.detectionRun = false
	report.releaseEligible = false
	return report
}
