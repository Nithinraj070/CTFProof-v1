// Package validation coordinates bounded inventory, secure capture, snapshot
// integrity, and the currently supported content inspections.
package validation

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/inspection"
	"ctfproof.local/ctfproof/internal/limits"
	"ctfproof.local/ctfproof/internal/report"
	"ctfproof.local/ctfproof/internal/securefs"
	"ctfproof.local/ctfproof/internal/snapshot"
)

var ErrIncomplete = errors.New("validation is incomplete")

const profileName = "capture-manifest-zip-v0.1"

func emitProgress(progress func(string), code string) {
	if progress != nil {
		progress(code)
	}
}

func fixedResourceLimits() report.ResourceLimits {
	return report.ResourceLimits{
		MaxTreeEntries: limits.MaxTreeEntries, MaxFiles: limits.MaxFiles, MaxDirectories: limits.MaxDirectories,
		MaxFileBytes: limits.MaxFileBytes, MaxSourceBytes: limits.MaxSourceBytes, MaxTextBytes: limits.MaxTextBytes,
		MaxPathDepth: limits.MaxPathDepth, MaxPathBytes: limits.MaxPathBytes, MaxPolicyBytes: limits.MaxManifestBytes,
		MaxYAMLDepth: limits.MaxYAMLDepth, MaxYAMLNodes: limits.MaxYAMLNodes, MaxYAMLAnchors: limits.MaxYAMLAnchors,
		MaxYAMLAliases: limits.MaxYAMLAliases, MaxArchiveCount: limits.MaxArchiveCount,
		MaxArchiveDirectoryBytes: limits.MaxArchiveDirectoryBytes, ArchiveInflateBufferBytes: limits.ArchiveInflateBufferBytes,
		MaxArchiveInputBytes: limits.MaxArchiveInputBytes, MaxTotalArchiveInputBytes: limits.MaxTotalArchiveInputBytes,
		MaxArchiveMembers: limits.MaxArchiveEntries, MaxArchiveEntryOutputBytes: limits.MaxArchiveEntryOutputBytes,
		MaxTotalArchiveOutputBytes: limits.MaxTotalArchiveOutputBytes, MaxArchiveExpansionRatio: limits.MaxArchiveExpansionRatio,
		WorkerMemoryBytes: limits.WorkerMemoryBytes, ArchiveWorkerMemoryBytes: limits.ArchiveWorkerMemoryBytes,
		WorkerCPUTimeNanos: uint64(limits.WorkerCPUTime), OperationDeadlineNanos: uint64(limits.OperationDeadline),
	}
}

func deriveResult(result *report.Result) {
	if result == nil {
		return
	}
	result.SchemaVersion = report.SchemaVersionV1
	result.ToolVersion = report.ToolVersionV1
	result.CoverageComplete = result.Coverage.Complete
	result.BlockerCount, result.WarningCount = 0, 0
	if result.Exposure != nil {
		for _, finding := range result.Exposure.Findings {
			switch finding.Severity {
			case "BLOCKER":
				result.BlockerCount++
			case "WARNING":
				result.WarningCount++
			}
		}
		result.Exposure.ExceptionsUsed, result.Exposure.ExceptionsUnused = 0, 0
		for _, exception := range result.Exposure.Exceptions {
			if exception.Used {
				result.Exposure.ExceptionsUsed++
			} else {
				result.Exposure.ExceptionsUnused++
			}
		}
	}
	result.ArchiveCoverage = report.ArchiveCoverage{Discovered: result.Coverage.ArchiveFilesDiscovered}
	for _, archive := range result.Archives {
		switch archive.Status {
		case "complete":
			result.ArchiveCoverage.Attempted++
			result.ArchiveCoverage.StructurallyValid++
		case "rejected", "unsupported":
			result.ArchiveCoverage.Attempted++
			if archive.Status == "unsupported" {
				result.ArchiveCoverage.Unsupported++
			} else {
				result.ArchiveCoverage.Failed++
			}
		case "incomplete":
			result.ArchiveCoverage.Attempted++
			result.ArchiveCoverage.Incomplete++
		case "not_inspected":
			result.ArchiveCoverage.NotInspected++
		}
	}
	accountedArchives := result.ArchiveCoverage.Attempted + result.ArchiveCoverage.NotInspected
	if accountedArchives < result.ArchiveCoverage.Discovered {
		result.ArchiveCoverage.NotInspected += result.ArchiveCoverage.Discovered - accountedArchives
	}
	result.DetectorSetComplete = exposure.V1DetectorSetComplete()
	result.ReleaseReasons = result.ReleaseReasons[:0]
	if !result.CoverageComplete {
		result.ReleaseReasons = append(result.ReleaseReasons, "coverage_incomplete")
	}
	if !result.Binding.SnapshotVerified {
		result.ReleaseReasons = append(result.ReleaseReasons, "snapshot_binding_unverified")
	}
	if !result.Binding.PolicyVerified {
		result.ReleaseReasons = append(result.ReleaseReasons, "policy_binding_unverified")
	}
	if !result.Binding.ScopeVerified {
		result.ReleaseReasons = append(result.ReleaseReasons, "scope_binding_unverified")
	}
	if !result.DetectorSetComplete || !result.Binding.RuleSetVerified {
		result.ReleaseReasons = append(result.ReleaseReasons, "mandatory_detector_set_unverified")
	}
	if result.Exposure == nil || result.Exposure.DeclaredFlagsCount == 0 {
		result.ReleaseReasons = append(result.ReleaseReasons, "declared_flags_required")
	}
	if result.BlockerCount != 0 {
		result.ReleaseReasons = append(result.ReleaseReasons, "blocker_findings_present")
	}
	result.ReleaseEligible = len(result.ReleaseReasons) == 0
}

type Capability struct {
	snapshot       snapshot.Snapshot
	result         report.Result
	coverage       report.Coverage
	scope          exposure.RootScan
	policyDigest   [32]byte
	scopeDigest    [32]byte
	ruleSetVersion string
	policyBound    bool
	seal           [32]byte
}

type Outcome struct {
	result     report.Result
	capability Capability
}

func (o Outcome) Report() report.Result {
	result := o.result.Clone()
	deriveResult(&result)
	exposure.RedactReportLocations(&result)
	return result
}

func (o Outcome) Capability() (Capability, error) {
	if err := o.capability.verify(); err != nil {
		return Capability{}, ErrIncomplete
	}
	return o.capability, nil
}

func (c Capability) SnapshotDigest() ([32]byte, error) {
	if err := c.verify(); err != nil {
		return [32]byte{}, ErrIncomplete
	}
	return c.snapshot.Digest(), nil
}

// SnapshotForPackaging returns only the captured entries in the verified
// player-facing policy scope. It does not publish or write a package.
func (c Capability) SnapshotForPackaging() (snapshot.Snapshot, error) {
	if !exposure.V1DetectorSetComplete() || !c.policyBound || !c.result.ReleaseEligible || c.verify() != nil {
		return snapshot.Snapshot{}, ErrIncomplete
	}
	ids, err := c.scope.PlayerSourceIDs(c.snapshot)
	if err != nil {
		return snapshot.Snapshot{}, ErrIncomplete
	}
	selected, err := c.snapshot.SelectIDs(ids, limits.MaxSourceBytes)
	if err != nil {
		return snapshot.Snapshot{}, ErrIncomplete
	}
	return selected, nil
}

func (c Capability) verify() error {
	if c.seal == ([32]byte{}) || !c.snapshot.Verify() || !c.coverage.Complete ||
		c.result.Status != report.StatusComplete || !c.result.Coverage.Complete || !c.result.CoverageComplete || c.result.Coverage != c.coverage {
		return ErrIncomplete
	}
	digest := c.snapshot.Digest()
	if c.result.SnapshotSHA256 != hex.EncodeToString(digest[:]) {
		return ErrIncomplete
	}
	if c.policyBound {
		policyDigest, policyErr := c.scope.PolicyDigest()
		scopeDigest, scopeErr := c.scope.ScopeDigest()
		playerIDs, playerErr := c.scope.PlayerSourceIDs(c.snapshot)
		playerSet := make(map[uint32]struct{}, len(playerIDs))
		for _, id := range playerIDs {
			playerSet[id] = struct{}{}
		}
		scopeSources := c.scope.Sources()
		if policyErr != nil || scopeErr != nil || !c.scope.Verify(c.snapshot) || policyDigest != c.policyDigest || scopeDigest != c.scopeDigest ||
			c.result.Binding != (report.BindingStatus{SnapshotVerified: true, PolicyVerified: true, ScopeVerified: true, RuleSetVerified: true}) ||
			c.result.PolicySchemaVersion != exposure.PolicySchemaV1 || c.result.RuleSetVersion != c.ruleSetVersion ||
			c.ruleSetVersion != exposure.PolicyRuleSetV1 || !c.result.DetectorSetComplete || !c.result.ReleaseEligible ||
			c.result.Exposure == nil || !c.scope.HasDeclaredFlags() || c.result.Exposure.DeclaredFlagsCount == 0 ||
			c.result.Exposure.DeclaredFlagsCount != c.scope.DeclaredFlagsCount() || playerErr != nil || len(playerIDs) == 0 ||
			uint64(len(c.result.Exposure.Sources)) != c.snapshot.FileCount() || len(scopeSources) != len(c.result.Exposure.Sources) ||
			c.result.Exposure.Scanned != uint64(len(playerIDs)) || c.result.Exposure.Excluded+uint64(len(playerIDs)) != c.result.Exposure.Discovered ||
			c.result.Exposure.Unsupported != 0 || c.result.Exposure.Failed != 0 || c.result.Exposure.Incomplete != 0 ||
			!c.result.Exposure.DispositionRecordsComplete || !c.result.Exposure.Members.DispositionRecordsComplete ||
			c.result.Exposure.Members.Scanned != c.result.Exposure.Members.Discovered || c.result.Exposure.Members.Unsupported != 0 ||
			c.result.Exposure.Members.Failed != 0 || c.result.Exposure.Members.Incomplete != 0 || c.result.Exposure.Members.UninspectedArchives != 0 {
			return ErrIncomplete
		}
		for i, source := range scopeSources {
			row := c.result.Exposure.Sources[i]
			if row.SourceID != uint32(i+1) || row.Path != source.Location {
				return ErrIncomplete
			}
			if _, player := playerSet[row.SourceID]; player {
				if row.Disposition != "scanned" {
					return ErrIncomplete
				}
			} else if row.Disposition != "excluded" {
				return ErrIncomplete
			}
		}
	} else if c.result.ReleaseEligible {
		return ErrIncomplete
	}
	expected, err := sealCapability(digest, c.coverage, c.result, c.policyDigest, c.scopeDigest, c.ruleSetVersion, c.policyBound)
	if err != nil || !hmac.Equal(c.seal[:], expected[:]) {
		return ErrIncomplete
	}
	return nil
}

// Validate captures and inspects the selected directory under the fixed v0.1
// profile. A successful capability is returned only when every discovered
// file was captured and every file type in this profile was inspected.
func Validate(ctx context.Context, rootPath string) Outcome {
	return validateWithHooks(ctx, rootPath, nil)
}

func validateWithHooks(ctx context.Context, rootPath string, hooks *testHooks) (out Outcome) {
	return validate(ctx, rootPath, nil, hooks)
}

// ValidateWithPolicy runs the exposure profile against explicit owner policy.
// It issues an opaque scoped capability only for a complete, eligible result.
func ValidateWithPolicy(ctx context.Context, rootPath, policyPath string) Outcome {
	return validate(ctx, rootPath, &policyPath, nil)
}

func validate(ctx context.Context, rootPath string, policyPath *string, hooks *testHooks) (out Outcome) {
	return validateInternal(ctx, rootPath, policyPath, nil, nil, nil, hooks)
}

func validateInternal(ctx context.Context, rootPath string, policyPath *string, ownerPolicyInput []byte, discovery *Discovery, progress func(string), hooks *testHooks) (out Outcome) {
	policyMode := policyPath != nil || ownerPolicyInput != nil
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, limits.OperationDeadline)
	defer cancel()
	deadline, _ := ctx.Deadline()
	started := time.Now()
	out.result = report.Result{
		SchemaVersion:       report.SchemaVersionV1,
		ToolVersion:         report.ToolVersionV1,
		Profile:             profileName,
		DetectorSetComplete: exposure.V1DetectorSetComplete(),
		Status:              report.StatusIncomplete,
		Checks:              inspection.Checks(),
		Coverage:            report.Coverage{},
		ResourceLimits:      fixedResourceLimits(),
		Archives:            []report.ArchiveResult{},
		Findings:            make([]report.Finding, 0, 6),
	}
	if policyMode {
		out.result.Profile = "capture-manifest-zip-exposure-v1"
		out.result.Exposure = &report.ExposureSummary{
			Rules:      exposure.MandatoryRuleIDs(),
			Findings:   []report.ExposureFinding{},
			Exceptions: []report.ExceptionAcknowledgement{},
			Sources:    []report.SourceDisposition{},
		}
	}
	if strings.TrimSpace(rootPath) == "" {
		addFinding(&out.result, "ROOT_REQUIRED", "A challenge directory is required.")
		return out
	}
	root, err := securefs.OpenRoot(rootPath)
	if err != nil {
		if errors.Is(err, securefs.ErrUnsupportedPlatform) {
			addFinding(&out.result, "PLATFORM_UNSUPPORTED", "Secure validation is available only on the tested Windows backend.")
		} else {
			addFinding(&out.result, "ROOT_UNAVAILABLE", "The challenge directory could not be securely opened.")
		}
		return out
	}
	closed := false
	defer func() {
		if !closed {
			if closeErr := root.Close(); closeErr != nil {
				addFinding(&out.result, "ROOT_CLOSE_FAILED", "Secure source handles could not be closed cleanly.")
				out.result.Status = report.StatusIncomplete
				out.result.Coverage.Complete = false
				out.capability = Capability{}
			}
		}
	}()
	var ownerPolicy []byte
	if policyPath != nil {
		ownerPolicy, err = root.ReadOutsideFile(*policyPath, limits.MaxManifestBytes)
		if err != nil || len(ownerPolicy) == 0 {
			addFinding(&out.result, "POLICY_UNAVAILABLE", "The owner policy could not be securely read outside the challenge directory within the policy size limit.")
			return out
		}
	}
	if ownerPolicyInput != nil {
		if len(ownerPolicyInput) == 0 || uint64(len(ownerPolicyInput)) > limits.MaxManifestBytes {
			addFinding(&out.result, "POLICY_UNAVAILABLE", "The owner policy could not be securely read within the policy size limit.")
			return out
		}
		ownerPolicy = append([]byte(nil), ownerPolicyInput...)
	}

	emitProgress(progress, "inventory")
	candidates, coverage, inventoryFindings, inventoryComplete := inventory(ctx, root, hooks)
	out.result.Coverage = coverage
	appendFindings(&out.result, inventoryFindings)
	if policyMode && out.result.Exposure != nil {
		out.result.Exposure.Discovered = coverage.FilesDiscovered
		out.result.Exposure.Incomplete = coverage.FilesDiscovered
	}
	if hooks != nil && hooks.afterInventory != nil {
		hooks.afterInventory()
	}
	if discovery != nil && !discovery.matchesInventory(root, candidates) {
		addFinding(&out.result, "INVENTORY_STALE", "The source inventory changed after preview; rediscover and validate again.")
		out.result.Coverage.UnknownFiles = coverage.FilesDiscovered
		return out
	}
	emitProgress(progress, "snapshot")
	captured := make([]securefs.CapturedFile, 0, len(candidates))
	captureComplete := inventoryComplete
	for _, name := range candidates {
		if ctx.Err() != nil {
			captureComplete = false
			addFinding(&out.result, "DEADLINE_OR_CANCELLATION", "Capture did not finish within the operation budget.")
			out.result.Coverage.UnknownFiles++
			break
		}
		remaining := limits.MaxSourceBytes - out.result.Coverage.SourceBytes
		captureLimit := limits.MaxFileBytes
		if remaining < captureLimit {
			captureLimit = remaining
		}
		if hooks != nil && hooks.beforeCapture != nil {
			hooks.beforeCapture(name)
		}
		item, captureErr := root.Capture(name, captureLimit)
		if captureErr != nil {
			captureComplete = false
			out.result.Coverage.RejectedFiles++
			if errors.Is(captureErr, securefs.ErrTooLarge) {
				addFinding(&out.result, "SOURCE_BYTE_LIMIT", "A source file exceeded the configured byte budget.")
			} else if errors.Is(captureErr, securefs.ErrReparsePoint) {
				addFinding(&out.result, "REPARSE_POINT_REJECTED", "A source path resolved to a reparse point during capture.")
			} else {
				addFinding(&out.result, "SOURCE_CAPTURE_FAILED", "A source changed or became inaccessible during capture.")
			}
			continue
		}
		if discovery != nil {
			fp, exists := discovery.fingerprints[name]
			if !exists || !fp.Equal(item.Fingerprint()) {
				captureComplete = false
				out.result.Coverage.RejectedFiles++
				addFinding(&out.result, "INVENTORY_STALE", "A source file changed after preview; rediscover and validate again.")
				continue
			}
		}
		size := item.Size()
		if size > limits.MaxFileBytes || out.result.Coverage.SourceBytes > limits.MaxSourceBytes-size {
			captureComplete = false
			out.result.Coverage.RejectedFiles++
			addFinding(&out.result, "SOURCE_BYTE_LIMIT", "Captured bytes exceeded the configured source budget.")
			continue
		}
		out.result.Coverage.SourceBytes += size
		out.result.Coverage.FilesCaptured++
		captured = append(captured, item)
		if hooks != nil && hooks.afterCapture != nil {
			hooks.afterCapture(name)
		}
	}
	if closeErr := root.Close(); closeErr != nil {
		closed = true
		addFinding(&out.result, "ROOT_CLOSE_FAILED", "Secure source handles could not be closed cleanly.")
		return out
	}
	closed = true
	if !captureComplete {
		out.result.Coverage.UnknownFiles = max(out.result.Coverage.UnknownFiles,
			out.result.Coverage.FilesDiscovered-out.result.Coverage.FilesCaptured)
	}
	if len(captured) == 0 {
		addFinding(&out.result, "SNAPSHOT_EMPTY", "No supported regular files were captured.")
		if out.result.Coverage.FilesDiscovered == 0 {
			addFinding(&out.result, "MANIFEST_MISSING", "A root challenge.yml or challenge.yaml manifest is required.")
		}
		return out
	}
	snap, snapErr := snapshot.New(captured, limits.MaxSourceBytes)
	if snapErr != nil {
		addFinding(&out.result, "SNAPSHOT_INTEGRITY_FAILED", "Captured bytes failed snapshot integrity checks.")
		return out
	}
	digest := snap.Digest()
	out.result.SnapshotSHA256 = hex.EncodeToString(digest[:])
	out.result.Binding.SnapshotVerified = snap.Verify()
	var inspectionCoverage report.Coverage
	var archiveResults []report.ArchiveResult
	var inspectionFindings []report.Finding
	var inspectionComplete bool
	var validatedScope *exposure.RootScan
	if !policyMode {
		inspectionCoverage, archiveResults, inspectionFindings, inspectionComplete = inspection.Inspect(ctx, snap, out.result.Coverage)
	} else {
		if !inventoryComplete || !captureComplete {
			out.result.Exposure.Incomplete = out.result.Coverage.FilesDiscovered
			addFinding(&out.result, "POLICY_SCOPE_UNKNOWN", "Release scope could not be verified against an incomplete snapshot.")
			return out
		}
		emitProgress(progress, "policy_content")
		scope, err := exposure.InspectRootText(ctx, snap, ownerPolicy)
		if err != nil {
			out.result.Exposure.Incomplete = snap.FileCount()
			out.result.Coverage.UnknownFiles = snap.FileCount()
			addFinding(&out.result, "POLICY_OR_EXPOSURE_INCOMPLETE", "The policy, declared scope, or trusted exposure worker did not validate.")
			return out
		}
		validatedScope = &scope
		policyDigest, policyErr := scope.PolicyDigest()
		scopeDigest, scopeErr := scope.ScopeDigest()
		out.result.Binding.SnapshotVerified = snap.Verify()
		out.result.Binding.PolicyVerified = policyErr == nil && policyDigest != ([32]byte{})
		out.result.Binding.ScopeVerified = scopeErr == nil && scope.Verify(snap) && scopeDigest != ([32]byte{})
		out.result.PolicySchemaVersion = exposure.PolicySchemaV1
		out.result.RuleSetVersion = scope.RuleSetVersion()
		out.result.DetectorSetComplete = exposure.V1DetectorSetComplete()
		out.result.Binding.RuleSetVerified = out.result.DetectorSetComplete && out.result.RuleSetVersion == exposure.PolicyRuleSetV1
		out.result.Exposure.DeclaredFlagsCount = scope.DeclaredFlagsCount()
		out.result.Exposure.Findings = append(out.result.Exposure.Findings, scope.Findings()...)
		out.result.Exposure.Exceptions = scope.Exceptions()
		inspectionCoverage, archiveResults, inspectionFindings, inspectionComplete =
			inspection.InspectScopedProgress(ctx, snap, out.result.Coverage, scope, ownerPolicy, out.result.Exposure, progress)
	}
	out.result.Coverage = inspectionCoverage
	out.result.Archives = archiveResults
	appendFindings(&out.result, inspectionFindings)
	snapshotValid := snap.Verify()
	complete := inventoryComplete && captureComplete && inspectionComplete && ctx.Err() == nil && time.Now().Before(deadline) && snapshotValid
	if policyMode && (out.result.Exposure == nil || !out.result.Exposure.DispositionRecordsComplete ||
		!out.result.Binding.SnapshotVerified || !out.result.Binding.PolicyVerified || !out.result.Binding.ScopeVerified ||
		!out.result.Binding.RuleSetVerified) {
		complete = false
	}
	if !snapshotValid {
		complete = false
		addFinding(&out.result, "SNAPSHOT_INTEGRITY_FAILED", "Captured bytes failed snapshot integrity checks.")
	}
	if ctx.Err() != nil || !time.Now().Before(deadline) || time.Since(started) >= limits.OperationDeadline {
		complete = false
		addFinding(&out.result, "DEADLINE_EXCEEDED", "Validation exceeded its time budget.")
	}
	out.result.Coverage.Complete = complete
	if complete {
		emitProgress(progress, "report")
		out.result.Status = report.StatusComplete
		emitProgress(progress, "eligibility")
		deriveResult(&out.result)
		if policyMode && !out.result.ReleaseEligible {
			return out
		}
		capability, sealErr := newBoundCapability(snap, out.result, validatedScope)
		if sealErr != nil {
			out.result.Status = report.StatusIncomplete
			out.result.Coverage.Complete = false
			addFinding(&out.result, "CAPABILITY_SEAL_FAILED", "Validation authorization could not be created safely.")
			return out
		}
		if ctx.Err() != nil || !time.Now().Before(deadline) || time.Since(started) >= limits.OperationDeadline {
			out.result.Status = report.StatusIncomplete
			out.result.Coverage.Complete = false
			addFinding(&out.result, "DEADLINE_EXCEEDED", "Validation exceeded its time budget before authorization could be returned.")
			return out
		}
		out.capability = capability
		if ctx.Err() != nil || !time.Now().Before(deadline) || time.Since(started) >= limits.OperationDeadline {
			out.capability = Capability{}
			out.result.Status = report.StatusIncomplete
			out.result.Coverage.Complete = false
			addFinding(&out.result, "DEADLINE_EXCEEDED", "Validation exceeded its time budget before authorization could be returned.")
		}
	}
	return out
}

func newBoundCapability(snap snapshot.Snapshot, result report.Result, scope *exposure.RootScan) (Capability, error) {
	digest := snap.Digest()
	capability := Capability{snapshot: snap, result: result.Clone(), coverage: result.Coverage}
	if scope != nil {
		capability.scope = *scope
		capability.policyBound = true
		var err error
		capability.policyDigest, err = scope.PolicyDigest()
		if err != nil {
			return Capability{}, ErrIncomplete
		}
		capability.scopeDigest, err = scope.ScopeDigest()
		if err != nil {
			return Capability{}, ErrIncomplete
		}
		capability.ruleSetVersion = scope.RuleSetVersion()
	}
	seal, err := sealCapability(digest, capability.coverage, capability.result, capability.policyDigest, capability.scopeDigest, capability.ruleSetVersion, capability.policyBound)
	if err != nil {
		return Capability{}, err
	}
	capability.seal = seal
	if err := capability.verify(); err != nil {
		return Capability{}, err
	}
	return capability, nil
}

var (
	keyOnce sync.Once
	sealKey [32]byte
	keyErr  error
)

func sealCapability(digest [32]byte, coverage report.Coverage, result report.Result, policyDigest, scopeDigest [32]byte, ruleSetVersion string, policyBound bool) ([32]byte, error) {
	keyOnce.Do(func() {
		_, keyErr = rand.Read(sealKey[:])
	})
	if keyErr != nil {
		return [32]byte{}, ErrIncomplete
	}
	claims := struct {
		Digest         string          `json:"digest"`
		Coverage       report.Coverage `json:"coverage"`
		Result         report.Result   `json:"result"`
		PolicyDigest   string          `json:"policy_digest"`
		ScopeDigest    string          `json:"scope_digest"`
		RuleSetVersion string          `json:"rule_set_version"`
		PolicyBound    bool            `json:"policy_bound"`
	}{Digest: hex.EncodeToString(digest[:]), Coverage: coverage, Result: result, PolicyDigest: hex.EncodeToString(policyDigest[:]),
		ScopeDigest: hex.EncodeToString(scopeDigest[:]), RuleSetVersion: ruleSetVersion, PolicyBound: policyBound}
	encoded, err := json.Marshal(claims)
	if err != nil {
		return [32]byte{}, ErrIncomplete
	}
	mac := hmac.New(sha256.New, sealKey[:])
	_, _ = mac.Write(encoded)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out, nil
}

func addFinding(result *report.Result, code, message string) {
	for _, existing := range result.Findings {
		if existing.Code == code {
			return
		}
	}
	result.Findings = append(result.Findings, report.Finding{Code: code, Severity: "error", Message: message})
}

func appendFindings(result *report.Result, findings []report.Finding) {
	for _, item := range findings {
		addFinding(result, item.Code, item.Message)
	}
}
