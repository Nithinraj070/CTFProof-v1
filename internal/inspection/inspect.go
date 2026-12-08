// Package inspection performs the bounded content and ZIP-structure checks in
// the current profile. Unsupported formats remain unknown and incomplete.
package inspection

import (
	"bytes"
	"context"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"ctfproof.local/ctfproof/internal/archive"
	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/limits"
	"ctfproof.local/ctfproof/internal/manifest"
	"ctfproof.local/ctfproof/internal/report"
	"ctfproof.local/ctfproof/internal/snapshot"
)

var checks = []string{"snapshot-sha256", "manifest-data-only-structure", "text-utf8", "strict-zip-structure", "archive-stream-accounting"}

func Checks() []string { return append([]string(nil), checks...) }

func Inspect(ctx context.Context, snap snapshot.Snapshot, coverage report.Coverage) (report.Coverage, []report.ArchiveResult, []report.Finding, bool) {
	return inspect(ctx, snap, coverage, nil, nil, nil)
}

func InspectScoped(ctx context.Context, snap snapshot.Snapshot, coverage report.Coverage, scope exposure.RootScan, policy []byte, summary *report.ExposureSummary) (report.Coverage, []report.ArchiveResult, []report.Finding, bool) {
	return InspectScopedProgress(ctx, snap, coverage, scope, policy, summary, nil)
}

// InspectScopedProgress is equivalent to InspectScoped and reports only
// phases at the point their corresponding work begins.
func InspectScopedProgress(ctx context.Context, snap snapshot.Snapshot, coverage report.Coverage, scope exposure.RootScan, policy []byte, summary *report.ExposureSummary, progress func(string)) (report.Coverage, []report.ArchiveResult, []report.Finding, bool) {
	if !scope.Verify(snap) || summary == nil {
		return coverage, nil, []report.Finding{finding("POLICY_SCOPE_INVALID", "The exposure scope could not be verified.")}, false
	}
	return inspectWithProgress(ctx, snap, coverage, &scope, policy, summary, progress)
}

func inspect(ctx context.Context, snap snapshot.Snapshot, coverage report.Coverage, scope *exposure.RootScan, policy []byte, summary *report.ExposureSummary) (report.Coverage, []report.ArchiveResult, []report.Finding, bool) {
	return inspectWithProgress(ctx, snap, coverage, scope, policy, summary, nil)
}

func inspectWithProgress(ctx context.Context, snap snapshot.Snapshot, coverage report.Coverage, scope *exposure.RootScan, policy []byte, summary *report.ExposureSummary, progress func(string)) (report.Coverage, []report.ArchiveResult, []report.Finding, bool) {
	findings := make([]report.Finding, 0, 4)
	archives := make([]report.ArchiveResult, 0, 4)
	entries, err := snap.Entries()
	if err != nil {
		return coverage, archives, []report.Finding{finding("SNAPSHOT_INVALID", "Captured snapshot failed its integrity check.")}, false
	}
	var sources []exposure.RootSource
	var archiveAllowance exposure.ContentAllowance
	var policyDigest [32]byte
	if scope != nil {
		sources = scope.Sources()
		if uint64(len(sources)) > limits.MaxFiles {
			return coverage, nil, []report.Finding{finding("POLICY_SCOPE_INVALID", "The exposure scope exceeds the fixed file limit.")}, false
		}
		summary.Discovered = uint64(len(sources))
		archiveAllowance = scope.ContentAllowance()
		policyDigest, err = scope.PolicyDigest()
		if err != nil {
			return coverage, nil, []report.Finding{finding("POLICY_SCOPE_INVALID", "The exposure scope could not be verified.")}, false
		}
	}
	bytesDiscoveredOverflow := false
	for i, entry := range entries {
		if !isArchiveFile(entry.Name()) || scope != nil && sources[i].Status == exposure.RootExcluded {
			continue
		}
		coverage.ArchiveFilesDiscovered++
		size := entry.Size()
		if coverage.ArchiveBytesDiscovered > ^uint64(0)-size {
			coverage.ArchiveBytesDiscovered = ^uint64(0)
			bytesDiscoveredOverflow = true
		} else {
			coverage.ArchiveBytesDiscovered += size
		}
	}
	textBudget := exposure.NewBudget()
	var manifestCount uint64
	var archiveOrdinal uint64
	archiveInspectionFailed := false
	sourceOverrides := make(map[uint32]sourceOverride)
	var excluded uint64
	complete := !bytesDiscoveredOverflow
	if bytesDiscoveredOverflow {
		appendFinding(&findings, finding("ARCHIVE_ACCOUNTING_OVERFLOW", "Archive input accounting exceeded its integer range."))
	}
	for i, entry := range entries {
		name := entry.Name()
		location := name
		var disposition exposure.RootStatus
		if scope != nil {
			source := sources[i]
			location, disposition = source.Location, source.Status
			if disposition == exposure.RootExcluded {
				excluded++
				// Manifest structure is a separate validation check. It does not
				// put an excluded manifest into player-facing exposure scope.
				if !isRootManifest(name) {
					continue
				}
			}
		}
		if ctx.Err() != nil {
			complete = false
			appendFinding(&findings, finding("DEADLINE_EXCEEDED", "Inspection exceeded its time budget."))
			if scope != nil {
				sourceOverrides[uint32(i+1)] = sourceOverride{disposition: "incomplete", reason: "operation_cancelled_before_validation"}
			}
			if isArchiveFile(entry.Name()) {
				archives = append(archives, scopedArchiveResult(location, uint32(i+1), "incomplete", "not_inspected", "operation_deadline_or_cancelled", "Inspection did not begin before the operation deadline.", entry.Size(), archive.Stats{}))
				if summary != nil {
					summary.Incomplete++
					summary.Members.UninspectedArchives++
				}
			}
			continue
		}
		if scope != nil {
			switch disposition {
			case exposure.RootScanned, exposure.RootExcluded:
				if !isRootManifest(name) {
					coverage.FilesInspected++
					continue
				}
			case exposure.RootArchivePending:
				// Count archive coverage after validating all member dispositions.
			case exposure.RootUnsupported:
				complete = false
				coverage.UnsupportedFiles++
				appendFinding(&findings, finding("UNSUPPORTED_FILE_TYPE", "A selected file format is outside the text inspection profile."))
				continue
			default:
				complete = false
				coverage.RejectedFiles++
				if disposition == exposure.RootFailed {
					appendFinding(&findings, finding("TEXT_UNSUPPORTED_ENCODING", "A selected file was not valid UTF-8 text."))
				} else {
					appendFinding(&findings, finding("TEXT_INSPECTION_LIMIT", "A selected file could not be fully scanned within the inspection limits."))
				}
				continue
			}
		}
		data := entry.Bytes()
		switch {
		case isArchiveFile(name):
			archiveOrdinal++
			if archiveInspectionFailed {
				complete = false
				archives = append(archives, scopedArchiveResult(location, uint32(i+1), "incomplete", "not_inspected", "prior_archive_incomplete", "Inspection stopped after an earlier archive failure to preserve aggregate budget accounting.", uint64(len(data)), archive.Stats{}))
				if summary != nil {
					summary.Incomplete++
					summary.Members.UninspectedArchives++
				}
				continue
			}
			var content *archive.ContentRequest
			if scope != nil {
				content = &archive.ContentRequest{Policy: policy, Digest: policyDigest, SourceID: uint32(i + 1), Location: location, Allowance: archiveAllowance}
			}
			if progress != nil {
				if content != nil {
					progress("archives_content")
				} else {
					progress("archives")
				}
			}
			result, members, ok := inspectArchive(ctx, location, data, &coverage, archiveOrdinal, content)
			result.SourceID = uint32(i + 1)
			result.ExposureDisposition = archiveDisposition(result.Status)
			archives = append(archives, result)
			if !ok {
				archiveInspectionFailed = true
				complete = false
				if result.Status == "unsupported" {
					coverage.UnsupportedFiles++
				} else {
					coverage.RejectedFiles++
				}
				appendFinding(&findings, finding("ARCHIVE_INSPECTION_INCOMPLETE", result.Reason))
				if summary != nil {
					summary.Members.UninspectedArchives++
					if result.Status == "rejected" {
						summary.Failed++
					} else {
						summary.Incomplete++
					}
				}
				continue
			}
			if content != nil {
				archiveAllowance = members.Allowance
				scope.MarkArchiveAcknowledgements(exposure.SourceID(content.SourceID), members.Members, summary.Exceptions)
				if uint64(len(members.Members)) != uint64(result.Entries) {
					archives[len(archives)-1].ExposureDisposition = "incomplete"
					complete = false
					summary.Members.UninspectedArchives++
					summary.Incomplete++
					appendFinding(&findings, finding("ARCHIVE_CONTENT_INCOMPLETE", "The trusted archive worker did not return one disposition for every validated member."))
					continue
				}
				if !recordMemberCoverage(summary, members.Members, location) {
					result.ExposureDisposition = "incomplete"
					archives[len(archives)-1].ExposureDisposition = "incomplete"
					complete = false
					summary.Incomplete++
					appendFinding(&findings, finding("ARCHIVE_CONTENT_INCOMPLETE", "At least one ZIP member could not be fully inspected for exposure."))
					continue
				}
				if summary.Scanned < limits.MaxFiles {
					summary.Scanned++
				} else {
					complete = false
					summary.Incomplete++
				}
			}
			coverage.FilesInspected++
		case isRootManifest(name):
			if progress != nil {
				progress("manifest")
			}
			manifestCount++
			coverage.ManifestDocuments++
			if manifestCount > 1 {
				complete = false
				coverage.RejectedFiles++
				sourceOverrides[uint32(i+1)] = sourceOverride{disposition: "failed", reason: "duplicate_root_manifest"}
				appendFinding(&findings, finding("DUPLICATE_MANIFEST", "More than one root manifest was found."))
				continue
			}
			parsed, parseErr := manifest.Parse(ctx, data)
			if parseErr != nil {
				complete = false
				coverage.RejectedFiles++
				sourceOverrides[uint32(i+1)] = sourceOverride{disposition: "failed", reason: "manifest_invalid"}
				appendFinding(&findings, finding("MANIFEST_INVALID", "The root manifest is malformed, unsupported, or exceeded a parser limit."))
				continue
			}
			coverage.ManifestNodes += uint64(parsed.Nodes)
			if disposition != exposure.RootExcluded {
				coverage.FilesInspected++
			}
		case isTextFile(name):
			if progress != nil {
				progress("content")
			}
			if !textBudget.TryReserve(uint64(len(data))) {
				complete = false
				coverage.RejectedFiles++
				appendFinding(&findings, finding("TEXT_BUDGET_EXCEEDED", "The aggregate text inspection budget was exceeded."))
				continue
			}
			if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
				complete = false
				coverage.RejectedFiles++
				appendFinding(&findings, finding("TEXT_UNSUPPORTED_ENCODING", "A supported text file was not valid UTF-8 text."))
				continue
			}
			coverage.FilesInspected++
		default:
			complete = false
			coverage.UnsupportedFiles++
			appendFinding(&findings, finding("UNSUPPORTED_FILE_TYPE", "A captured file format is outside the current inspection profile."))
		}
	}
	coverage.TextBytes = textBudget.Used()
	if scope != nil {
		coverage.TextBytes = archiveAllowance.Text.Used()
		finalizeSourceCoverage(scope, archives, sourceOverrides, summary)
		if !summary.DispositionRecordsComplete || summary.Scanned+summary.Excluded != summary.Discovered ||
			summary.Unsupported != 0 || summary.Failed != 0 || summary.Incomplete != 0 ||
			!summary.Members.DispositionRecordsComplete || summary.Members.Scanned != summary.Members.Discovered || summary.Members.Unsupported != 0 ||
			summary.Members.Failed != 0 || summary.Members.Incomplete != 0 || summary.Members.UninspectedArchives != 0 ||
			summary.Members.Discovered != coverage.ArchiveEntriesValidated || uint64(len(archives)) != coverage.ArchiveFilesDiscovered {
			complete = false
		}
	}
	if manifestCount == 0 {
		complete = false
		appendFinding(&findings, finding("MANIFEST_MISSING", "A root challenge.yml or challenge.yaml manifest is required."))
	}
	unknown := coverage.FilesDiscovered
	if coverage.FilesInspected+excluded <= coverage.FilesDiscovered {
		unknown = coverage.FilesDiscovered - coverage.FilesInspected - excluded
	}
	if unknown > coverage.UnknownFiles {
		coverage.UnknownFiles = unknown
	}
	if coverage.FilesCaptured != coverage.FilesDiscovered || coverage.FilesInspected+excluded != coverage.FilesDiscovered || coverage.UnknownSubtrees != 0 || coverage.UnknownPaths != 0 {
		complete = false
	}
	coverage.Complete = complete
	return coverage, archives, findings, complete
}

func archiveDisposition(status string) string {
	switch status {
	case "complete":
		return "scanned"
	case "unsupported":
		return "unsupported"
	case "rejected":
		return "failed"
	default:
		return "incomplete"
	}
}

func scopedArchiveResult(name string, sourceID uint32, disposition, status, code, reason string, size uint64, stats archive.Stats) report.ArchiveResult {
	result := archiveResult(name, status, code, reason, size, stats)
	result.SourceID = sourceID
	result.ExposureDisposition = disposition
	return result
}

type sourceOverride struct {
	disposition string
	reason      string
}

func finalizeSourceCoverage(scope *exposure.RootScan, archives []report.ArchiveResult, sourceOverrides map[uint32]sourceOverride, summary *report.ExposureSummary) {
	if scope == nil || summary == nil {
		return
	}
	sources := scope.Sources()
	summary.Scanned, summary.Excluded, summary.Unsupported, summary.Failed, summary.Incomplete = 0, 0, 0, 0, 0
	summary.Sources = make([]report.SourceDisposition, 0, len(sources))
	valid := uint64(len(sources)) == summary.Discovered && uint64(len(sources)) <= limits.MaxFiles
	byID := make(map[uint32]report.ArchiveResult, len(archives))
	for _, item := range archives {
		if item.SourceID != 0 {
			if _, duplicate := byID[item.SourceID]; duplicate {
				valid = false
			}
			byID[item.SourceID] = item
		}
	}
	for i, source := range sources {
		id := uint32(i + 1)
		disposition, reason := "incomplete", "source_disposition_unknown"
		if override, overridden := sourceOverrides[id]; overridden {
			disposition, reason = override.disposition, override.reason
		} else {
			switch source.Status {
			case exposure.RootScanned:
				disposition, reason = "scanned", ""
			case exposure.RootExcluded:
				disposition, reason = "excluded", "author_only_policy_exclusion"
			case exposure.RootUnsupported:
				disposition, reason = "unsupported", "unsupported_selected_content"
			case exposure.RootFailed:
				disposition, reason = "failed", "selected_content_inspection_failed"
			case exposure.RootArchivePending:
				if item, ok := byID[id]; ok {
					disposition, reason = item.ExposureDisposition, item.FailureCode
					if disposition == "" {
						disposition, reason = archiveDisposition(item.Status), item.FailureCode
					}
					if disposition == "incomplete" && item.Status == "complete" {
						reason = "member_content_incomplete"
					}
				} else {
					valid = false
				}
			default:
				valid = false
			}
		}
		switch disposition {
		case "scanned":
			summary.Scanned++
		case "excluded":
			summary.Excluded++
		case "unsupported":
			summary.Unsupported++
		case "failed":
			summary.Failed++
		case "incomplete":
			summary.Incomplete++
		default:
			disposition, reason = "incomplete", "source_disposition_invalid"
			summary.Incomplete++
			valid = false
		}
		summary.Sources = append(summary.Sources, report.SourceDisposition{SourceID: id, Path: source.Location, Disposition: disposition, Reason: reason})
	}
	summary.DispositionRecordsComplete = valid && len(summary.Sources) == len(sources)
	summary.Members.DispositionRecordsComplete = summary.Members.UninspectedArchives == 0 &&
		uint64(len(summary.Members.Items)) == summary.Members.Discovered
	used, unused := uint64(0), uint64(0)
	for _, exception := range summary.Exceptions {
		if exception.Used {
			used++
		} else {
			unused++
		}
	}
	summary.ExceptionsUsed, summary.ExceptionsUnused = used, unused
}

func recordMemberCoverage(summary *report.ExposureSummary, members []exposure.MemberScan, archiveLocation string) bool {
	complete := true
	for _, member := range members {
		if summary.Members.Discovered >= limits.MaxArchiveEntries {
			complete = false
			break
		}
		summary.Members.Discovered++
		summary.Findings = append(summary.Findings, member.Findings...)
		disposition, reason := "incomplete", "member_disposition_unknown"
		switch member.Status {
		case exposure.RootScanned:
			summary.Members.Scanned++
			disposition, reason = "scanned", ""
		case exposure.RootUnsupported:
			summary.Members.Unsupported++
			disposition, reason = "unsupported", "unsupported_member_type"
		case exposure.RootFailed:
			summary.Members.Failed++
			disposition, reason = "failed", "member_content_invalid"
		default:
			summary.Members.Incomplete++
		}
		if disposition != "scanned" {
			complete = false
		}
		summary.Members.Items = append(summary.Members.Items, report.MemberDisposition{
			Archive: archiveLocation, Member: exposure.Redacted, Disposition: disposition, Reason: reason,
		})
	}
	return complete
}

func inspectArchive(ctx context.Context, name string, data []byte, coverage *report.Coverage, ordinal uint64, content *archive.ContentRequest) (report.ArchiveResult, archive.ContentResult, bool) {
	inputBytes := uint64(len(data))
	result := report.ArchiveResult{Name: name, InputBytes: inputBytes}
	fail := func(status string, code archive.FailureCode, reason string) (report.ArchiveResult, archive.ContentResult, bool) {
		result.Status = status
		result.FailureCode = code.String()
		result.Reason = reason
		return result, archive.ContentResult{}, false
	}
	if ordinal > limits.MaxArchiveCount {
		return fail("incomplete", archive.FailureResourceLimit, "The release exceeded its archive-count limit.")
	}
	if coverage.ArchiveBytesDiscovered > limits.MaxTotalArchiveInputBytes {
		return fail("incomplete", archive.FailureResourceLimit, "The release exceeded its aggregate archive-input limit.")
	}
	if inputBytes == 0 || inputBytes > limits.MaxArchiveInputBytes {
		return fail("incomplete", archive.FailureResourceLimit, "The archive exceeded its per-archive input limit.")
	}
	if coverage.ArchiveInputBytes > limits.MaxTotalArchiveInputBytes || inputBytes > limits.MaxTotalArchiveInputBytes-coverage.ArchiveInputBytes {
		return fail("incomplete", archive.FailureResourceLimit, "The release exceeded its aggregate archive-input limit.")
	}
	if coverage.ArchiveEntriesValidated > limits.MaxArchiveEntries || coverage.ArchiveDecompressedBytes > limits.MaxTotalArchiveOutputBytes {
		return fail("incomplete", archive.FailureResourceLimit, "The release archive budget state exceeded its fixed limit.")
	}
	remainingCPU := limits.WorkerCPUTime - time.Duration(min(coverage.ArchiveWorkerCPUTimeNanos, uint64(limits.WorkerCPUTime.Nanoseconds())))
	if remainingCPU <= 0 {
		return fail("incomplete", archive.FailureResourceLimit, "The release exceeded its aggregate archive-worker CPU budget.")
	}
	coverage.ArchiveInputBytes += inputBytes
	coverage.ArchiveFilesInspected++
	allowance := archive.Allowance{
		RemainingEntries:   uint32(limits.MaxArchiveEntries - coverage.ArchiveEntriesValidated),
		EntryOutputLimit:   limits.MaxArchiveEntryOutputBytes,
		RemainingOutput:    limits.MaxTotalArchiveOutputBytes - coverage.ArchiveDecompressedBytes,
		PriorCompressed:    coverage.ArchiveCompressedBytes,
		PriorOutput:        coverage.ArchiveDecompressedBytes,
		RemainingWorkerCPU: remainingCPU,
	}
	var stats archive.Stats
	var failure archive.FailureCode
	var workerCPU time.Duration
	var contentResult archive.ContentResult
	if content == nil {
		stats, failure, workerCPU = archive.Inspect(ctx, data, allowance)
	} else {
		stats, failure, workerCPU, contentResult = archive.InspectContent(ctx, data, allowance, *content)
	}
	if workerCPU < 0 || uint64(workerCPU.Nanoseconds()) > ^uint64(0)-coverage.ArchiveWorkerCPUTimeNanos {
		return fail("incomplete", archive.FailureWorker, "The archive worker CPU metric was invalid or overflowed.")
	}
	coverage.ArchiveWorkerCPUTimeNanos += uint64(workerCPU.Nanoseconds())
	if coverage.ArchiveWorkerCPUTimeNanos > uint64(limits.WorkerCPUTime.Nanoseconds()) {
		return fail("incomplete", archive.FailureWorker, "The archive worker exceeded the aggregate CPU budget.")
	}
	if failure != archive.FailureNone {
		status := "rejected"
		if failure == archive.FailureUnsupported || failure == archive.FailureNestedArchive {
			status = "unsupported"
		} else if failure == archive.FailureWorker || failure == archive.FailureWorkerTimeout || failure == archive.FailureWorkerUnavailable || failure == archive.FailureResourceLimit {
			status = "incomplete"
		}
		return fail(status, failure, archiveFailureReason(failure))
	}
	archiveExpansionLimit, archiveRatioValid := ratioOutputLimit(stats.CompressedPayloadBytes, limits.MaxArchiveExpansionRatio)
	if stats.EntryCount > uint32(limits.MaxArchiveEntries-coverage.ArchiveEntriesValidated) ||
		stats.CompressedPayloadBytes > inputBytes ||
		stats.DecompressedBytes > limits.MaxTotalArchiveOutputBytes-coverage.ArchiveDecompressedBytes ||
		(stats.EntryCount == 0 && stats.CompressedPayloadBytes != 0) || !archiveRatioValid || stats.DecompressedBytes > archiveExpansionLimit ||
		stats.CompressedPayloadBytes > ^uint64(0)-coverage.ArchiveCompressedBytes {
		return fail("incomplete", archive.FailureWorker, "The worker returned metrics outside the parent-computed release budget.")
	}
	combinedCompressed := coverage.ArchiveCompressedBytes + stats.CompressedPayloadBytes
	if coverage.ArchiveDecompressedBytes > ^uint64(0)-stats.DecompressedBytes {
		return fail("incomplete", archive.FailureWorker, "The worker returned overflowing release metrics.")
	}
	combinedOutput := coverage.ArchiveDecompressedBytes + stats.DecompressedBytes
	maxOutput, validRatio := ratioOutputLimit(combinedCompressed, limits.MaxArchiveExpansionRatio)
	if !validRatio || combinedOutput > maxOutput {
		return fail("incomplete", archive.FailureWorker, "The worker returned metrics outside the aggregate expansion limit.")
	}
	coverage.ArchiveFilesValidated++
	coverage.ArchiveEntriesValidated += uint64(stats.EntryCount)
	coverage.ArchiveCompressedBytes = combinedCompressed
	coverage.ArchiveDecompressedBytes = combinedOutput
	result.Status = "complete"
	result.Entries = stats.EntryCount
	result.CompressedBytes = stats.CompressedPayloadBytes
	result.DecompressedBytes = stats.DecompressedBytes
	return result, contentResult, true
}

func archiveFailureReason(code archive.FailureCode) string {
	switch code {
	case archive.FailureMalformed:
		return "The ZIP structure is malformed or ambiguous."
	case archive.FailureUnsupported:
		return "The archive uses a ZIP feature outside the supported profile."
	case archive.FailureUnsafePath:
		return "The archive contains a member path outside the safe path profile."
	case archive.FailureConflictingPaths:
		return "Archive member paths conflict under Windows name comparison."
	case archive.FailureChecksum:
		return "A member CRC, compressed range, or actual size did not validate."
	case archive.FailureResourceLimit:
		return "The archive exceeded a fixed input, entry, output, or expansion budget."
	case archive.FailureNestedArchive:
		return "Nested archives are not inspected by this release profile."
	case archive.FailureWorkerTimeout:
		return "The trusted archive worker exceeded its deadline."
	case archive.FailureWorkerUnavailable:
		return "The trusted Windows archive worker is unavailable on this platform."
	default:
		return "The trusted archive worker failed; no fallback parser was used."
	}
}

func archiveResult(name, status, code, reason string, size uint64, stats archive.Stats) report.ArchiveResult {
	return report.ArchiveResult{
		Name: name, Status: status, FailureCode: code, Reason: reason, InputBytes: size,
		Entries: stats.EntryCount, CompressedBytes: stats.CompressedPayloadBytes, DecompressedBytes: stats.DecompressedBytes,
	}
}

func ratioOutputLimit(compressed, ratio uint64) (uint64, bool) {
	if ratio == 0 || compressed > ^uint64(0)/ratio {
		return 0, false
	}
	return compressed * ratio, true
}

func isRootManifest(name string) bool {
	if strings.Contains(name, "/") {
		return false
	}
	return strings.EqualFold(name, "challenge.yml") || strings.EqualFold(name, "challenge.yaml")
}

func isTextFile(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".txt", ".md", ".log":
		return true
	default:
		return false
	}
}

func isArchiveFile(name string) bool { return strings.EqualFold(path.Ext(name), ".zip") }

func finding(code, message string) report.Finding {
	return report.Finding{Code: code, Severity: "error", Message: message}
}

func appendFinding(findings *[]report.Finding, item report.Finding) {
	for _, existing := range *findings {
		if existing.Code == item.Code {
			return
		}
	}
	*findings = append(*findings, item)
}
