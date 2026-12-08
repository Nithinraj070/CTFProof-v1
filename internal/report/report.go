// Package report defines the stable, value-free output shape for validation.
package report

type Status string

const (
	StatusComplete   Status = "complete"
	StatusIncomplete Status = "incomplete"
	SchemaVersionV1         = "ctfproof.validation-report/v1"
	ToolVersionV1           = "0.1.0"
)

type BindingStatus struct {
	SnapshotVerified bool `json:"snapshot_verified"`
	PolicyVerified   bool `json:"policy_verified"`
	ScopeVerified    bool `json:"scope_verified"`
	RuleSetVerified  bool `json:"rule_set_verified"`
}

// ArchiveCoverage summarizes containers separately from their members.
// NotInspected identifies selected archives left untouched after a prior
// fail-closed stop or cancellation.
type ArchiveCoverage struct {
	Discovered        uint64 `json:"discovered"`
	Attempted         uint64 `json:"attempted"`
	StructurallyValid uint64 `json:"structurally_valid"`
	Unsupported       uint64 `json:"unsupported"`
	Failed            uint64 `json:"failed"`
	Incomplete        uint64 `json:"incomplete"`
	NotInspected      uint64 `json:"not_inspected"`
}

// ResourceLimits is the fixed trusted profile reported alongside actual
// usage in Coverage. Repository and policy input cannot change these values.
type ResourceLimits struct {
	MaxTreeEntries             uint64 `json:"max_tree_entries"`
	MaxFiles                   uint64 `json:"max_files"`
	MaxDirectories             uint64 `json:"max_directories"`
	MaxFileBytes               uint64 `json:"max_file_bytes"`
	MaxSourceBytes             uint64 `json:"max_source_bytes"`
	MaxTextBytes               uint64 `json:"max_text_bytes"`
	MaxPathDepth               uint64 `json:"max_path_depth"`
	MaxPathBytes               uint64 `json:"max_path_bytes"`
	MaxPolicyBytes             uint64 `json:"max_policy_bytes"`
	MaxYAMLDepth               uint64 `json:"max_yaml_depth"`
	MaxYAMLNodes               uint64 `json:"max_yaml_nodes"`
	MaxYAMLAnchors             uint64 `json:"max_yaml_anchors"`
	MaxYAMLAliases             uint64 `json:"max_yaml_aliases"`
	MaxArchiveCount            uint64 `json:"max_archive_count"`
	MaxArchiveDirectoryBytes   uint64 `json:"max_archive_directory_bytes"`
	ArchiveInflateBufferBytes  uint64 `json:"archive_inflate_buffer_bytes"`
	MaxArchiveInputBytes       uint64 `json:"max_archive_input_bytes"`
	MaxTotalArchiveInputBytes  uint64 `json:"max_total_archive_input_bytes"`
	MaxArchiveMembers          uint64 `json:"max_archive_members"`
	MaxArchiveEntryOutputBytes uint64 `json:"max_archive_entry_output_bytes"`
	MaxTotalArchiveOutputBytes uint64 `json:"max_total_archive_output_bytes"`
	MaxArchiveExpansionRatio   uint64 `json:"max_archive_expansion_ratio"`
	WorkerMemoryBytes          uint64 `json:"worker_memory_bytes"`
	ArchiveWorkerMemoryBytes   uint64 `json:"archive_worker_memory_bytes"`
	WorkerCPUTimeNanos         uint64 `json:"worker_cpu_time_nanos"`
	OperationDeadlineNanos     uint64 `json:"operation_deadline_nanos"`
}

type Coverage struct {
	FilesDiscovered           uint64 `json:"files_discovered"`
	DirectoriesDiscovered     uint64 `json:"directories_discovered"`
	FilesCaptured             uint64 `json:"files_captured"`
	FilesInspected            uint64 `json:"files_inspected"`
	UnknownFiles              uint64 `json:"unknown_files"`
	UnknownSubtrees           uint64 `json:"unknown_subtrees"`
	UnknownPaths              uint64 `json:"unknown_paths"`
	UnsupportedFiles          uint64 `json:"unsupported_files"`
	RejectedFiles             uint64 `json:"rejected_files"`
	SourceBytes               uint64 `json:"source_bytes"`
	TextBytes                 uint64 `json:"text_bytes"`
	ManifestDocuments         uint64 `json:"manifest_documents"`
	ManifestNodes             uint64 `json:"manifest_nodes"`
	ArchiveFilesDiscovered    uint64 `json:"archive_files_discovered"`
	ArchiveFilesInspected     uint64 `json:"archive_files_inspected"`
	ArchiveFilesValidated     uint64 `json:"archive_files_validated"`
	ArchiveEntriesValidated   uint64 `json:"archive_entries_validated"`
	ArchiveBytesDiscovered    uint64 `json:"archive_bytes_discovered"`
	ArchiveInputBytes         uint64 `json:"archive_input_bytes"`
	ArchiveCompressedBytes    uint64 `json:"archive_compressed_bytes"`
	ArchiveDecompressedBytes  uint64 `json:"archive_decompressed_bytes"`
	ArchiveWorkerCPUTimeNanos uint64 `json:"archive_worker_cpu_time_nanos"`
	Complete                  bool   `json:"complete"`
}

type Finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

type ExposureFinding struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Path     string `json:"path"`
	Member   string `json:"member,omitempty"`
	Line     uint32 `json:"line"`
	Column   uint32 `json:"column"`
	Evidence string `json:"evidence"`
}

// ExposureSummary disposition counters refer to root-level selected sources,
// including ZIP containers as one source. ZIP member dispositions are reported
// separately under Members. Discovered includes selected and author-only files.
type ExposureSummary struct {
	Rules                      []string                   `json:"rules"`
	Discovered                 uint64                     `json:"discovered"`
	DispositionRecordsComplete bool                       `json:"disposition_records_complete"`
	Sources                    []SourceDisposition        `json:"sources"`
	Scanned                    uint64                     `json:"scanned"`
	Excluded                   uint64                     `json:"excluded"`
	Unsupported                uint64                     `json:"unsupported"`
	Failed                     uint64                     `json:"failed"`
	Incomplete                 uint64                     `json:"incomplete"`
	DeclaredFlagsCount         uint64                     `json:"declared_flags_count"`
	ExceptionsUsed             uint64                     `json:"exceptions_used"`
	ExceptionsUnused           uint64                     `json:"exceptions_unused"`
	Findings                   []ExposureFinding          `json:"findings"`
	Exceptions                 []ExceptionAcknowledgement `json:"exceptions,omitempty"`
	Members                    MemberCoverage             `json:"members"`
}

// SourceDisposition is parent-resolved from a verified snapshot source ID.
// SourceID is internal bookkeeping and is never serialized.
type SourceDisposition struct {
	SourceID    uint32 `json:"-"`
	Path        string `json:"path"`
	Disposition string `json:"disposition"`
	Reason      string `json:"reason,omitempty"`
}

type ExceptionAcknowledgement struct {
	RuleID string `json:"rule_id"`
	Path   string `json:"path"`
	Reason string `json:"reason"`
	Used   bool   `json:"used"`
}

type MemberCoverage struct {
	Discovered                 uint64              `json:"discovered"`
	DispositionRecordsComplete bool                `json:"disposition_records_complete"`
	Items                      []MemberDisposition `json:"items"`
	Scanned                    uint64              `json:"scanned"`
	Unsupported                uint64              `json:"unsupported"`
	Failed                     uint64              `json:"failed"`
	Incomplete                 uint64              `json:"incomplete"`
	UninspectedArchives        uint64              `json:"uninspected_archives"`
}

// MemberDisposition records one validated member while keeping its name
// fixed-redacted at the parent report boundary.
type MemberDisposition struct {
	Archive     string `json:"archive"`
	Member      string `json:"member"`
	Disposition string `json:"disposition"`
	Reason      string `json:"reason,omitempty"`
}

// ArchiveResult contains only the captured relative filename, fixed status and
// parser failure code, and resource counters. It never contains member names
// or member contents.
type ArchiveResult struct {
	SourceID            uint32 `json:"-"`
	ExposureDisposition string `json:"-"`
	Name                string `json:"name"`
	Status              string `json:"status"`
	FailureCode         string `json:"failure_code,omitempty"`
	Reason              string `json:"reason,omitempty"`
	InputBytes          uint64 `json:"input_bytes"`
	Entries             uint32 `json:"entries"`
	CompressedBytes     uint64 `json:"compressed_bytes"`
	DecompressedBytes   uint64 `json:"decompressed_bytes"`
}

// Result contains fixed messages, counters, hashes, and sanitized locations.
// Findings carry no source text or YAML values.
type Result struct {
	SchemaVersion       string           `json:"schema_version"`
	ToolVersion         string           `json:"tool_version"`
	Profile             string           `json:"profile"`
	PolicySchemaVersion string           `json:"policy_schema_version,omitempty"`
	RuleSetVersion      string           `json:"rule_set_version,omitempty"`
	Binding             BindingStatus    `json:"binding"`
	DetectorSetComplete bool             `json:"detector_set_complete"`
	Status              Status           `json:"status"`
	SnapshotSHA256      string           `json:"snapshot_sha256,omitempty"`
	Checks              []string         `json:"checks"`
	Coverage            Coverage         `json:"coverage"`
	ArchiveCoverage     ArchiveCoverage  `json:"archive_coverage"`
	ResourceLimits      ResourceLimits   `json:"resource_limits"`
	BlockerCount        uint64           `json:"blocker_count"`
	WarningCount        uint64           `json:"warning_count"`
	ReleaseReasons      []string         `json:"release_eligibility_reasons,omitempty"`
	Archives            []ArchiveResult  `json:"archives,omitempty"`
	Findings            []Finding        `json:"findings"`
	Exposure            *ExposureSummary `json:"exposure,omitempty"`
	CoverageComplete    bool             `json:"coverage_complete"`
	ReleaseEligible     bool             `json:"release_eligible"`
}

func (r Result) Clone() Result {
	out := r
	out.Checks = append([]string(nil), r.Checks...)
	out.ReleaseReasons = append([]string(nil), r.ReleaseReasons...)
	out.Archives = append([]ArchiveResult(nil), r.Archives...)
	out.Findings = append([]Finding(nil), r.Findings...)
	if r.Exposure != nil {
		exposure := *r.Exposure
		exposure.Rules = append([]string(nil), r.Exposure.Rules...)
		exposure.Sources = append([]SourceDisposition(nil), r.Exposure.Sources...)
		exposure.Findings = append([]ExposureFinding(nil), r.Exposure.Findings...)
		exposure.Exceptions = append([]ExceptionAcknowledgement(nil), r.Exposure.Exceptions...)
		exposure.Members.Items = append([]MemberDisposition(nil), r.Exposure.Members.Items...)
		out.Exposure = &exposure
	}
	return out
}
