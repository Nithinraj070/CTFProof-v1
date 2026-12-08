package validation

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sort"

	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/limits"
	"ctfproof.local/ctfproof/internal/report"
	"ctfproof.local/ctfproof/internal/securefs"
)

// Discovery is a bounded metadata-only preview. Its private fields bind the
// displayed inventory to the pinned Windows root and observed file metadata.
type Discovery struct {
	Files        []DiscoveryFile  `json:"files"`
	Issues       []report.Finding `json:"issues"`
	Complete     bool             `json:"complete"`
	rootIdentity securefs.Identity
	rootPath     string
	fingerprints map[string]securefs.Fingerprint
	names        []string
	seal         [32]byte
}

type DiscoveryFile struct {
	Path     string   `json:"path"`
	Size     uint64   `json:"size"`
	Warnings []string `json:"warnings"`
}

// SourceNames returns the canonical root-relative names to trusted in-process
// callers only. Names are not serialized and ordinary desktop RPC should use
// the redacted Discovery.Files paths instead.
func (d Discovery) SourceNames() []string {
	if !d.valid() {
		return nil
	}
	return append([]string(nil), d.names...)
}

// MatchesRoot confirms that a candidate handle refers to the same pinned root
// observed by discovery. It is intended for trusted in-process save/load code.
func (d Discovery) MatchesRoot(root *securefs.Root) bool {
	if !d.valid() || root == nil {
		return false
	}
	id, err := root.RootIdentity()
	return err == nil && id.Equal(d.rootIdentity)
}

func (d Discovery) valid() bool {
	if d.seal == ([32]byte{}) || len(d.names) != len(d.Files) || len(d.fingerprints) != len(d.names) {
		return false
	}
	encoded, err := json.Marshal(struct {
		Files    []DiscoveryFile  `json:"files"`
		Issues   []report.Finding `json:"issues"`
		Complete bool             `json:"complete"`
	}{d.Files, d.Issues, d.Complete})
	if err != nil || sha256.Sum256(encoded) != d.seal {
		return false
	}
	for _, name := range d.names {
		if _, ok := d.fingerprints[name]; !ok {
			return false
		}
	}
	return true
}

func (d Discovery) matchesInventory(root *securefs.Root, candidates []string) bool {
	if !d.valid() || !d.Complete || root == nil || len(candidates) != len(d.names) {
		return false
	}
	id, err := root.RootIdentity()
	if err != nil || !id.Equal(d.rootIdentity) {
		return false
	}
	for i, name := range candidates {
		if name != d.names[i] {
			return false
		}
		if _, ok := d.fingerprints[name]; !ok {
			return false
		}
	}
	return true
}

// Discover enumerates bounded source paths and reads handle metadata only.
// Source bytes are not read by this preview operation.
func Discover(ctx context.Context, rootPath string) Discovery {
	d := Discovery{Files: []DiscoveryFile{}, Issues: []report.Finding{}, fingerprints: map[string]securefs.Fingerprint{}, rootPath: rootPath}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, limits.OperationDeadline)
	defer cancel()
	if rootPath == "" {
		d.Issues = append(d.Issues, report.Finding{Code: "ROOT_REQUIRED", Severity: "error", Message: "A challenge directory is required."})
		return d
	}
	root, err := securefs.OpenRoot(rootPath)
	if err != nil {
		code := "ROOT_UNAVAILABLE"
		if errors.Is(err, securefs.ErrUnsupportedPlatform) {
			code = "PLATFORM_UNSUPPORTED"
		}
		d.Issues = append(d.Issues, report.Finding{Code: code, Severity: "error", Message: "The challenge directory could not be securely opened."})
		return d
	}
	defer root.Close()
	id, err := root.RootIdentity()
	if err != nil {
		d.Issues = append(d.Issues, report.Finding{Code: "ROOT_UNAVAILABLE", Severity: "error", Message: "The challenge directory could not be securely opened."})
		return d
	}
	d.rootIdentity = id
	names, coverage, findings, complete := inventory(ctx, root, nil)
	d.Issues = append(d.Issues, findings...)
	d.Complete = complete && ctx.Err() == nil
	if coverage.FilesDiscovered > limits.MaxFiles || coverage.SourceBytes > limits.MaxSourceBytes {
		d.Complete = false
	}
	sort.Strings(names)
	var total uint64
	for _, name := range names {
		if ctx.Err() != nil {
			d.Complete = false
			d.Issues = appendIssueOnce(d.Issues, "DEADLINE_OR_CANCELLATION", "Inventory did not complete within the operation budget.")
			break
		}
		if !exposure.ValidScopePath(name) {
			d.Complete = false
			d.Issues = appendIssueOnce(d.Issues, "PATH_LIMIT_OR_UNSUPPORTED_NAME", "A source path is outside the supported path profile.")
			continue
		}
		fp, e := root.Metadata(name)
		if e != nil {
			d.Complete = false
			d.Issues = appendIssueOnce(d.Issues, "SOURCE_ENTRY_UNAVAILABLE", "A source file could not be safely inspected.")
			continue
		}
		if fp.Size() > limits.MaxFileBytes || fp.Size() > limits.MaxSourceBytes || total > limits.MaxSourceBytes-fp.Size() {
			d.Complete = false
			d.Issues = appendIssueOnce(d.Issues, "SOURCE_BYTE_LIMIT", "The source files exceed the configured byte budget.")
		} else {
			total += fp.Size()
		}
		warnings := []string{}
		if fp.Size() > limits.MaxFileBytes {
			warnings = append(warnings, "SOURCE_FILE_LIMIT")
		}
		// Before policy input is available the preview can apply only
		// policy-independent path redaction; no preview value is logged or sent
		// to a network service. Policy-derived path redaction is applied during
		// validation reports after the owner policy is known.
		d.Files = append(d.Files, DiscoveryFile{Path: exposure.SafeSourceLocation(name), Size: fp.Size(), Warnings: warnings})
		d.names = append(d.names, name)
		d.fingerprints[name] = fp
	}
	if len(d.names) != len(names) {
		d.Complete = false
	}
	if closeErr := root.Close(); closeErr != nil {
		d.Complete = false
		d.Issues = appendIssueOnce(d.Issues, "ROOT_CLOSE_FAILED", "Secure source handles could not be closed cleanly.")
	}
	d.seal = discoverySeal(d)
	return d
}

func discoverySeal(d Discovery) [32]byte {
	b, err := json.Marshal(struct {
		Files    []DiscoveryFile  `json:"files"`
		Issues   []report.Finding `json:"issues"`
		Complete bool             `json:"complete"`
	}{d.Files, d.Issues, d.Complete})
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(b)
}

func appendIssueOnce(items []report.Finding, code, message string) []report.Finding {
	for _, item := range items {
		if item.Code == code {
			return items
		}
	}
	return append(items, report.Finding{Code: code, Severity: "error", Message: message})
}

// ValidateDiscovery checks the preview binding then invokes the same trusted
// validation pipeline with explicit owner policy bytes (no policy temp file).
func ValidateDiscovery(ctx context.Context, discovery Discovery, policy []byte, progress func(string)) Outcome {
	if len(policy) == 0 || uint64(len(policy)) > limits.MaxManifestBytes {
		return Outcome{result: report.Result{SchemaVersion: report.SchemaVersionV1, ToolVersion: report.ToolVersionV1, Profile: "capture-manifest-zip-exposure-v1", Status: report.StatusIncomplete, Coverage: report.Coverage{}, ResourceLimits: fixedResourceLimits(), Findings: []report.Finding{{Code: "POLICY_UNAVAILABLE", Severity: "error", Message: "The owner policy could not be read within the policy size limit."}}}}
	}
	if !discovery.valid() || !discovery.Complete {
		out := Outcome{result: report.Result{SchemaVersion: report.SchemaVersionV1, ToolVersion: report.ToolVersionV1, Profile: "capture-manifest-zip-exposure-v1", Status: report.StatusIncomplete, Coverage: report.Coverage{}, ResourceLimits: fixedResourceLimits(), Findings: []report.Finding{{Code: "INVENTORY_STALE", Severity: "error", Message: "The source inventory is incomplete or changed; rediscover and validate again."}}}}
		return out
	}
	return validateInternal(ctx, discovery.rootPath, nil, policy, &discovery, progress, nil)
}
