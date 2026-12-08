package validation

import (
	"context"
	"errors"
	"sort"
	"strings"

	"ctfproof.local/ctfproof/internal/limits"
	"ctfproof.local/ctfproof/internal/report"
	"ctfproof.local/ctfproof/internal/securefs"
)

type testHooks struct {
	afterReadDir   func(string)
	afterInventory func()
	beforeCapture  func(string)
	afterCapture   func(string)
}

type inventoryState struct {
	root        *securefs.Root
	hooks       *testHooks
	coverage    report.Coverage
	findings    []report.Finding
	candidates  []string
	seen        map[string]struct{}
	treeEntries uint64
	complete    bool
	halted      bool
}

func inventory(ctx context.Context, root *securefs.Root, hooks *testHooks) ([]string, report.Coverage, []report.Finding, bool) {
	state := inventoryState{
		root: root, hooks: hooks, seen: make(map[string]struct{}), complete: true,
		findings: make([]report.Finding, 0, 4), candidates: make([]string, 0, 32),
	}
	state.walk(ctx, ".")
	sort.Strings(state.candidates)
	return state.candidates, state.coverage, state.findings, state.complete
}

func (s *inventoryState) walk(ctx context.Context, dir string) {
	if s.halted {
		return
	}
	if !s.complete || ctx.Err() != nil {
		s.fail("DEADLINE_OR_CANCELLATION", "Inventory did not complete within the operation budget.")
		s.coverage.UnknownSubtrees++
		return
	}
	remaining := uint64(limits.MaxTreeEntries) - s.treeEntries
	entries, err := s.root.ReadDir(dir, remaining)
	if err != nil {
		switch {
		case errors.Is(err, securefs.ErrEntryBudgetExceeded):
			s.fail("TREE_ENTRY_LIMIT", "The source tree exceeded its entry limit.")
			s.halted = true
		case errors.Is(err, securefs.ErrReparsePoint):
			s.fail("REPARSE_POINT_REJECTED", "A directory path resolved to a reparse point during enumeration.")
		default:
			s.fail("SOURCE_DIRECTORY_UNAVAILABLE", "A source directory could not be safely enumerated.")
		}
		s.coverage.UnknownSubtrees++
		return
	}
	if s.hooks != nil && s.hooks.afterReadDir != nil {
		s.hooks.afterReadDir(dir)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if ctx.Err() != nil {
			s.fail("DEADLINE_OR_CANCELLATION", "Inventory did not complete within the operation budget.")
			s.coverage.UnknownSubtrees++
			return
		}
		name := entry.Name()
		depth := strings.Count(name, "/") + 1
		if len(name) > limits.MaxPathBytes || depth > limits.MaxPathDepth || !securefs.ValidateRelativeName(name) {
			s.fail("PATH_LIMIT_OR_UNSUPPORTED_NAME", "A source path exceeded the supported path profile.")
			s.coverage.UnknownPaths++
			continue
		}
		key := strings.ToLower(name)
		if _, duplicate := s.seen[key]; duplicate {
			s.fail("AMBIGUOUS_SOURCE_PATH", "Source paths are ambiguous under Windows name comparison.")
			s.coverage.UnknownPaths++
			continue
		}
		s.seen[key] = struct{}{}
		if s.treeEntries >= limits.MaxTreeEntries {
			s.fail("TREE_ENTRY_LIMIT", "The source tree exceeded its entry limit.")
			s.coverage.UnknownSubtrees++
			s.halted = true
			return
		}
		s.treeEntries++
		kind, classifyErr := s.root.Classify(name)
		if classifyErr != nil {
			s.fail("SOURCE_ENTRY_UNAVAILABLE", "A source entry changed or became inaccessible during inventory.")
			s.coverage.UnknownPaths++
			continue
		}
		switch kind {
		case securefs.EntryDirectory:
			s.coverage.DirectoriesDiscovered++
			if s.coverage.DirectoriesDiscovered > limits.MaxDirectories {
				s.fail("DIRECTORY_LIMIT", "The source tree exceeded its directory limit.")
				s.coverage.UnknownSubtrees++
				return
			}
			s.walk(ctx, name)
		case securefs.EntryRegular:
			s.coverage.FilesDiscovered++
			if s.coverage.FilesDiscovered > limits.MaxFiles {
				s.fail("FILE_LIMIT", "The source tree exceeded its file limit.")
				s.coverage.UnknownFiles++
				return
			}
			s.candidates = append(s.candidates, name)
		case securefs.EntryOther, securefs.EntryReparse:
			s.coverage.UnsupportedFiles++
			s.coverage.RejectedFiles++
			s.coverage.UnknownPaths++
			if kind == securefs.EntryReparse {
				s.fail("REPARSE_POINT_REJECTED", "A reparse point was found in the source tree.")
			} else {
				s.fail("UNSUPPORTED_SOURCE_TYPE", "A source entry was not a regular file or directory.")
			}
		default:
			s.fail("UNSUPPORTED_SOURCE_TYPE", "A source entry type is outside the supported profile.")
			s.coverage.UnknownPaths++
		}
		if s.halted {
			return
		}
		if s.treeEntries > limits.MaxTreeEntries {
			s.fail("TREE_ENTRY_LIMIT", "The source tree exceeded its entry limit.")
			s.coverage.UnknownSubtrees++
			s.halted = true
			return
		}
	}
}

func (s *inventoryState) fail(code, message string) {
	s.complete = false
	for _, existing := range s.findings {
		if existing.Code == code {
			return
		}
	}
	s.findings = append(s.findings, report.Finding{Code: code, Severity: "error", Message: message})
}
