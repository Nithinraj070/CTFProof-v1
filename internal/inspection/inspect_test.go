package inspection

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"testing"

	"ctfproof.local/ctfproof/internal/archive"
	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/limits"
	"ctfproof.local/ctfproof/internal/report"
	"ctfproof.local/ctfproof/internal/securefs"
	"ctfproof.local/ctfproof/internal/snapshot"
	"ctfproof.local/ctfproof/internal/workerjob"
)

func TestCTFProofTrustedExposureWorkerProcess(t *testing.T) {
	if os.Getenv(workerjob.Env) == exposure.WorkerMode {
		os.Exit(exposure.WorkerMain(os.Stdin, os.Stdout))
	}
}

func TestAggregateArchiveInputBudgetRejectsBeforeWorker(t *testing.T) {
	coverage := report.Coverage{ArchiveBytesDiscovered: limits.MaxTotalArchiveInputBytes + 1}
	result, _, ok := inspectArchive(context.Background(), "oversized-total.zip", []byte{0, 0}, &coverage, 1, nil)
	if ok || result.Status != "incomplete" || result.FailureCode != archive.FailureResourceLimit.String() {
		t.Fatalf("over-budget archive input was not rejected: ok=%v result=%+v", ok, result)
	}
	if coverage.ArchiveInputBytes != 0 || coverage.ArchiveFilesInspected != 0 {
		t.Fatalf("over-budget content reached worker accounting: %+v", coverage)
	}
}

func TestAggregateArchiveInputBoundaryAndOverflow(t *testing.T) {
	coverage := report.Coverage{
		ArchiveBytesDiscovered: limits.MaxTotalArchiveInputBytes,
		ArchiveInputBytes:      limits.MaxTotalArchiveInputBytes - 2,
	}
	result, _, ok := inspectArchive(context.Background(), "boundary.zip", []byte{0, 0}, &coverage, 1, nil)
	if ok || result.FailureCode == archive.FailureResourceLimit.String() {
		t.Fatalf("exact aggregate input boundary was rejected before parsing: ok=%v result=%+v", ok, result)
	}
	if coverage.ArchiveInputBytes != limits.MaxTotalArchiveInputBytes || coverage.ArchiveFilesInspected != 1 {
		t.Fatalf("exact boundary accounting changed: %+v", coverage)
	}

	coverage = report.Coverage{ArchiveBytesDiscovered: math.MaxUint64 - 1}
	result, _, ok = inspectArchive(context.Background(), "overflow.zip", []byte{0, 0, 0}, &coverage, 1, nil)
	if ok || result.Status != "incomplete" || result.FailureCode != archive.FailureResourceLimit.String() || coverage.ArchiveInputBytes != 0 {
		t.Fatalf("overflow-shaped accounting was not rejected before worker: ok=%v result=%+v coverage=%+v", ok, result, coverage)
	}
}

func TestCancellationMarksSelectedManifestIncomplete(t *testing.T) {
	rootPath := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootPath, "challenge.yml"), []byte("name: synthetic\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootPath, "README.md"), []byte("ordinary\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := securefs.OpenRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	files := make([]securefs.CapturedFile, 0, 2)
	for _, name := range []string{"README.md", "challenge.yml"} {
		file, captureErr := root.Capture(name, limits.MaxFileBytes)
		if captureErr != nil {
			_ = root.Close()
			t.Fatal(captureErr)
		}
		files = append(files, file)
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	snap, err := snapshot.New(files, limits.MaxSourceBytes)
	if err != nil {
		t.Fatal(err)
	}
	policy := []byte("schema_version: ctfproof.exposure/v1\nplayer_paths: [challenge.yml, README.md]\n" +
		"author_only_paths: []\ndeclared_flags: [{value: DECLARED_SYNTHETIC_VALUE}]\nflag_formats: []\n")
	scope, err := exposure.InspectRootText(context.Background(), snap, policy)
	if err != nil {
		t.Fatalf("inspect root scope: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	coverage := report.Coverage{FilesDiscovered: 2, FilesCaptured: 2, SourceBytes: snap.TotalBytes()}
	summary := &report.ExposureSummary{Sources: []report.SourceDisposition{}, Exceptions: []report.ExceptionAcknowledgement{}}
	updated, _, _, complete := InspectScoped(ctx, snap, coverage, scope, policy, summary)
	var manifestDisposition *report.SourceDisposition
	for i := range summary.Sources {
		if summary.Sources[i].Path == "challenge.yml" {
			manifestDisposition = &summary.Sources[i]
		}
	}
	if complete || updated.Complete || summary.Discovered != 2 || !summary.DispositionRecordsComplete ||
		summary.Incomplete != 2 || len(summary.Sources) != 2 || manifestDisposition == nil ||
		manifestDisposition.Disposition != "incomplete" || manifestDisposition.Reason != "operation_cancelled_before_validation" {
		t.Fatalf("cancelled manifest was not reported as incomplete: coverage=%+v exposure=%+v", updated, summary)
	}
}
