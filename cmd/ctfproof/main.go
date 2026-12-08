package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"ctfproof.local/ctfproof/internal/archive"
	"ctfproof.local/ctfproof/internal/exposure"
	"ctfproof.local/ctfproof/internal/manifest"
	"ctfproof.local/ctfproof/internal/report"
	"ctfproof.local/ctfproof/internal/validation"
)

func main() {
	switch os.Getenv("CTFPROOF_INTERNAL_WORKER") {
	case "manifest-v1":
		os.Exit(manifest.WorkerMain(os.Stdin, os.Stdout))
	case "archive-v1":
		os.Exit(archive.WorkerMain(os.Stdin, os.Stdout))
	case exposure.WorkerMode:
		os.Exit(exposure.WorkerMain(os.Stdin, os.Stdout))
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr *os.File) int {
	root, policy, ok := validateArgs(args)
	if !ok {
		_, _ = fmt.Fprintln(stderr, "usage: ctfproof validate --policy <path> <challenge-directory>")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	outcome := validation.ValidateWithPolicy(ctx, root, policy)
	result := outcome.Report()
	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(result); err != nil {
		return 2
	}
	if result.Status != report.StatusComplete || !result.Coverage.Complete {
		return 2
	}
	for _, finding := range result.Exposure.Findings {
		if finding.Severity == "BLOCKER" {
			return 1
		}
	}
	return 0
}

func validateArgs(args []string) (root, policy string, ok bool) {
	if len(args) != 4 || args[0] != "validate" {
		return "", "", false
	}
	switch {
	case args[1] == "--policy":
		root, policy = args[3], args[2]
	case args[2] == "--policy":
		root, policy = args[1], args[3]
	default:
		return "", "", false
	}
	return root, policy, root != "" && policy != "" && !strings.HasPrefix(root, "-") && !strings.HasPrefix(policy, "-")
}
