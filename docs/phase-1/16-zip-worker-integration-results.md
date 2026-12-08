# ZIP worker integration results

Historical feasibility report. The lab sources and raw logs are outside this snapshot. See the [V1 CLI documentation](../cli.md) for current behavior.

Date: 2026-12-05  
Verdict: **PASS for the tested Windows/amd64 feasibility configuration.** The reused Job Object worker ran the strict ZIP validator, applied a parent wall deadline and process memory limit before archive bytes were sent, and failed closed for tested archive and worker failures. Close the ZIP resource-isolation feasibility subtask for this configuration; this is not production approval.

## What was reused

This experiment reuses the trusted Windows worker harness from `yaml/worker_windows.go` (historical lab evidence) and its existing Job Object settings. It sets per-process committed-memory and process user-time limits with kill-on-job-close, starts the fixed test executable with only `SystemRoot` and a worker marker in its environment, assigns it to the Job Object, then sends a length-prefixed request. The worker mode is fixed by the trusted parent; archive bytes are only input to `archiveprobe.InspectStrict`. The worker does not extract data, invoke archive members, or use a network client.

The shared feasibility harness was extended only in the experimental YAML worker files. The ZIP mode uses the already-tested strict validator in `archive/strict_profile.go` (historical lab evidence) with fixed limits: 64 MiB input, 16 MiB/member, 128 MiB input plus decompressed output, 1,000 entries and 100:1 expansion. The worker Job Object uses a 256 MiB per-process committed-memory cap. The parent rejects over-limit input before process launch; the worker checks the framed length again before allocating. OS limits are set before process start, and assignment succeeds before the parent writes the header or archive content.

The ZIP response is a fixed 20-byte frame with `CTFZ` magic, version, complete/incomplete status, echoed input length and decompressed-byte count. The parent requires the exact frame followed by EOF, checks the echoed size and bounded output count, and also requires a clean worker exit. The parent wall timer starts before process launch; once synchronous launch and Job assignment return, the timer covers request transmission and response and immediately expires if setup already used the deadline. A blocked OS launch/assignment call cannot be interrupted while that call itself is running. The request is sent from the already-bounded caller slice without making another archive-sized parent copy. The worker test entry exits directly after handling the request so the Go test runner cannot append text to the protocol.

## What was tested and results

Windows/amd64, bundled Go 1.27.4, Intel Core i9-13900H. No timed fuzz campaign was repeated. Fixtures were harmless and generated in the test process.

| Case | Observed result |
|---|---|
| Small valid DEFLATE ZIP | Complete status; 151 input bytes, 12 decompressed bytes; worker peak committed memory 48,783,360 bytes; wall 27.1 ms. |
| Input at 64 MiB + 1 byte | Rejected before worker launch or transmission (67,108,865 bytes; no worker peak reported). |
| High-expansion DEFLATE fixture | An 8 MiB repeated-byte member in an 8,462-byte ZIP returned incomplete status 1. Its declared ratio exceeded the fixed 100:1 policy, so rejection happened before expansion; worker wall time was 25.7 ms and peak committed memory 49,111,040 bytes. |
| Parent wall deadline | A trusted worker sleep was terminated by the parent with a 300 ms deadline in 304.2 ms; no success frame. |
| Excessive CPU | Trusted worker spin returned no frame and failed closed before the 8-second wall timeout. The Job Object process-time limit was set to 250 ms; observed process time was 9.83 seconds and wall time 6.11 seconds. The CPU-time limit stopped the worker but was coarse, not a precise 250 ms bound. The parent wall deadline remains the hard elapsed-time control. |
| Worker memory exhaustion | A trusted helper attempted to commit 256 MiB under a 96 MiB Job Object limit. Job accounting reported a 100,663,296-byte peak (96 MiB); there was no success frame and the result was incomplete. This does not distinguish an OS termination from allocation failure after the Job limit prevented commitment. |
| Worker crash | Simulated trusted helper exit returned incomplete, without a success frame. |
| Short, trailing and invalid responses | All three malformed protocol cases returned incomplete. Trailing bytes after an otherwise valid frame are rejected. |
| Packaging eligibility | For every failure case, the test derived `Coverage.Complete=false` and called the existing `packaging.ZIP` probe with a real captured synthetic snapshot. Packaging rejected each incomplete result. |

The complete YAML suite, ZIP strict-profile suite, focused package-gate test and `go vet ./yaml ./archive ./packaging` all exited 0. Results are preserved in `archive/results/zip-worker-yaml-tests.txt` (historical lab evidence), `zip-worker-archive-tests.txt` (historical lab evidence), `zip-worker-packaging-gate.txt` (historical lab evidence), `zip-worker-vet.txt` (historical lab evidence) and `zip-worker-check-exits.txt` (historical lab evidence). The test suite ran existing fuzz seed cases, but no fuzz campaign was repeated.

## Fail-closed and package gate

An oversized request fails before launching the worker. Unsupported or malformed ZIP input returns worker status incomplete. Timeout, Job limit, worker crash, short frame, invalid frame, unexpected trailing bytes, nonzero child exit and protocol size mismatch all yield an error and never status complete. No alternate ZIP parser or fallback is called. The worker sends only fixed status and byte-count fields; it does not send member names, member bytes, parser text or raw archive values.

The package-gate test demonstrates the existing feasibility `packaging.ZIP` probe rejects a failure-derived incomplete coverage value. That probe remains a test harness with a caller-supplied boolean, not an unforgeable production approval or a wired release gate. Production integration must preserve the same rule: no worker error or incomplete response can create package-eligible coverage.

## Recommendation and limits

Close the ZIP resource-isolation feasibility subtask for this tested Windows/amd64 setup. The strict ZIP validator is practical to supervise with the existing worker design. Retain the parent wall deadline as the dependable time bound; treat the Job Object process-time setting as additional containment because the 250 ms CPU-limit test did not terminate near 250 ms. The 96 MiB exhaustion check demonstrated the configured Job Object committed-memory ceiling, while normal ZIP processing stayed near the helper's roughly 49 MiB baseline.

The worker is still a test executable selected by a test name, not a standalone production helper. The tests did not load a near-64-MiB archive, force a memory ceiling during actual decompression, wait for the full production deadline, or validate release packaging end to end. The caller already owns the input slice before applying its length check. The child inherits the current user token; no restricted token, network-denial policy, filesystem ACL sandbox or production launcher was tested. A future implementation must use a dedicated trusted helper, keep the fixed profile outside archive-controlled configuration, cap file reads before allocation, and map every non-complete worker outcome to incomplete coverage before packaging.

No previous reports or production code were modified. No challenge archive content was executed or extracted. No Linux/macOS implementation was investigated in this round.
