# Security test results

Historical feasibility report. The lab sources and raw logs are outside this snapshot. See the [V1 CLI documentation](../cli.md) for current behavior.
Date: 2026-12-05.

## Recorded checks
The final standard suite and go vet both exited 0. The suite recorded 80 passed test nodes and two skips. Nodes include parent tests, subtests and fuzz seeds; this is not 80 independent security controls. The generated case matrix (historical lab evidence) lists expected/asserted behaviour and actual result per node. Source fixtures give the detailed assertion and limitations.

| Check | Actual result | Interpretation |
|---|---|---|
| Path/name rejection | Assertions passed | Conservative portable policy |
| Native hard link / junction / ADS | Assertions passed | Windows cases actually exercised |
| Junction stress | 298 swaps; no outside bytes | Finite schedule evidence |
| Symlink | Skipped, privilege unavailable | Unsupported on this host |
| Open-directory rename | Skipped, sharing violation | No compatibility claim |
| Snapshot consistency and copy isolation | Passed | Same captured bytes used |
| Same-size restored-mtime mutation | Weakness reproduced | Stable-source claim disproved |
| Synthetic finding redaction | Canary absent from codes-only JSON | Harness only, no complete scanner |
| ZIP hostile fixtures | Assertions passed | Strict ZIP grammar still incomplete |
| Coverage binding / output collision | Assertions passed | No full release-policy engine |
| YAML AST validation | Assertions passed | Allocation precedes policy limits |

Initial compile errors were corrected and retained; later missing module checksums were setup failures corrected before final checks. No failed security result is disguised as a pass: the metadata blind spot is explicitly a successful reproduction of a limitation.

## Bounded fuzzing
YAML: five-second requested fuzz duration, 40,117 executions, no observed crash; process elapsed about 6.38 seconds including overhead. ZIP: five-second requested duration, 232,380 executions, no observed crash; about 5.39 seconds elapsed. One worker, inputs capped at 64 KiB, outer timeout 30 seconds. This does not establish exhaustive correctness, a hard production runtime bound or semantic security.

Raw logs: YAML (historical lab evidence), ZIP (historical lab evidence). Corpus discoveries reside in project-local Go cache; normal unit tests run only seed cases.

## Independent review
A fresh Sol High agent performed read-only review. It confirmed equal artifact hashes and identified disconnected inspection eligibility, mutable-source capture limits, archive grammar/budget gaps, parser allocation, prefix conflicts and partial output publication. The experiment added coverage digest assertions, prefix-conflict rejection, arithmetic caps and actual junction-swap counts. Remaining issues are blockers for production reuse. Review is a separate agent assessment, not a formal independent professional audit.

## Safety boundaries
All malicious-looking data are harmless synthetic strings/metadata. No real malware/challenge repository was downloaded or run. Fixed trusted setup scripts create fixtures; the experimental core has no shell or subprocess mechanism. Offline module settings were used, but OS network-denial testing was not performed.

Missing checks: all reparse types, hostile mounts, filesystem permission-denial matrix, low-disk output, restrictive DACL creation, process memory limits, full parser cancellation and full ZIP structural validity.

A final review also identified an extreme configured file-limit overflow. The reader now rejects limits above 64 MiB before opening, and a targeted regression plus vet passed; see results/extreme-limit-regression.txt and results/supplemental-exits.txt. This supplemental check did not rerun fuzzing because the parser/archive targets were unchanged.
