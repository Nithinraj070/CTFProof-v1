# Phase 1 final recommendation
Date: 2026-12-05. **PROCEED WITH MODIFICATIONS** — continue focused feasibility work; production implementation is not yet security-approved.

## Answers to the final questions
1. Root-relative access, conservative name rejection, handle checks and bounded content capture worked for tested cases.
2. Windows directly exercised drive/UNC/ADS path policy, actual ADS creation, junction/reparse rejection, hard-link count, case policy and 298 junction swaps.
3. Symlinks and open-directory rename were unavailable; arbitrary reparse tags, special devices, hostile mounts and other OSes remain unsupported.
4. Captured bytes remained consistent across hashing, inspection harness and packaging after original-file mutation. Atomic source-state capture was not proved, and a metadata blind spot was reproduced.
5. v3 is useful baseline evidence; active YAML v4 is the preferred next data-only candidate. None is approved under hard memory/time limits yet. goccy allocated more in the measured fixtures; popularity played no role.
6. Compressed/decompressed byte limits and count preflight worked on synthetic ZIPs. Full CPU/RSS and strict grammar guarantees remain open.
7. Two STORED ZIP outputs were byte-identical and matched SHA-256 bff1e344fd8d818ac445f4f25b3ce4357d3cdc345146e177fb66b8934734a9de.
8. Lower provisional defaults: 64 KiB manifest, 1,000 entries, 16 MiB individual content, 64 MiB snapshot. Keep ratio/depth/deadline targets but complete enforcement design.
9. Serious design limitations were found: metadata cannot prove stable input; parser limits apply after allocation; temporary Windows ACLs are not private; strict archive validity and crash-safe publication are incomplete.
10. Go remains suitable for further experiments. Evidence does not warrant Rust yet.
11. Pilot preparation clarified a measurable comparison against existing lint, including features already implemented upstream. It provides no market validation.
12. Three to five authorised authors/organisers must still demonstrate their last-release workflows, review findings and assess incremental value.
13. The production MVP direction remains a small static validator with explicit selection, typed metadata, bounded inventory/ZIP inspection, redacted findings and snapshot-bound packaging, after blockers are resolved.
14. Continue excluding challenge/manifest execution, installers, Docker access, network, executable plugins, AI, dashboard, deployment and hosted infrastructure.

## Verification and limits
Final suite/vet passed, with 80 passing nodes and two documented skips. Bounded fuzzing observed no crash over 40,117 YAML and 232,380 ZIP executions. These finite tests do not establish absence of vulnerabilities. A fresh read-only Sol High review found production blockers that remain explicit in documents 02–08.

## Owner approval gate
Approval requested only for a further narrow feasibility round: parser during-parse/resource enforcement, private Windows ACL/output publication, stricter ZIP profile and trusted analysis-to-package eligibility. Do not begin the complete application yet. If hard hostile-input guarantees cannot be established economically, narrow the first release to owner-controlled quiescent trees and explicitly supported small data.

All prototypes remain under experiments/phase-1-feasibility. Phase 0 is preserved. No Git repository, public repository, deployment or account change was created.
