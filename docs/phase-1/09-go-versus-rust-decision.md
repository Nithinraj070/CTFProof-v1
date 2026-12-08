# Go versus Rust decision
Date: 2026-12-05. Recommendation: retain Go for the next approved feasibility step; no Rust experiment warranted yet.

| Criterion | Evidence | Decision |
|---|---|---|
| Containment | Root blocked synthetic junction escape | Promising; concurrent internal links still require work |
| Windows | Hard links, junction, ADS and collision policy tested | Credible limited feasibility; not complete Windows support |
| Snapshot | Inventory/package hashes agree after source mutation | Architecture viable for captured bytes |
| Resource control | Byte counters and preflight work; AST allocation/deadline open | Architectural follow-up needed |
| Parser safety | Data-only AST and explicit checks | Candidate review favours active v4 follow-up |
| Archives | Standard reader works for supported fixtures | Strict profile incomplete |
| Determinism | Identical STORED artifacts | Verified on one toolchain/host |
| Distribution | Portable toolchain and native tests worked | Release matrix not built |
| Dependencies | Small test-only module set, pinned sums | Production graph not selected |
| Maintainability | Small separated probes | Production API deliberately absent |

No result demonstrates that Go fundamentally cannot provide the required filesystem or parser boundary. Switching language would not remove source mutation, private-file intent, archive ambiguity, output atomicity or parser amplification. Rust should be considered only if a focused Go follow-up fails a specific critical control or requires unacceptable unsafe/platform glue.

## Remaining gates
Implement and measure a trustworthy data-parser resource boundary; choose a reviewed Windows access strategy; define the strict ZIP profile; implement shared operation budgets; establish private temporary/output ACLs; bind full analysis eligibility to snapshot and policy; verify supported OSes. These are further experiments or production design gates subject to owner approval.

Do not promote this Windows-only syscall probe to a portable core. Keep platform-specific code behind explicit interfaces/build constraints when production is approved. No generic Rust memory-safety argument is used as evidence against Go.

Sources accessed 2026-12-05: [Go Root](https://pkg.go.dev/os#Root), [Windows Root implementation](https://go.dev/src/os/root_windows.go), [Go YAML status](https://pkg.go.dev/go.yaml.in/yaml/v4). Direct experiment evidence is in results/tests.jsonl and artifact hashes.
