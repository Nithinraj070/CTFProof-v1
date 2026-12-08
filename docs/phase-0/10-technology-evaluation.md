# Technology evaluation
Research/proposal date and source access date: 2026-12-04. No compiler, parser or package was installed or benchmarked.

## Meaningful alternatives
| Technology | Fit | Cost / risk | Decision |
|---|---|---|---|
| Go CLI | Native binaries, standard archive/hash/JSON facilities; root-relative APIs | GC/resource budgets; YAML dependency; platform filesystem behaviour | Preferred conditional stack |
| Rust CLI | Ownership-based memory safety, strong typed modelling, native binaries | More library integration and lifetime complexity; path safety still needs design | Strong alternative if spike favours it |
| Python CLI | Close to existing CTF tooling; mature data tooling | Runtime/environment distribution; hostile-input budget isolation and packaging require care | Viable, weaker fit for dependency-light binary goal |
| Node/TypeScript CLI + UI | Useful if dashboard dominates | Runtime and frontend dependencies unjustified for static scanner | Defer |

[Go filesystem design](https://go.dev/blog/osroot) supports the containment proposal. [Rust ownership documentation](https://doc.rust-lang.org/book/ch04-01-what-is-ownership.html) explains compile-time memory management. [Python ZIP documentation](https://docs.python.org/3/library/zipfile.html) illustrates archive support and limitations. Language memory safety never proves safe file selection or resource bounds.

## Proposed stack
Use a supported stable Go toolchain selected at implementation time, standard flag parsing unless usability requires a reviewed small CLI library, standard JSON/text output, SHA-256 inventory hashes and a deliberately restricted ZIP writer. Use YAML only at the adapter boundary with an actively maintained data-only parser whose AST exposes duplicates/tags/aliases before normalisation. Do not select a specific YAML package without examining its current maintenance, licence, parser limits and fuzz history.

Bundle rule data and schemas with the release. Do not retrieve remote JSON Schema references. Defer a general schema engine if a small explicit typed subset gives clearer compatibility. TOML or JSON can represent the separate release policy; recommend JSON initially to minimise parsing dependencies. This is a usability tradeoff requiring pilot feedback.

No React, database, AI model, cloud SDK, Docker client or executable plugin engine is needed. Optional scanner integration must be separately selected, version pinned and excluded from the core offline guarantee. Gitleaks is a candidate baseline, not a mandatory embedded dependency.

## Feasibility gate
Before full implementation, evaluate root-relative opening on supported OSes, Windows junction/alternate-stream handling, file identity during snapshotting, archive central-directory memory limits and YAML pre-allocation bounds. Compare Go and Rust with the same hostile fixture corpus and measure RAM/time against document 07 limits.

If limits cannot be enforced reliably in-process, consider a constrained parser helper process launched from the trusted binary, with explicit inherited environment control. Such a helper parses data only; it must not execute challenge code. Reject unsupported input rather than bypass limits.

Licences, exact dependency versions, target architectures and signing availability remain release decisions. Recommend initial amd64 Linux/Windows and arm64 macOS support only if actual build and security checks are available; do not advertise untested platforms.
