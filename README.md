# CTFProof V1

CTFProof is an offline Go CLI for checking CTF challenge release inputs on Windows. It captures an immutable snapshot and validates the challenge manifest and supported ZIP structure. It scans supported player-facing UTF-8 files and supported ZIP members for declared flags and potential credential exposure. Findings use redacted evidence.

## Build and validate

Use Go 1.27.4 on Windows with the checked-in vendor tree. Replace the example paths below with your challenge directory and owner policy path.

```powershell
$env:GOTOOLCHAIN = 'local'
$env:GOPROXY = 'off'
$env:GOSUMDB = 'off'
New-Item -ItemType Directory -Force bin | Out-Null
go build -mod=vendor -o bin\ctfproof.exe .\cmd\ctfproof
.\bin\ctfproof.exe validate --policy ..\owner-policy.yml .\challenge
```

Supply an explicit owner-controlled YAML policy outside the challenge directory. The policy uses schema version **ctfproof.exposure/v1** and declares exact player paths, author-only paths, flags, and optional format rules and exception acknowledgements. Author-only content is excluded from exposure scanning. An exception acknowledges a finding without changing coverage or eligibility. See the [policy](docs/phase-2.3-content-exposure-policy.md) for the schema and supported formats.

## Read the result

| Exit | Meaning |
| --- | --- |
| 0 | Coverage is complete and there are no blockers. Warnings may remain. |
| 1 | Coverage is complete and at least one blocker was found. |
| 2 | Coverage is incomplete or validation failed. |

Check **coverage_complete** and **release_eligible** separately in the JSON report. Eligibility requires complete coverage, verified snapshot, policy, scope and rule-set bindings, the complete V1 detector set, at least one declared owner flag, and zero blockers. An exit code of 0 can therefore coexist with an ineligible release, such as when no flags were declared.

V1 inspects only the declared player scope. Unsupported selected content, including unsupported ZIP members, makes coverage incomplete. The tool does not recursively scan nested archives or run challenge content. The capture process does not provide an atomic snapshot of the entire directory.

The packaging interface can expose only the validated player-facing snapshot to an eligible caller. This version has no package writer or publication command.

See [CLI usage, supported formats and limits](docs/cli.md) and the [security threat model](docs/phase-0/08-security-threat-model.md). The [Phase 1 reports](docs/phase-1/) document historical experiments and their limitations.
