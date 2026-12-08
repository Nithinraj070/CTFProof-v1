# CTFProof

**An offline-first Windows CLI for checking CTF challenge release material before distribution.**

CTFProof helps challenge authors find known flags and credential-shaped material in the files they plan to give players. It validates a challenge manifest, checks supported ZIP archives, scans the explicitly declared player-facing scope, and reports findings without returning matched secret values.

CTFProof validates release inputs; it does not create or publish a player package.

## What V1 checks

- A root `challenge.yml` or `challenge.yaml` manifest with a non-empty `name`.
- The exact file scope declared in an external owner-controlled `ctfproof.exposure/v1` policy.
- Strict, single-disk classic ZIP archives using Stored or Deflate compression. ZIP64, encryption, unsupported methods, ambiguous layouts, links and unsafe paths are rejected. Members are inspected in memory; archives are not extracted.
- Supported UTF-8 text at the root and inside selected ZIP archives. Unsupported selected content makes coverage incomplete.
- Ten detector categories: exact declared flags, configured literal flag formats, structurally valid supported private keys, versioned GitHub and GitLab token formats, explicitly labeled AWS secret access-key values, generic credential assignments, database connection strings, credential-material paths and solution-material paths.

Exact declared flags and high-confidence supported credential matches are blockers. Format-shaped flags, generic assignments, database strings and suspicious paths are warnings. A path match alone is not proof of a secret. See the [approved policy](docs/phase-2.3-content-exposure-policy.md) for exact patterns and limitations.

## Requirements and build

V1 supports Windows. Go **1.27.4** was used for the V1 verification; the module declares Go 1.27.0. The complete vendor tree is included, so the build below does not need dependency downloads after you have obtained the source.

From a fresh checkout in PowerShell:

```powershell
$env:GOTOOLCHAIN = 'local'
$env:GOPROXY = 'off'
$env:GOSUMDB = 'off'
New-Item -ItemType Directory -Force bin | Out-Null
go build -mod=vendor -o bin\ctfproof.exe .\cmd\ctfproof
```

## Validate a challenge

Create an owner policy outside the challenge directory. List every captured file exactly once as player-facing or author-only. Declare the actual flags explicitly; CTFProof does not infer trusted flags from arbitrary YAML fields.

A minimal policy shape is:

```yaml
schema_version: ctfproof.exposure/v1
player_paths:
  - challenge.yml
  - handout.md
author_only_paths: []
declared_flags:
  - value: "CTF{SYNTHETIC_EXAMPLE}"
flag_formats: []
exceptions: []
```

Replace the example paths and synthetic flag with values for your own challenge. Do not put the policy in the challenge directory.

Run:

```powershell
.\bin\ctfproof.exe validate --policy C:\path\to\release-policy.yml C:\path\to\challenge
```

The command writes one JSON validation result to stdout. The schema and full field descriptions are in the [CLI guide](docs/cli.md).

| Exit code | Meaning |
| --- | --- |
| `0` | Coverage is complete and no blocker was found. Warnings may remain. |
| `1` | Coverage is complete, but at least one blocker was found. |
| `2` | Validation failed or coverage is incomplete. |

Check `coverage_complete` and `release_eligible` separately. Complete coverage does not mean the release is eligible: eligibility also requires verified snapshot, policy, scope and rule-set bindings, the complete V1 detector set, at least one declared flag, and no blockers. Warnings alone do not prevent eligibility. An empty `declared_flags` list always leaves the release ineligible. Exceptions acknowledge findings; they do not hide them or alter severity, coverage or eligibility.

## Security model and limitations

CTFProof captures file bytes into an immutable snapshot before inspection. Trusted workers receive captured data; challenge content is never executed. Worker responses contain bounded redacted findings and validated counters rather than raw ZIP member text. The core performs no network validation or dependency installation, but workers inherit the current user token and the application does not enforce OS-level network denial.

The snapshot is not an atomic image of the whole directory: files added after enumeration may not be included. Windows Job Objects constrain parser workers, but the parent application has no hard process-wide memory cap, and synchronous filesystem/process-launch calls cannot always be interrupted. Pattern coverage is finite; CTFProof cannot prove that a release contains no secrets.

V1 does not scan binary media, nested archives or Git history; validate credentials online; or use AI. Unsupported selected content, worker failures and exhausted limits make coverage incomplete. There is no package writer or publication command.

## Documentation and development

- [CLI, resource limits and detailed security boundaries](docs/cli.md)
- [Exposure policy and detector rules](docs/phase-2.3-content-exposure-policy.md)
- [Synthetic fixture guidance](docs/pilot/04-synthetic-challenge-fixture-guide.md)
- [Security threat model](docs/phase-0/08-security-threat-model.md)
- [Engineering history](docs/phase-1/)

Run the Windows test suite and static checks with the vendored dependencies:

```powershell
go test -mod=vendor ./...
go vet -mod=vendor ./...
```

Contributions should use synthetic flags and credential canaries only. Never submit real secrets or unreleased challenge flags. Use the repository issue tracker for questions and proposed changes.

## License

First-party CTFProof material is MIT licensed; see [LICENSE](LICENSE). Third-party components keep their own terms; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
