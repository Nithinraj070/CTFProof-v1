# CTFProof

**Check the release material you intend to hand to players.**

CTFProof is an offline-first Windows CLI for CTF challenge authors and release reviewers. It validates a challenge manifest and an explicit owner policy, inspects supported ZIP archives, and scans the declared player-facing text scope for documented flag and credential patterns. It reports redacted findings and whether inspection coverage is complete.

CTFProof validates release inputs. It does not build or publish a player package.

## Download for Windows

Open the [GitHub Releases page](https://github.com/Nithinraj070/CTFProof-v1/releases). Download a Windows AMD64 executable or ZIP only when those assets are listed on a **published** release. Draft releases are not public downloads. If no binary asset is available, use the source-build instructions below.

The ZIP distribution contains the executable, README, licence and third-party notices, the CLI guide, and the approved exposure policy documentation. The standalone executable is also attached separately.

### Verify the download

Download SHA256SUMS.txt and the executable or ZIP from the same release. In PowerShell, calculate each file's digest:

~~~powershell
Get-FileHash .\ctfproof-v1.1.0-windows-amd64.exe -Algorithm SHA256
Get-FileHash .\ctfproof-v1.1.0-windows-amd64.zip -Algorithm SHA256
~~~

Compare each Hash value with the matching filename in SHA256SUMS.txt. A matching digest checks that the file bytes match that checksum list. It does **not** independently establish who published either file. V1.1.0 binaries are not Authenticode-signed.

### Extract and run

Extract the ZIP to a directory you control, open PowerShell there, and run:

~~~powershell
.\ctfproof-v1.1.0-windows-amd64.exe validate --policy C:\path\to\release-policy.yml C:\path\to\challenge
~~~

CTFProof V1.1.0 distribution supports Windows AMD64 only. It does not claim Windows ARM64, Linux, or macOS support.

## Prepare an owner policy

The owner-controlled ctfproof.exposure/v1 policy must be stored outside the challenge directory. It defines which captured files are player-facing and which are author-only. Declare actual flags explicitly; CTFProof does not recursively infer trusted flags from arbitrary YAML fields.

~~~yaml
schema_version: ctfproof.exposure/v1
player_paths:
  - challenge.yml
  - handout.md
author_only_paths: []
declared_flags:
  - value: "CTF{SYNTHETIC_EXAMPLE}"
flag_formats: []
exceptions: []
~~~

Replace the sample paths and synthetic flag with values for your release. Do not commit real unreleased challenge flags or credentials.

## What V1 checks

CTFProof validates a root challenge.yml or challenge.yaml manifest, checks the exact scope declared by the owner policy, and accepts only strict single-disk classic ZIP archives using Stored or Deflate compression. Supported UTF-8 text is inspected at the root and inside selected ZIP members; archive members are not extracted.

The ten detector categories are exact declared flags, configured literal flag formats, supported structurally valid private keys, versioned GitHub tokens, versioned GitLab tokens, explicitly labelled AWS secret access-key values, generic credential assignments, database connection strings, credential-material paths, and solution-material paths. Exact declared flags and high-confidence supported credential matches are blockers. Format-shaped flags, generic assignments, database strings, and path matches are warnings. A path match alone is not proof of exposure.

The result distinguishes coverage_complete from release_eligible. Complete coverage describes only the exact player-facing scope in the owner policy; it does not claim that the entire challenge directory was scanned. Eligibility also requires verified snapshot, policy, scope and rule-set bindings, all ten V1 detectors, at least one explicitly declared flag, and no blocker. An empty declared_flags list always leaves the release ineligible. Warnings alone do not prevent eligibility, while incomplete coverage always fails closed. Exceptions acknowledge findings; they never hide findings, lower severity, or alter coverage or eligibility. See the [approved exposure policy](docs/phase-2.3-content-exposure-policy.md) for rule details.

## Build from source

The repository includes the complete vendor tree. With Go 1.27.4 installed, build without downloading Go dependencies:

~~~powershell
$env:GOTOOLCHAIN = 'local'
$env:GOPROXY = 'off'
$env:GOSUMDB = 'off'
New-Item -ItemType Directory -Force bin | Out-Null
go build -mod=vendor -trimpath -buildvcs=false -ldflags="-s -w" -o bin\ctfproof.exe .\cmd\ctfproof
~~~

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Coverage is complete and no blocker was found. Warnings may remain; eligibility is reported separately. |
| 1 | Coverage is complete, but at least one blocker was found. |
| 2 | Invocation failed or coverage is incomplete. |

Check coverage_complete and release_eligible separately. Warnings alone do not prevent eligibility. Incomplete coverage always fails closed.

## Security model and limits

CTFProof captures files into an immutable snapshot before inspection and does not execute challenge content. Its parser workers receive captured data and return bounded, redacted results. The application has no network client, but it does not enforce OS-level network denial.

Detection patterns are finite; CTFProof cannot prove a release contains no secrets. It does not scan binary media, nested archives, or Git history; validate credentials online; or use AI. Unsupported selected content, worker failure, cancellation, or exhausted limits makes coverage incomplete. The snapshot is not an atomic image of the whole directory; files added after enumeration may be omitted. Workers inherit the current user token, and the application does not enforce OS-level network denial. The parent process has no hard process-wide memory cap, and synchronous filesystem or process-launch calls may not be interruptible. There is no package writer or publication command.

## Documentation

- [CLI guide, resource limits, and detailed security boundaries](docs/cli.md)
- [Approved exposure policy and detector rules](docs/phase-2.3-content-exposure-policy.md)
- [Synthetic fixture guidance](https://github.com/Nithinraj070/CTFProof-v1/blob/main/docs/pilot/04-synthetic-challenge-fixture-guide.md)
- [Security threat model](https://github.com/Nithinraj070/CTFProof-v1/blob/main/docs/phase-0/08-security-threat-model.md)
- [Release history](https://github.com/Nithinraj070/CTFProof-v1/releases)
- [Third-party licence notices](THIRD_PARTY_NOTICES.md)

## Development checks

On Windows, with Go 1.27.4 and the vendored dependencies:

~~~powershell
go test -mod=vendor ./...
go vet -mod=vendor ./...
~~~

Use synthetic flags and credential canaries in tests. Never submit real secrets or unreleased challenge flags.

## Licence

First-party CTFProof material is MIT licensed; see LICENSE. Third-party components retain their own terms; see THIRD_PARTY_NOTICES.md.
