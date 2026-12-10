# CTFProof Desktop V2.0

CTFProof Desktop is a local Windows AMD64 review application for challenge authors. Its manifest-less workflow uses the versioned `ctfproof.inspection/v2` owner policy and the shared Go inspection coordinator. It does not create release packages.

## Review a challenge

1. Select a challenge directory. The app securely inventories and captures a bounded preview to identify format candidates. Every discovered source must be classified as **Player-facing** or **Author-only**.
2. Select the format profiles to request for player-facing sources. Candidate identification is bounded metadata only; it does not mean a parser is active.
3. Enter explicitly declared flag values or confirm that the challenge has no flags. Optional literal prefix/suffix formats are bounded candidates. The app does not infer trusted flags from arbitrary YAML.
4. Review the generated V2 policy. You can validate it in memory or save a new policy file outside the challenge directory. The file contains owner-supplied values; keep it private.
5. Validate. The Go service recaptures the source through verified handles, binds the V2 policy to that immutable snapshot, identifies candidates and scans player-facing bytes for exact UTF-8, UTF-16LE and UTF-16BE flag representations. Matched values and sensitive path components are redacted.
6. Review raw-byte scan status separately from format-profile coverage. Format-specific profiles remain inactive while the required Windows parser isolation is unverified. Therefore format coverage remains incomplete and release eligibility remains false. Exported JSON follows the same redaction rules.

Raw-byte matching can find a literal inside binary data, including a compressed archive byte stream, but it does not parse archive members or establish archive coverage. A no-match result does not mean a file format was fully inspected. Nested archives, packet structure, PDF/Office content, image metadata, memory structures, executable behavior and Git history are not inspected by this V2 workflow. CTFProof does not execute challenge content, validate credentials online or build packages.

An inventory refresh clears the last report. Validation fails closed if secure capture, policy binding or raw scanning is incomplete. The workflow does not claim an atomic whole-directory snapshot; it scans the captured bytes bound to the validated V2 policy.

## Build from source

Use Windows AMD64, Go 1.27.4, Node.js 24 and PowerShell 7. Frontend dependencies are pinned by `desktop/frontend/package-lock.json`; the Desktop module is separate from the CLI's root vendor-mode build.

~~~powershell
npm --prefix desktop/frontend ci
npm --prefix desktop/frontend test
npm --prefix desktop/frontend run typecheck
npm --prefix desktop/frontend run build

Push-Location desktop
go test -mod=readonly -tags production ./...
go vet -mod=readonly -tags production ./...
Pop-Location
~~~

The first dependency installation requires the pinned packages to be available locally or through npm. Choose a new output directory outside the repository when using `desktop/package.ps1`; the script creates build outputs, a ZIP and checksums there.

See [the security and integration boundary](ARCHITECTURE.md) and [applicable third-party licences](THIRD_PARTY_NOTICES.md).
