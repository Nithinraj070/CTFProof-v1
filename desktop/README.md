# CTFProof Desktop V2.0

CTFProof Desktop is a local Windows AMD64 review application for challenge authors. It uses the same validation engine as the CLI. The application validates release inputs and exports redacted reports.

## Review a challenge

1. Select your challenge directory. Review the file list and classify every captured file as **Player-facing** or **Author-only**. Selected ZIP archives are inspected as a unit.
2. Enter the actual flags you explicitly declare. Flag formats and exceptions are optional. Exceptions acknowledge findings and have no effect on their severity or eligibility.
3. Review the generated policy. You can run without saving it. If you save a policy, choose a new file outside the challenge directory. The saved YAML contains the flags you entered. Keep it private.
4. Start validation. Read coverage, eligibility and findings separately. A complete scan can have blockers. A warning alone does not prevent eligibility. With no declared flags, the release remains ineligible.
5. Export the redacted JSON report to a new file outside the challenge if needed.

An inventory refresh clears the last report and lets you review changes before proceeding. A mismatch between discovery and secure capture fails closed. The app never extracts archives or executes challenge material. Binary media, nested archives and Git history are outside scanning scope. The scanner can miss unknown, undeclared or disguised values, and it does not validate credentials online or build packages.

## Run a packaged build

Use 64-bit Windows with the **Microsoft Edge WebView2 Runtime**. Extract the ZIP and launch the executable. Preview builds are unsigned unless explicitly stated. Check the ZIP or EXE against the matching entry in SHA256SUMS.txt with PowerShell's Get-FileHash -Algorithm SHA256; the checksum checks bytes against the list.

## Build from source

Use Go 1.27.4, Node.js 24, and PowerShell 7. Run these commands from the repository root. Desktop dependencies use the module and lockfile in desktop; the CLI's vendored workflow is separate.

~~~powershell
npm --prefix desktop/frontend ci
npm --prefix desktop/frontend test
npm --prefix desktop/frontend run typecheck
npm --prefix desktop/frontend run build

Push-Location desktop
go test -mod=readonly -tags production ./...
go vet -mod=readonly -tags production ./...
Pop-Location

pwsh -NoProfile -File desktop/package.ps1 -OutputDirectory C:\Projects\CTFProof-desktop-v2-review\distribution
~~~

Choose a new output directory outside the repository. Packaging builds the executable from the bundled frontend and generates the ZIP and checksums. The initial dependency install requires network access. No Wails nightly CLI or dev proxy is needed for the production build.

See [the security and integration boundary](ARCHITECTURE.md) and [applicable third-party licences](THIRD_PARTY_NOTICES.md).
