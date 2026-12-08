# Desktop third-party notices

The project MIT licence covers CTFProof first-party material. Bundled third-party components retain their own terms. The Windows distribution includes the complete applicable licence and notice files under `licenses/`.

| Shipped component | Licence and attribution source |
|---|---|
| Wails v3.1.0 and Wails JavaScript runtime v3.1.0 | MIT, Lea Anthony. The npm tarball declares MIT but omits its licence text. Its published gitHead is the v3.1.0 source commit, so the distribution includes the exact release source licence for both. |
| go-ole v1.3.0 | MIT, Yasuhiro Matsumoto. The module supplies its licence and copyright text. |
| Go standard library and golang.org/x/sys | BSD 3-Clause, The Go Authors. Retain the applicable licence and patent grant texts from the toolchain and the desktop module version. |
| go.yaml.in/yaml/v4 v4.0.0 and its libyaml-derived code | Apache-2.0 and MIT terms for the derived subset. Retain the full module licence, its NOTICE, and the libyaml attribution and full MIT terms in CTFPROOF-ENGINE-NOTICES.md. |
| React, React DOM and Scheduler | MIT. Each installed runtime package supplies its own licence and copyright text. Exact resolved versions are in the frontend lockfile. |

Development tools such as Vite and TypeScript are not included in the Windows ZIP. The Microsoft Edge WebView2 Runtime is installed separately and is not redistributed in this ZIP.

The Go module lock and frontend lockfile pin the source dependencies. Packaging checks the `windows/amd64` Go dependency list against the approved set and fails if an additional Go module would be shipped without a notice review.
