# Third-party notices

The root [MIT licence](LICENSE) applies to CTFProof's first-party material. Vendored third-party material retains the licences and notices below.

## go-yaml v4.0.0

Module: **go.yaml.in/yaml/v4**. The vendored go-yaml material is under **Apache-2.0**, with the additional MIT terms for the libyaml-derived subset described below.

The full upstream [Apache License 2.0](vendor/go.yaml.in/yaml/v4/LICENSE), [NOTICE](vendor/go.yaml.in/yaml/v4/NOTICE), and applicable source-file attributions are preserved. Retain these texts and notices with redistribution as applicable. Apache-2.0 also requires prominent change notices on downstream-modified files.

### libyaml-derived subset

The following shipped paths are relative to the go-yaml module root. Each carries **Apache-2.0 AND MIT**, so both sets of terms apply.

- `internal/libyaml/emitter.go`
- `internal/libyaml/parser.go`
- `internal/libyaml/reader.go`
- `internal/libyaml/scanner.go`
- `internal/libyaml/writer.go`
- `internal/libyaml/yaml.go`

The upstream NOTICE lists two additional historical paths that are absent from this distribution. The original NOTICE is preserved in full.

Copyright lines from the shipped source headers:

```text
Copyright 2006-2010 Kirill Simonov
Copyright 2011-2019 Canonical Ltd
Copyright 2025 The go-yaml Project Contributors
```

The following historical MIT permission, condition, and disclaimer are reproduced from the [historical Go port licence](https://raw.githubusercontent.com/go-yaml/yaml/v3.0.1/LICENSE). The copyright lines above follow the pinned v4 source headers.

```text
Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## golang.org/x/sys v0.45.0

The vendored **golang.org/x/sys/windows** package is under **BSD-3-Clause** with a separate patent grant.

Copyright 2009 The Go Authors.

The full upstream [BSD licence](vendor/golang.org/x/sys/LICENSE), including its copyright notice, conditions, non-endorsement clause, and disclaimer, and the separate [PATENTS grant](vendor/golang.org/x/sys/PATENTS) are preserved. Retain the applicable notices for source redistribution and reproduce the BSD copyright notice, conditions, and disclaimer in the documentation or other materials accompanying binary redistribution. Distribute the preserved patent grant alongside the licence.
