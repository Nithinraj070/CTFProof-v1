# YAML parser resource limits

Historical feasibility report. The lab sources and raw logs are outside this snapshot. See the [V1 CLI documentation](../cli.md) for current behavior.

Date: 2026-12-05. Tested environment: Windows/amd64 with bundled Go 1.27.4 and `go.yaml.in/yaml/v4` v4.0.0. Inputs were generated synthetic YAML only.

## Verdict

**PASS — the required resource controls were demonstrated under this tested configuration.** The in-process parser alone does not provide a complete resource boundary. A trusted worker prototype, given a byte-capped request and placed in a Windows Job Object before the request is sent, enforced tested memory and process-time limits; a parent wall-clock deadline forcibly terminated a stalled worker. All invalid, oversized, over-limit, crashed, or timed-out cases produced no success response.

This is a feasibility result for the current Windows/amd64 host, not production approval or cross-platform validation. The worker is exercised through a trusted Go test binary, not a finished standalone product helper. The residual risks below remain open.

## Parser API and source review

The candidate already present in the isolated module is `go.yaml.in/yaml/v4` v4.0.0. Its package documentation identifies v4 as actively developed and documents `yaml.Load`, `yaml.Node`, and the public `LoaderLimitsPlugin` API. The relevant local source inspected was `plugin.go`, `plugin/loaderlimits/plugin.go`, `internal/libyaml/constructor.go`, `internal/libyaml/loader.go`, `internal/libyaml/options.go`, and `yaml.go` in the v4.0.0 module cache. No package was installed or downloaded for this subtask.

The public loader-limit interface has two callbacks:

- `CheckDepth` runs as parser nesting increases and can abort at depth 33 when the trusted limit is 32.
- `CheckAlias` runs during construction when an alias is expanded. It can stop alias expansion, but it is not a general alias-definition counter. When loading to `yaml.Node`, v4 preserves aliases as `AliasNode` entries rather than expanding them; the experiment confirms the callback does not count those entries. The data-only AST is therefore scanned and all aliases and anchors are rejected after parsing. This does not make their syntax or node allocation disappear.

There is no corresponding documented callback for total nodes, anchor definitions, document count, tokens, bytes processed, parser work, allocation, or elapsed time. The v4 package-level `yaml.Load` requires exactly one document by default. Its inspected implementation checks for an extra document by loading it into a generic value before returning an error. Thus the second document is rejected, but it is not stopped before the parser composes it. The 64 KiB input cap and worker limits bound that work. `WithSingleDocument` was not used: its documented behavior intentionally ignores later documents.

`yaml.WithUniqueKeys()` rejects duplicate mappings. The experiment loads only into `yaml.Node`, applies a fixed trusted options list, rejects custom tags and unexpected `name` types, and never unmarshals into application-defined objects. No parser replacement plugin, YAML-supplied options, plugin registration, or repository-controlled limit is enabled. Parser errors are mapped to a generic incomplete result; raw values and library error messages are not returned in the worker protocol.

The node limit of 10,000 and zero-anchor/zero-alias rules are enforced by the post-load AST walk. These checks happen after v4 has created the AST. Depth is the only proposed structural limit demonstrated in the parser callback itself. Input length is checked before the call to `yaml.Load`, though the caller's byte slice already exists; a production reader must cap file reads before it allocates an unbounded slice.

## Fixed profile evaluated

| Control | Fixed value | Enforcement point and result |
|---|---:|---|
| Manifest bytes | 64 KiB | Rejected before parser call and before worker launch; the caller still owns the input buffer. |
| Nesting depth | 32 | Trusted `LoaderLimitsPlugin` callback; 40 nested containers stopped at 34 callback invocations before an AST walk. |
| AST nodes | 10,000 | Post-parse walk; wide input rejected upon examining node 10,001. |
| Documents | 1 | `yaml.Load`'s exact-one-document contract; second document rejected, after it is parsed into a generic temporary value. |
| Alias definitions | 0 | Alias nodes counted and rejected in the post-parse tree. The expansion callback is an additional guard but did not count `AliasNode`s in the `yaml.Node` path. |
| Anchor definitions | 0 | Post-parse tree walk; a fixture with 300 anchors was rejected after AST creation. |
| Wall-clock deadline | 60 seconds target | Parent timer terminates the worker's Job Object. The forced-termination path was exercised at 300 ms, not by waiting 60 seconds. |
| Process user CPU time | 60 seconds target | Windows Job Object process-time limit. A 250 ms test limit stopped a spinning worker after about 4.51 seconds wall time, showing periodic enforcement rather than a precise wall deadline. |
| Worker committed memory | 128 MiB candidate | Windows Job Object per-process committed-memory limit. Parser cases peaked at 55,042,048 bytes including the Go test worker's startup. A separate 96 MiB quota probe reached 100,663,296 bytes and returned no success frame. |

The 128 MiB worker limit is a starting proposal based on the measured worker baseline and parser fixtures, not a universal memory budget. It needs measurement in a dedicated production helper and on supported Windows configurations.

## Tests and resource measurements

Synthetic cases covered normal and extremely wide sequences, 40-level nesting, 20 alias uses, a cyclic alias, 300 anchors, duplicate keys, custom tags, two documents, a 60 KiB scalar, malformed UTF-8, null and numeric names, 5,000 mapping entries, malformed syntax, and input above 64 KiB. Every invalid or over-limit case was rejected. The normal case and 60 KiB scalar were accepted. A path-safe error result did not include YAML values.

| Worker case | Input bytes | TotalAlloc delta | Peak committed bytes | Outcome |
|---|---:|---:|---:|---|
| Normal manifest | 35 | 8,432 | 50,823,168 | Accepted; seven AST nodes. |
| Wide sequence | 36,024 | 4,324,944 | 55,042,048 | Rejected after examining 10,001 nodes. |
| 5,000 mapping entries | 43,904 | 2,696,504 | 53,653,504 | Rejected after examining 10,001 nodes. |
| Deep structure | 102 | 19,840 | 50,323,456 | Rejected at depth callback 34; no AST walk. |
| 20 aliases | 94 | 13,464 | 51,097,600 | Rejected; all 20 alias nodes were counted in the AST. |
| 300 anchors | 2,314 | 117,928 | 50,913,280 | Rejected; 300 anchors and 307 nodes counted after load. |
| 60 KiB scalar | 61,446 | 358,600 | 51,253,248 | Accepted; four AST nodes. |

The parser measurement run's maximum counters were 10,001 examined nodes, 34 depth callbacks before rejection, and five alias callbacks across its multi-document check. These are instrumentation observations, not a complete parser-work counter. Several sub-millisecond error cases measured as 0 ns at the test timer resolution. Worker wall times include process startup; process CPU times were coarse on this host. `TotalAlloc` is cumulative allocation, not peak memory or a hard cap. Peak committed-memory figures come from Job Object accounting and are not working-set/RSS measurements.

The worker controls were also exercised independently: a synthetic 10-second sleep was terminated by the parent at a 300 ms deadline in about 308 ms; a spinning helper with a 250 ms process user-time limit exited without a response after about 4.51 seconds; a trusted helper attempting a 256 MiB allocation under a 96 MiB process limit reached the 96 MiB committed-memory ceiling and returned no response; and a simulated unexpected worker exit returned no success frame. In all such cases, the caller returned an error. The memory test records the observed ceiling and missing result, but does not distinguish an OS kill from a Go allocation failure after the quota stopped further commitment.

Raw, value-free output: focused Windows test log (historical lab evidence), vet output (historical lab evidence), and exit codes (historical lab evidence).

## In-process parser versus trusted worker

| Area | v4 in-process | v4 in a supervised worker |
|---|---|---|
| Depth | During-parse callback. | Same callback, plus process limits. |
| Nodes and anchors | Checked after AST allocation. | Still checked after AST allocation, but allocation is inside the worker memory limit. |
| Aliases | AST path preserves aliases; post-parse scan rejects them without expanding them. Callback is only an expansion guard. | Same data-only path; worker memory/time bounds contain parser and AST allocations. |
| Documents | Exact-one API rejects extras after checking the next document. | Same behavior, bounded by input, depth, memory, and wall time. |
| Memory | TotalAlloc observation and Go runtime memory limit are not a hard process boundary. | Windows Job Object caps per-process committed memory; test observed the configured cap. |
| Time | No cancellation hook or total-work callback. A caller timeout cannot stop a synchronous parse in the same process. | Parent wall-clock timer calls `TerminateJobObject`; the Job Object process user-time limit is an additional CPU cap. |
| Crash isolation | Parser panic or fatal runtime memory failure affects the application process. | Worker exits without a valid fixed-size success frame; caller returns incomplete. |
| Complexity | Fewer processes, but does not meet the hostile-input hard-bound requirement on its own. | More startup and IPC work; recommended for untrusted manifests. |

## Windows worker findings

The isolated Windows worker uses `CreateJobObjectW`, `SetInformationJobObject`, `AssignProcessToJobObject`, `QueryInformationJobObject`, and `TerminateJobObject`. It sets per-process committed-memory and user CPU-time limits plus kill-on-job-close. The parent starts the helper, assigns it to the Job Object, then sends the length-prefixed input. The helper receives only a one-byte trusted mode, a 32-bit length, and at most 64 KiB of YAML. It returns a fixed 40-byte status/metrics frame; no raw YAML or parser error text is sent back. The test helper environment contains only `SystemRoot` and a fixed helper marker.

This harness uses the current test executable as its child so no new executable or production entry point was added. It assigns the child after process start but before sending any input; a production helper should use a dedicated minimal executable and ensure it cannot receive data until job assignment succeeds. The helper inherits the current process security token and outer job context; this experiment does not create a restricted user, AppContainer, private ACL, or network-denial policy. If job creation, limit setup, assignment, parsing, framing, or child exit fails, the caller has no success response and rejects the manifest. There is no parser fallback.

Microsoft documents Job Object process memory as committed-memory accounting, process user time in 100-nanosecond ticks, process termination on CPU-time excess, and `TerminateJobObject` for killing all job processes. Nested-job behavior depends on Windows version and parent-job policy. Assignment worked on this host, but its Windows build was not captured; unsupported or incompatible job assignment must remain fail-closed.

## Recommendation and compatibility limits

Use v4.0.0's data-only `yaml.Node` path in a dedicated trusted worker. Read at most 64 KiB plus one byte before parsing; set depth 32 with a fixed trusted loader-limits plugin; explicitly require exactly one document; reject more than 10,000 nodes, every anchor and alias, custom tags, duplicate keys, unexpected scalar types, and any parser uncertainty. Keep worker limits outside YAML configuration: start with a 128 MiB per-process committed-memory cap and a 60-second parent wall-clock deadline, with a 60-second Windows process user-time cap as an additional control. Return only a generic status and bounded metadata. Treat worker setup failure, timeout, quota event, malformed frame, parser error, crash, or nonzero exit as incomplete, and connect only a complete result to any later packaging gate.

The worker is the resource boundary; v4 callbacks and the AST policy remain useful inner checks. Do not run hostile YAML in the main process and do not fall back to v3 or an unrestricted parser.

The worker prototype is Windows-only. For future Linux support, cgroup v2 offers `memory.max` as a hard cgroup memory limit and `cpu.max` as a per-period bandwidth limit; the kernel documentation notes memory use can temporarily exceed `memory.max` and invokes the cgroup OOM path when it cannot reclaim enough. `cpu.max` is not a total CPU-time or wall-clock deadline, so a supervisor watchdog would still be needed. For macOS, the reviewed `setrlimit` documentation includes `RLIMIT_CPU`, while `RLIMIT_DATA` caps the data segment and soft limits may signal without stopping execution; this is not evidence of an equivalent whole-process committed-memory bound. A parent watchdog and a separately validated memory-isolation mechanism would need investigation. Neither platform design was implemented or tested. The test binary, single Windows/amd64 environment, unknown Windows build, timer granularity, and lack of production packaging integration prevent a cross-platform or product-level guarantee. No challenge was run, no Docker or system installation was used, and no account or privilege setting changed. Parser core imports contain no network client; tests ran offline with `GOPROXY=off` and `GOSUMDB=off`, but no OS-level network denial test was performed.

## Validation and references

Ran with the bundled Go 1.27.4 Windows/amd64 toolchain and offline module settings:

```text
go test -v -count=1 -timeout=60s ./yaml
go vet ./yaml
```

Both exited 0. The suite includes existing parser comparison and v3 baseline checks, new v4 adversarial cases, worker deadline/memory/CPU/crash controls, and fuzz seed cases. No timed fuzz campaign was run in this subtask.

Primary references accessed 2026-12-05:

- go-yaml [v4 package API and loader-limit interface](https://pkg.go.dev/go.yaml.in/yaml/v4)
- go-yaml [loaderlimits package](https://pkg.go.dev/go.yaml.in/yaml/v4/plugin/loaderlimits)
- go-yaml v4.0.0 source: [`plugin.go`](https://github.com/yaml/go-yaml/blob/v4.0.0/plugin.go), [`plugin/loaderlimits/plugin.go`](https://github.com/yaml/go-yaml/blob/v4.0.0/plugin/loaderlimits/plugin.go), [`internal/libyaml/loader.go`](https://github.com/yaml/go-yaml/blob/v4.0.0/internal/libyaml/loader.go), and [`internal/libyaml/constructor.go`](https://github.com/yaml/go-yaml/blob/v4.0.0/internal/libyaml/constructor.go)
- Microsoft [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)
- Microsoft [`JOBOBJECT_BASIC_LIMIT_INFORMATION`](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_limit_information)
- Microsoft [`JOBOBJECT_EXTENDED_LIMIT_INFORMATION`](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_extended_limit_information)
- Microsoft [`SetInformationJobObject`](https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-setinformationjobobject)
- Linux kernel [cgroup v2 documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- Apple [setrlimit(2) documentation](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setrlimit.2.html)
