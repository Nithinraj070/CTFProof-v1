# YAML parser evaluation

Historical feasibility report. The lab sources and raw logs are outside this snapshot. See the [V1 CLI documentation](../cli.md) for current behavior.
Date/access date: 2026-12-05. Dependency choices here apply to experiments only.

## Candidates inspected
| Candidate | Maintenance/version evidence | Licence inspection | Parsing/control assessment |
|---|---|---|---|
| go.yaml.in/yaml/v3 v3.0.6 | Maintained legacy branch; frozen API/security fixes per current v4 docs | Local LICENSE contains MIT for ported files plus Apache terms | Node AST supports explicit semantic checks; no selected during-parse node budget |
| go.yaml.in/yaml/v4 v4.0.0 | Current active-development major; release 2026-11-04 | Local top-level Apache-2.0; per-file notices still matter | Node API and configurable loading; loader-limit callback surface exists |
| goccy/go-yaml v1.19.2 | Tagged release and active issue/PR surface | MIT file inspected | Separate lexer/parser/AST; ParseBytes tokenises whole input before parser call |

Sources: [v4 docs/status](https://pkg.go.dev/go.yaml.in/yaml/v4), [YAML releases](https://github.com/yaml/go-yaml/releases), [goccy releases](https://github.com/goccy/go-yaml/releases), [goccy source](https://github.com/goccy/go-yaml/blob/v1.19.2/parser/parser.go). Exact downloaded source versions and checksums are recorded in go.sum and results/*download.json. Repository stars were not used for selection.

## Executed v3 policy
Reject input above 1 MiB before parsing. Parse into yaml.Node only, never custom application objects. Reject multiple documents, aliases/anchors, merge keys, custom tags, duplicate/non-string keys, post-parse depth above 32 and nodes above 10,000. Enforce a deliberately small sample schema: nonempty string name and string-list files if present. This is not complete ctfcli validation.

Fixtures verify null/numeric/boolean/date names rejected, quoted/string semantics preserved, malformed structures rejected and YAML 1.1-style “yes” treated as a string. A successful parse is only the first stage; unknown fields are not fully validated by this sample.

## Resource evidence
| Fixture | Candidate | Allocated bytes in recorded run | Outcome |
|---|---|---:|---|
| 40,019-byte wide sequence | v3 policy | 4,609,128 | Rejected after AST allocation |
| Same wide sequence | v4 bare AST | 4,614,192 | Parsed; no strict policy applied |
| Same wide sequence | goccy AST | 23,617,856 | Parsed; no strict policy applied |
| 1 MiB scalar | v4 | 6,297,600 | Parsed |
| 1 MiB scalar | goccy | 50,589,272 | Parsed |
| 200 flow nesting levels | v4 and goccy bare AST | About 265/279 KB | Both parsed |

Measurements use runtime.MemStats.TotalAlloc deltas; they are cumulative allocations, not peak RSS, worst-case bounds or comparative performance benchmarks. Scheduling and GC affect time measurements.

v3 source has internal nesting constants around 10,000, not the project limit of 32. v4 source exposes a loader-limits callback during nesting; it has not been configured/tested here because the current experiment uses no extensibility configuration. No repository-selected parser/plugin facility was enabled. A hard total allocation limit and cancellation guarantee remain unproved for all candidates.

## Decision
Use the v3 result as baseline evidence only; prefer evaluating the actively maintained v4 data-only path next, with fixed trusted options and no repository-selected plugins. No parser is approved as production-safe under a hard memory/time contract yet. Reduce tentative manifests to 64 KiB, and require during-parse controls or an OS-supervised data parser worker before handling fully hostile inputs. A worker would run trusted parser code only, never challenge content. Do not switch to Rust on these results; parser resource accounting is an architectural concern in either language.

Evidence: comparison source (historical lab evidence), measurements and validation results (historical lab evidence).
