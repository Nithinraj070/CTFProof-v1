# V2 inspection coordinator status

`internal/v2inspection` currently provides a parent-owned, fail-closed
preflight. It verifies the parsed owner policy, its binding to the immutable
snapshot, and the snapshot digest; assigns source IDs from the bound snapshot;
charges one shared bounded prefix-identification budget; records candidate
formats; and reconciles every declared source and selected profile. Reports
contain source IDs and fixed reason codes, not owner paths or source bytes.

This is not a completed inspection pipeline. The compile-time profile table is
metadata only and every profile remains inactive. A selected profile therefore
remains `not_inspected` pending verified parser isolation; an unrecognized
selected format is `unsupported`. The coordinator dispatches no worker, accepts
no worker response, runs no detector, and cannot return complete coverage or
release eligibility. Empty selected-profile sets also remain incomplete.

The earlier Windows AppContainer worker probe did not establish a working,
OS-enforced isolation boundary. No parser activation or OS security
configuration change is authorized by this implementation. Synthetic
coordinator tests exercise binding, identification, scope reconciliation and
fail-closed outcomes only; they do not demonstrate worker isolation or parser
containment.

The next coordinator milestone requires a parent-owned handler interface and
dispatch path that consumes validated `artifact.Result` capabilities, validates
response cardinality and provenance, collects centrally scanned findings, and
accounts for nested inspection surfaces. Until isolation is independently
verified, those paths must use safe test doubles only and all production
inspection remains incomplete.
