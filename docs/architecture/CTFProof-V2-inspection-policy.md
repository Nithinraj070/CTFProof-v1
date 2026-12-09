# CTFProof V2 inspection policy

Status checked 2026-12-10. The parser and immutable-snapshot binding are an internal foundation only. The CLI and Desktop do not yet offer a manifest-optional V2 workflow. A valid policy does not enable a parser, establish complete coverage, or make a release eligible.

The policy is an owner-supplied YAML file stored outside the challenge directory. It uses the strict `ctfproof.inspection/v2` schema. YAML aliases, custom tags, duplicate keys, unknown fields and multiple documents are rejected. Input is limited to the existing 64 KiB policy limit, depth to the existing 32-level limit, and parsed nodes to the existing 10,000-node limit. Parser failures use a fixed error and never echo policy values.

```yaml
schema_version: ctfproof.inspection/v2
challenge_name: Synthetic Web Challenge
scope:
  sources:
    - path: app/main.py
      disposition: player_facing
      profiles: [text-v1]
    - path: solution/answer.txt
      disposition: author_only
      profiles: []
flags:
  declaration: known
  declared_flags:
    - value: 'CTF{SYNTHETIC_ONLY}'
  formats: []
```

`scope.sources` must explicitly classify every file in the verified immutable snapshot. Player-facing sources must select at least one registered profile version. Author-only sources must select no inspection profiles. Paths use the existing canonical root-relative path rules. Paths must be unique under Windows case-insensitive comparison. Binding fails if any snapshot path is missing, any extra policy path exists, or the captured snapshot changes. Parent-assigned source IDs map back to the parent's verified path table; worker output cannot supply paths.

`flags.declaration` must be `known` with at least one explicit `declared_flags` value, or `no_flag` with an explicitly empty list. Missing, empty-known and contradictory declarations are invalid. Configured formats use bounded literal prefix/suffix rules and are limited to sixteen; arbitrary regular expressions are not accepted. Policy strings, including declared flags, are excluded from error messages and object formatting. The internal canonical policy and scope digests bind content and source scope but must not be emitted as public fingerprints.

Profile names are resolved against the trusted built-in registry. Registry presence does not mean the profile is supported: every current V2 profile is disabled until its implementation, worker boundary and acceptance tests pass. A selected disabled or unsupported profile cannot produce complete inspection. The parser currently records challenge name, scope, profile selections and flag declaration; it does not yet parse a present V1 challenge manifest, generate policy in the UI, manage intentional-artifact declarations, produce a V2 coverage report, or integrate eligibility. Explicit no-flag is not release authority.

The internal coverage reconciler now accounts for each player-facing source/profile pair. Missing outcomes remain `not_inspected`; unsupported, failed or partial outcomes cannot complete coverage. Author-only sources are counted as excluded with no profile outcomes. Full profile success requires the opaque `artifact.Result` produced by parent-side response validation and matching source, handler, policy, scope and snapshot bindings. Result fields cannot be constructed by external packages, and release eligibility remains permanently false in this foundation. No current profile is enabled, so complete V2 coverage has not yet been demonstrated end to end.

V1 continues to use its separate `ctfproof.exposure/v1` policy and existing CLI behavior. This document describes a V2-only input contract and does not change V1 reports, rules or eligibility.
