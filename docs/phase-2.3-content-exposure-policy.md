# Phase 2.3 — Content Exposure Scanning Policy

**Status:** owner-approved V1 policy. Component 4 integration is complete and has been merged into `main`. All ten rules are mandatory for V1; the immutable detector gate is enabled only after the implementation and test set were reviewed.

**Date:** 2026-12-06
**Scope:** approved rules and coverage contract for text in a declared player-facing release, including supported text members of strictly validated ZIP archives.

## 1. Approved direction and current implementation state

The following V1 decisions are approved:

- Exact declared flags and high-confidence credential matches are `BLOCKER` findings in confirmed player-facing scope.
- Bounded literal prefix/suffix flag formats are `WARNING` candidates. Arbitrary owner-supplied regular expressions are out of scope.
- Only explicit owner-controlled declared flags are trusted. An empty `declared_flags` list can never produce `release_eligible=true`.
- All ten rule IDs in Section 3.3 are mandatory V1 detectors. During incremental development, release eligibility remains false until the complete set is implemented and tested.
- Generic password/API-key assignments, database connection strings, and suspicious paths are warnings initially.
- AWS `BLOCKER` requires a non-placeholder secret value in an explicitly labeled `aws_secret_access_key` field. Access-key IDs alone are never findings.
- Exceptions acknowledge findings only. They do not suppress findings, downgrade severity, bypass blockers, or change coverage.
- Provider token rules use reviewed, versioned patterns; prefix-only matches are never `BLOCKER` findings.
- The supported UTF-8 text profile includes `.pem`, `.key`, `.env` patterns, template files, and common extensionless private-key filenames.
- Findings must not contain matched values or source snippets. Sensitive path components are replaced with `[REDACTED]`.
- Unsupported, failed, or partial inspection is `INCOMPLETE` and fails closed. Warnings alone do not block initial release eligibility.
- Binary media, nested archives, Git history, network validation, and AI detection remain out of scope.

Component 3 runs all ten V1 rules on selected root text and supported ZIP members. The Windows workers check the policy and captured bytes and return bounded numeric findings and path redaction masks for parent resolution. Component 4 reports terminal root-source and ZIP-member dispositions separately and gates eligibility on complete coverage, non-empty declared flags, verified snapshot/policy/scope/rule-set bindings, and zero blockers. Warnings remain visible and do not block eligibility. The result and package capability remain bound to the immutable snapshot and owner policy.

## 2. Trust boundary and scan scope

### 2.1 Trusted policy source

The owner explicitly supplies a strict, versioned UTF-8 YAML file with `--policy <path>`. Windows loading checks the physical ancestor identities against the retained challenge root, rejects reparse points, and reads the verified regular file handle. The isolated worker parses the policy before scanning. The trusted parent also parses the same bounded policy so it can independently derive root-path redaction masks from owner policy and parent-owned snapshot paths, then rejects a worker bitmap that differs. Challenge files cannot configure rules, limits, scope, or exceptions. The policy is data only and allows no tags, aliases, plugins, custom code, network references, or arbitrary regular expressions.

Approved schema (`ctfproof.exposure/v1`):

```yaml
schema_version: ctfproof.exposure/v1
player_paths:
  - challenge.yml
  - handout.zip
  - handouts/solution-fragment.txt
author_only_paths:
  - solutions/flag.txt
declared_flags:
  - value: "CTF{OWNER_DECLARED_VALUE}"
flag_formats:
  - id: ctf-braces
    prefix: "CTF{"
    suffix: "}"
    max_body_bytes: 128
exceptions:
  - rule: PATH-SOLUTION-MATERIAL
    path: handouts/solution-fragment.txt
    reason: "Owner reviewed this intentional player-facing clue."
```

`schema_version` is required and unknown versions are rejected. `player_paths` and `author_only_paths` are required arrays of exact canonical root-relative file paths. The arrays must be disjoint after canonicalization and cannot contain globs, directory-prefix selectors, implicit directory expansion, or traversal. `declared_flags` and `flag_formats` are explicit arrays that may be empty. Each flag is a non-empty literal. Each of up to 16 formats has an ID, a 1–32 byte literal prefix and suffix, and a 1–128 byte maximum body size. `exceptions` is an optional array of exact rule/path/reason records. The parser rejects duplicate paths, duplicate keys, unknown fields, invalid types, invalid paths, and unknown rule IDs. Every captured file must be listed in exactly one of `player_paths` or `author_only_paths`. Missing and invalid policies fail coverage. Both parses use the fixed 64 KiB input, depth 32, and 10,000-node profile. The YAML loader enforces nesting depth while parsing; the policy validator rejects aliases and anchors and checks node count after the YAML tree is built. The parent parse has no separate Job Object memory or CPU cap, so the owner-policy size/depth bounds and the existing parent-process resource limitations remain relevant. Policy input cannot raise a resource limit.

`declared_flags` is an explicit owner-controlled literal list. A later named profile adapter may be considered only after the owner selects its exact metadata field mapping. No implementation may recursively collect arbitrary YAML strings and treat them as trusted flag declarations. Flag values and the policy file itself must not appear in reports or worker responses.

### 2.2 Player-facing release material

Player-facing material is exactly the set of immutable snapshot files listed in `player_paths`; author-only metadata is exactly the set listed in `author_only_paths`. The scanner must not infer player scope from directory names or claim that the entire challenge directory was scanned. Files in `author_only_paths` are excluded from the exposure scan and reported as excluded; they are not scanned or clean.

The scope policy must be bound to the immutable snapshot and to the resulting validation capability using a canonical scope digest and policy-version digest. Any change to the snapshot, path lists, flag list, format list, or rule-set version invalidates that binding. The report must state that coverage applies only to the declared player-facing scope.

Selecting a ZIP file selects the whole archive as player-facing material. Every member is therefore in the player scope and must be scanned if supported. Version 1 has no member-level exclusion. If an archive contains author-only material or unsupported members, the owner must remove the archive from `player_paths` or prepare a separately reviewed release artifact. A future package writer must include only `player_paths`; it must never copy an excluded or unlisted snapshot file. It must not include a ZIP archive whose members were excluded from inspection. Any later member-filtering packager must produce a new exact snapshot and validate that resulting scope before packaging.

The declaration of a flag is an input to the scanner, not a reason to regard a matching player-facing copy as safe. If the declaration source itself is author-only, it is reported as excluded and is not called scanned or clean.

The following scope rules are approved:

- A file or member selected as player-facing is scanned only if it is in a supported text format.
- The approved initial text profile includes common text, source-code, and configuration formats listed in Section 3.1. It remains UTF-8-only.
- A selected member with an unsupported extension or binary content is reported as unsupported and makes coverage incomplete. This includes binary media; it does not mean that CTFProof analyzes that media.
- Nested archives remain unsupported. The scanner must not open a second archive layer.
- A path explicitly excluded as author-only is counted as excluded, not scanned. It is never described as clean.
- Missing/overlapping scope entries, any captured file without an explicit disposition, missing selected paths, or an unconfigured release scope make coverage incomplete.

Component 2 binds the policy path set to the verified snapshot and reports exposure counts for selected text and excluded files. Manifest structure is checked separately even when the owner excludes the manifest from player scope.

### 2.4 Exceptions — preserve Phase 0 scope

Phase 0 requirement R8 states: **“Rule/path/reason scoped; unused exceptions reported; invalid exceptions rejected.”** The product definition further requires: **“Exceptions must name a rule/path and include a reason; no blanket ‘safe repository’ switch.”** This policy preserves those exact constraints. An exception record names one known rule ID, one exact canonical root-relative path, and a non-empty owner-provided reason. It cannot use wildcards, directory prefixes, multiple rules, or repository-wide scope. Invalid exceptions are rejected; valid but unused exceptions are reported as unused with their rule, sanitized path, and redacted reason so the report can explain them without exposing a flag, credential, or source snippet.

An exception acknowledges a matching finding only. The finding remains present with its original severity and redacted evidence. Exceptions cannot suppress findings, downgrade severity, bypass blockers, alter coverage, convert `INCOMPLETE` to complete, or independently make a release eligible. A blocker remains a blocker even when an exception acknowledges it.

The V1 exception path names an exact selected snapshot file. An exception on a ZIP path is used when the specified rule finds a match on that exact archive path or in a validated member of that archive. Usage follows the parent-owned snapshot source ID, so different archives remain distinct when their display paths are redacted.

### 2.5 Existing resource and snapshot guarantees to preserve

This policy does not raise or replace the trusted limits already defined in `internal/limits`. The initial profile remains:

| Resource | Existing trusted limit |
|---|---:|
| Source inventory | 1,000 files, 1,000 directories, 1,000 total tree entries |
| Individual source file / total captured source | 16 MiB / 64 MiB |
| Aggregate inspected text across root files and ZIP members | 16 MiB |
| Path depth / path length | 32 components / 240 UTF-8 bytes |
| Manifest input / YAML depth / YAML nodes | 64 KiB / 32 / 10,000; zero aliases and anchors |
| Manifest worker memory / worker CPU time | 128 MiB / 60 seconds |
| ZIP count / archive input | 16 archives; 16 MiB each and 64 MiB total |
| ZIP entries / per-entry decompressed output / total output | 1,000 / 16 MiB / 64 MiB |
| ZIP expansion ratio / inflate buffer | 100:1 per entry and aggregate / 32 KiB |
| ZIP worker memory / shared ZIP worker CPU budget | 256 MiB per worker / 60 seconds |
| Whole operation wall-clock deadline | 60 seconds |

The current implementation also caps ZIP directory metadata at 1 MiB. Counters must remain release-wide, overflow-safe, and reserved before work that could exceed a budget. Declared archive sizes or ratios alone are not proof of actual resource use; actual bytes read and emitted remain accounted. A future text scanner shares `MaxTextBytes` across root files and all archive members; it must not reset that budget by file, archive, or stage. Windows Job Object CPU checks are periodic, so a ZIP worker may exceed its configured CPU ceiling before termination; measured cumulative worker CPU beyond the shared 60-second budget fails coverage. The parent process itself has no hard process-wide memory cap, and some synchronous filesystem/process-launch calls cannot be interrupted while in progress. These are documented limitations, not guarantees to strengthen in this policy.

Inspection and any future packaging operate on immutable captured snapshot bytes read and hashed from the same verified Windows handle. They must not reopen original source paths. This does not provide an atomic whole-directory snapshot: entries added after enumeration may not be present in the candidate inventory. Windows is the validated platform; this proposal makes no cross-platform claim. Keep offline operation: no network access, challenge execution, dependency installation, or remote token validation.

### 2.3 Per-source coverage dispositions

Each source in the declared scope receives exactly one terminal disposition. File and archive-member counts should be reported separately, with a combined summary if useful.

| Disposition | Meaning | Effect on coverage |
|---|---|---|
| `scanned` | Supported text was read and every enabled rule completed. | Counts as inspected. Findings may still be `BLOCKER` or `WARNING`. |
| `excluded` | Owner policy explicitly excluded the source from player scope, or identified it as author-only. | Report the count and exclusion reason. Do not call it scanned or clean. |
| `unsupported` | A selected source is outside the supported text profile, such as a binary member. | Coverage is incomplete. |
| `failed` | The selected source was attempted but could not be read or parsed as supported text, or a worker failed/crashed/returned a malformed response. | Coverage is incomplete. No fallback scanner. |
| `incomplete` | The selected source was not fully processed because of cancellation, deadline, budget exhaustion, or an earlier fail-closed stop. | Coverage is incomplete. Later sources remain explicitly uninspected. |

`coverage_complete` means only that the explicitly declared player-facing scope was completely scanned. It does not make excluded sources clean and does not claim that the entire challenge directory was scanned. Unsupported, failed, or incomplete counts must be visible and force `coverage_complete=false`.

`release_eligible` is a separate decision: `coverage_complete` must be true, the snapshot/scope/policy binding must verify, and the `BLOCKER` finding count must be zero. Warnings alone do not block initial eligibility. Complete coverage with a blocker is still complete coverage, but it is not release-eligible. Incomplete coverage is never release-eligible. A future package gate must check `release_eligible`, not infer eligibility from `coverage_complete` or from the current validation capability alone.

## 3. Approved text profile and mandatory rule set

### 3.1 Initial UTF-8 text profile

Supported UTF-8 extensions and filename forms for root files and ZIP members:

- Text and structured data: `.txt`, `.md`, `.rst`, `.log`, `.csv`, `.tsv`, `.yml`, `.yaml`, `.json`, `.toml`, `.ini`, `.cfg`, `.conf`, `.env`, `.pem`, `.key`, `.properties`, `.xml`, `.npmrc`, `.pypirc`, `.netrc`.
- Source and web files: `.py`, `.js`, `.mjs`, `.cjs`, `.ts`, `.jsx`, `.tsx`, `.go`, `.rs`, `.c`, `.h`, `.cc`, `.cpp`, `.cxx`, `.hpp`, `.hxx`, `.java`, `.kt`, `.kts`, `.sh`, `.bash`, `.zsh`, `.ps1`, `.sql`, `.rb`, `.php`, `.pl`, `.lua`, `.asm`, `.s`, `.html`, `.htm`, `.css`, `.scss`, `.sass`, `.less`, `.vue`, `.svelte`.
- Recognized text filename patterns: exact names `Dockerfile`, `Containerfile`, `Makefile`, `GNUmakefile`, `Jenkinsfile`, `.gitignore`, `.dockerignore`, and `.editorconfig`; `.env` and `.env.*` names, including `.env.example`, `.env.sample`, and `.env.template`; common extensionless SSH private-key names `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `id_ecdsa_sk`, and `id_ed25519_sk`; and template suffixes `.example`, `.sample`, and `.template` for otherwise supported text files.

The same profile applies to ZIP members. A selected file or member outside it, binary media, invalid UTF-8, or NUL-containing data is unsupported/failed and makes coverage incomplete. No selected unsupported content is silently ignored. Recognized `.env` templates and other supported templates are scanned as text; template naming may exempt only the path-only warning, never content rules. Common extensionless SSH private-key files are in text scope, but an OpenSSH private-key encoding that the structural key detector does not support makes coverage incomplete rather than clean.

All text sources share the existing 16 MiB release-wide `MaxTextBytes` budget, including root files and ZIP members. It does not reset between files, archives, or stages. Existing per-file and archive output ceilings still apply independently. A selected text source that cannot reserve its bytes before scanning makes coverage incomplete.

### 3.2 Versioned provider-pattern scope

The initial GitHub candidate set is the currently documented token classes: classic PAT `ghp_`, fine-grained PAT `github_pat_`, OAuth access `gho_`, GitHub App user access `ghu_`, installation access `ghs_`, and App refresh `ghr_`. The `ghs_` rule must cover both the legacy installation-token form and the 2026 stateless installation-token form documented as `ghs_APPID_JWT`; it must not assume installation tokens are exactly 40 characters. The rule table revision and body grammar must be versioned. The initial provider-specific rules do not cover GitHub Actions OIDC ID tokens, SSH credentials, recovery codes, or unlisted future formats; SSH private-key files are considered only by the separate private-key rule. This is pattern matching, not online token validation. [GitHub documents the stateless rollout and token classes](https://docs.github.com/en/enterprise-cloud@latest/authentication/keeping-your-account-and-data-secure/about-authentication-to-github).

The initial GitLab candidate set is every standard token prefix currently listed in GitLab’s official token overview:

- Personal, project, group, and impersonation access tokens: `glpat-`.
- OAuth application secrets: `gloas-`.
- Deploy tokens: `gldt-`.
- Runner authentication tokens: `glrt-` and `glrtr-`.
- CI/CD job tokens: `glcbt-`; job-scoped runner tokens: `gljsrt-`.
- Pipeline trigger tokens: `glptt-`.
- Feed tokens: `glft-`; incoming email tokens: `glimt-`.
- Cluster agent tokens: `glagent-`; workspace tokens: `glwt-`.
- SCIM tokens: `glsoat-`; feature flag client tokens: `glffct-`.
- GitLab session cookies: `_gitlab_session=`.

The initial provider-specific GitLab rules do not support custom personal-access-token prefixes, instance-wide prepended prefixes, legacy/unprefixed runner registration tokens, or future/unlisted formats. GitLab documents both the token prefixes and that administrators can customize prefixes. These exclusions can cause false negatives and must remain explicit in reports/documentation; no network validity check is performed. See the [GitLab token overview](https://docs.gitlab.com/security/tokens/) and [prefix settings](https://docs.gitlab.com/administration/settings/account_and_limit_settings/).

All provider patterns are compiled into the trusted versioned rule set; challenge repositories cannot supply or alter them. A prefix without the body grammar required by its selected version is not a high-confidence provider match. Custom provider patterns require a later policy review.

The V1 implementation in `internal/exposure/secret_rules.go` uses 36 alphanumeric body characters for the five legacy GitHub classes and 82 word characters for fine-grained PATs. The stateless form requires a decimal app ID and three bounded base64url JWT segments, a recognized signing algorithm, a JSON payload, and a signature-shaped segment. GitLab's CI job rule accepts the prefixed legacy partition form and the JWT form. The GitLab rules check full body lengths and alphabets, including standard 20-character bodies and the separately bounded OAuth, incoming-mail, agent, trigger, cookie, and routable forms. The initial `glrtr-`, `gljsrt-`, and `glwt-` candidates cover the conservative fixed-body forms in the source table. These checks do not verify signatures, checksums, issuers, or operational token validity. [GitHub authentication formats](https://docs.github.com/en/enterprise-cloud@latest/authentication/keeping-your-account-and-data-secure/about-authentication-to-github), [GitLab CI job token formats](https://docs.gitlab.com/ci/jobs/ci_job_token/#jwt-format-for-cicd-job-tokens), [Gitleaks provider grammars](https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml)

### 3.3 Ten mandatory V1 detection rules

| Rule ID | Matching conditions and example | V1 severity | False-positive cases | Redaction behavior | Required tests |
|---|---|---|---|---|---|
| `FLAG-EXACT-DECLARED` | Exact, case-sensitive literal from the owner-controlled flag source appears in a selected player-facing text file or supported ZIP member. Example: owner declares `CTF{SYNTHETIC_SAMPLE}` and that exact literal appears in a selected `README.md`. | `BLOCKER` | Intentional public decoy or a handout intentionally reproducing the exact known flag. An exception may acknowledge the finding, but it remains a blocker. | Do not retain or emit the flag. Emit fixed evidence `[REDACTED]`, rule ID, safe relative location, and line/column. Redact any sensitive path component too. | Exact match; case/byte near-miss; same value in author-only metadata; same value in selected root text and ZIP member; duplicate matches; missing/ambiguous flag source; canary absent from JSON, stdout, stderr, worker messages, and errors. |
| `FLAG-FORMAT-CANDIDATE` | A configured owner-controlled non-empty literal prefix and suffix enclose a same-line non-empty body within fixed byte bounds. Example format `CTF{` + body + `}` matches `CTF{SYNTHETIC_SAMPLE}`. No arbitrary regular expressions. | `WARNING` | A deliberate decoy, documentation example, or a string that resembles a flag but is not a declared flag. | Same fixed `[REDACTED]` evidence; never emit the body or a surrounding source excerpt. Sensitive path components are redacted. | Approved-format positive; unconfigured prefix; empty/overlong delimiter; empty or over-limit body; delimiter-like prose; root/member parity; canary absent from all outputs. |
| `SECRET-PEM-PRIVATE-KEY` | `BLOCKER` only after strict PEM decoding and structural parsing succeeds for an initially supported unencrypted encoding: PKCS#8 `PRIVATE KEY`, PKCS#1 RSA `RSA PRIVATE KEY`, or SEC1 EC `EC PRIVATE KEY`. Example: a syntactically valid supported PEM block with a synthetic key created in memory for tests. A begin/end marker alone is insufficient. Structural parsing does not establish that a key is operational, usable, uncompromised, or accepted by any service. | `BLOCKER` only when the supported encoding parses structurally. | Public certificates/keys; marker-only examples; invalid base64/DER; malformed blocks. Encrypted PKCS#8 and OpenSSH private-key blocks are not supported by this initial candidate profile and yield `INCOMPLETE`, not a blocker or clean result. | Never emit PEM body, DER, key material, or source excerpt. Fixed marker and sanitized location only. | Valid synthetic PKCS#8, PKCS#1 RSA, SEC1 EC; malformed DER/base64; wrong label/encoding pair; public key/certificate negatives; encrypted and OpenSSH unsupported cases incomplete; canary absent from every output channel. |
| `SECRET-GITHUB-TOKEN` | A complete value matches a versioned built-in rule for one of the six documented token classes in §3.2. Include legacy `ghs_` installation tokens and the stateless `ghs_APPID_JWT` form introduced in the 2026 staged rollout; do not require the legacy 40-character assumption. | `BLOCKER` only for a complete reviewed provider pattern; a prefix-only heuristic is not a blocker. | Documentation containing token-shaped examples, obsolete/unlisted formats, or a prefix without a matching body. Provider formats may change. | Never include token, prefix-plus-body, JWT, or surrounding snippet. Fixed marker and sanitized location only. | Synthetic positive for every supported class; legacy and stateless `ghs_` cases; non-40-character stateless form; prefix-only negative; malformed JWT-shaped suffix; excluded type cases; output canary tests. |
| `SECRET-GITLAB-TOKEN` | A complete value matches a versioned built-in rule for one of the documented token classes in §3.2: PAT/project/group/impersonation, OAuth application secret, deploy, runner authentication, CI job, job-scoped runner, trigger, feed, incoming-mail, Kubernetes agent, workspace, SCIM, feature-flags client, or session cookie. | `BLOCKER` only for a complete reviewed provider pattern; prefix-only is not a blocker. | Documentation examples, partial prefixes, expired/revoked tokens, custom PAT or instance-wide prefixes, legacy unprefixed runner registration tokens, or unlisted future formats. | Same fixed marker and sanitized location; no value, cookie, or surrounding source text. | Synthetic positive for each supported prefix/cookie; prefix-only negative; custom-prefix and unprefixed-runner limitation cases; malformed body; canary absence across all output paths. |
| `SECRET-AWS-ACCESS-SECRET` | A non-placeholder value is assigned to an explicitly labeled `aws_secret_access_key` field. Example: `aws_secret_access_key: <synthetic-secret>`. `AKIA…` and `ASIA…` access-key IDs alone never match. | `BLOCKER` only for a non-placeholder value under that explicit label; no unlabeled or ID-only AWS match is a blocker. | Placeholder/configuration examples such as `<YOUR_AWS_SECRET_ACCESS_KEY>`; test credentials. An access-key ID without the labeled secret is not a finding. | Never emit the secret value or snippet. Redact matching path components. | Labeled secret positive; known placeholder negative; `AKIA…` ID alone negative; `ASIA…` ID alone negative; unlabeled secret-like string negative; canary absent from every output channel. |
| `SECRET-GENERIC-ASSIGNMENT` | A non-empty, non-placeholder value follows a case-insensitive key such as `password`, `api_key`, `client_secret`, `access_token`, or `secret`. Example: `api_key: <opaque-value>`. Any placeholder list and value-length/entropy threshold remain proposed policy details. | `WARNING` | `YOUR_API_KEY_HERE`, `changeme`, sample configuration, tutorial text, or non-secret fields using these names. A generic label alone is insufficient. | Fixed `[REDACTED]`; no value, prefix/suffix, entropy score, or source snippet. Preserve only safe location. | Each label; empty value; approved placeholders; realistic-looking synthetic assignment; comments/docs; high/low entropy cases; canary redaction. |
| `SECRET-DB-CONNECTION-STRING` | A supported database URI contains a non-empty password in user information. Example: `postgres://user:<synthetic-password>@db.example/challenge`. | `WARNING` initially. If the password independently matches a high-confidence approved provider rule, that provider rule may produce a separate `BLOCKER`. | Public local-development connection strings, documentation examples, placeholder passwords, or URI-like strings that contain no password. | Redact the complete user-information component; never emit username, password, or nearby connection string. | PostgreSQL/MySQL/MongoDB-shaped positive; no-password URI negative; placeholder negative; malformed URI; nested URI text; canary absent from outputs. |
| `PATH-CREDENTIAL-MATERIAL` | A selected path component matches the fixed candidate list: `.env`, `.env.*`, `credentials*`, `secrets`, `id_rsa`, `id_ed25519`, `*.key`, or `*.pem`. Example: `config/.env.production`. | `WARNING` only. A path match is not proof of a secret. | `.env.example`, `.env.sample`, `.env.template`, public certificates with `.pem`, or intentionally named teaching fixtures. Approved template names are exempt only from this path warning; content rules still apply. | If the component contains a matched flag/credential value, replace the whole component with `[REDACTED]`; otherwise preserve the relative location. Do not log raw unsafe paths on errors. | Each candidate path; case/separator variants; template names; `.pem` certificate path; secret-looking path component redaction; root and member paths. |
| `PATH-SOLUTION-MATERIAL` | A selected path component matches candidate names such as `flag`, `answer`, `solution`, `writeup`, `staff`, or `author`. Example: `solutions/answer.md`. | `WARNING` only. A path match is not proof of exposed content. | Public walkthroughs, decoys, benign use of “answer” or “solution”, and CTF challenges intentionally distributing such files. | Preserve the path when safe; replace any sensitive component with `[REDACTED]`. No source snippet. | Each candidate and benign-name negative; selected vs explicitly excluded path; archive-member path; sensitive component redaction. |

Provider prefixes and format grammars must be versioned and reviewed. GitHub’s current authentication documentation describes the `ghs_APPID_JWT` stateless installation-token rollout beginning April 27, 2026, and warns against assuming installation tokens remain exactly 40 characters. The six supported GitHub token classes are listed in §3.2; GitHub Actions `GITHUB_TOKEN`, OIDC ID tokens, SSH credentials, recovery codes, and unlisted formats are not handled by this provider rule. SSH private-key files are considered only by the separate structural key rule. GitLab’s current official token overview lists the supported prefixes and session cookie in §3.2; its documentation also describes configurable PAT and instance-wide prefixes, which this initial rule excludes. AWS documents access-key IDs and secret access keys as distinct credential parts. These provider facts support candidate patterns; they do not establish token validity or justify network validation. See [GitHub current token formats](https://docs.github.com/en/enterprise-cloud@latest/authentication/keeping-your-account-and-data-secure/about-authentication-to-github), [GitHub credential types](https://docs.github.com/en/enterprise-cloud@latest/organizations/managing-programmatic-access-to-your-organization/github-credential-types), [GitHub supported secret patterns](https://docs.github.com/en/code-security/reference/secret-security/supported-secret-scanning-patterns), [GitLab token overview](https://docs.gitlab.com/security/tokens/), [GitLab prefix settings](https://docs.gitlab.com/administration/settings/account_and_limit_settings/), [AWS programmatic credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/security-creds-programmatic-access.html), and [RFC 7468](https://www.rfc-editor.org/rfc/rfc7468.html).

## 4. Severity and release-gate behavior

| Level | Proposed meaning | Initial release effect |
|---|---|---|
| `BLOCKER` | High-confidence exact declared flag or high-confidence credential in player-facing scope. | Coverage can be complete, but future package eligibility must be false. This is a finding, not an incomplete scan. |
| `WARNING` | Format-shaped flag, generic assignment, database URI, or suspicious path. | Visible in stable output; does not by itself block initial release eligibility, per owner direction. |
| `INCOMPLETE` | Any selected content was unsupported, unreadable, malformed, over budget, cancelled, timed out, or failed in the worker/protocol. | Coverage false; no validation capability or packaging eligibility. No fallback scanner. |

These are separate result properties, not one overloaded success flag:

- `coverage_complete = true` only when every source in the exact declared player-facing scope received a successful terminal `scanned` disposition, with no unsupported, failed, or incomplete source, and all snapshot, scope, policy, parser, and worker checks passed. It says nothing about excluded files and does not claim the entire challenge directory was scanned.
- `release_eligible = true` only when `coverage_complete` is true, the immutable snapshot and exact release-scope/policy/rule-version binding verifies, `declared_flags` is non-empty, all ten mandatory V1 detectors are implemented and tested, and there are zero `BLOCKER` findings.

Therefore a complete scan with one or more blockers has `coverage_complete=true` and `release_eligible=false`. Warnings alone do not block initial eligibility. Any incomplete coverage always has `release_eligible=false`. The current read-only packaging seam accepts only a trusted capability bound to that exact eligible snapshot and scope, and its filtered snapshot accessor returns only parent-resolved `player_paths`; excluded or unlisted captured files are never exposed to that seam. A ZIP selected for packaging is included whole, so it must have complete member coverage and cannot contain author-only or silently skipped members. There is no package writer in the current implementation.

The Phase 0 exit mapping is implemented in the Phase 2.3 CLI: exit `0` for complete coverage without blockers (warnings remain visible), exit `1` for complete coverage with blockers, and exit `2` for incomplete/error.

## 5. Redaction and location contract

Proposed finding fields are: stable rule ID, severity, root-relative file path, optional outer archive and member path, 1-based line and column, and the fixed evidence marker `[REDACTED]`. The report must not contain the matched value, its prefix/suffix, a source excerpt, or a token-length/entropy detail that could assist reconstruction.

Proposed path handling:

1. Apply enabled value rules to path components as well as file text.
2. If a component contains a recognized sensitive value, replace the entire component with `[REDACTED]` while retaining safe parent components and the archive/member relationship.
3. Apply the same treatment to both the outer archive name and member path.
4. Emit a fixed `[REDACTED]` path marker when a path cannot be safely sanitized. The parent independently checks built-in credential patterns in root filenames, including values after hyphens and underscores. It uses the fixed marker for ZIP member names because a valid worker frame cannot prove that its policy-dependent mask is complete. Incomplete coverage or a contextual match uses the fixed marker for every displayed path. A matched credential or format body can also appear elsewhere as a filename without its matching context.
5. Compute locations over valid UTF-8 with 1-based line and Unicode-scalar column positions. Malformed UTF-8 is `failed`, not a location-bearing finding.

The parent derives root coordinates from the snapshot. ZIP workers compute coordinates from decompressed text and return numeric offsets with the coordinates. The parent validates offsets and coordinate bounds against verified member size, while exact line breaks and columns within a ZIP remain the trusted worker's responsibility. Redaction applies to values recognized by enabled rules. Unknown or obfuscated secrets remain a detection limitation.

### ZIP worker response boundary

The trusted ZIP worker may inspect decompressed member bytes internally, but raw member contents must never leave it through protocol responses, logs, stdout, stderr, reports, panic text, or error messages. Only bounded, redacted findings and fixed-format counters/metadata that the parent validates against its own limits may leave the worker. The worker must not return snippets, matched values, member text, unbounded error text, or arbitrary path strings. The parent treats malformed framing, unknown fields, oversized responses, invalid counters, or missing coverage records as `INCOMPLETE`; it must not fall back to a parent-side or less restrictive scanner. Worker output must remain safe even when parsing or decompression fails.

## 6. Adversarial and false-positive test plan

Before any rule is activated, tests should include:

- A positive and negative case for every table row, including exact flag versus format-only candidate and access-key ID alone.
- Intentionally public flag decoys, synthetic provider examples, template paths, public certificates, and generic placeholder assignments.
- Root-file and ZIP-member parity for all enabled rules; no nested archive traversal.
- Exact byte-budget boundary and one byte beyond, cumulative root-plus-member accounting, integer-overflow-shaped counters, long single-line input, CRLF, and Unicode positions.
- Malformed UTF-8, unsupported selected binary members, malformed ZIP, worker timeout/crash, and malformed worker response, each producing incomplete coverage with no fallback.
- Mutually exclusive per-source dispositions and accurate file/member counts for `scanned`, `excluded`, `unsupported`, `failed`, and `incomplete`.
- Exact policy/snapshot/scope digest binding; changed paths, flags, formats, rule revision, or captured bytes invalidate it. An excluded/unlisted file can never be copied into a later package, and the report never claims whole-directory coverage.
- ZIP worker protocol tests proving raw member canaries do not occur in response bytes, logs, stdout, stderr, reports, panic/error paths, or malformed-response handling; only bounded redacted findings and parent-validated counters are accepted.
- A unique synthetic canary found in content and in a filename/member path; verify it is absent from JSON, stdout, stderr, worker protocol bytes, and every error path.
- A blocker leaves `coverage_complete=true` when every source was scanned but sets `release_eligible=false`; a warning remains visible and does not block initial eligibility; incomplete coverage never creates an eligible validation capability.
- Exception validation tests for exact rule/path/reason scope, unused-exception reporting, invalid-exception rejection, and absence of unapproved suppression or severity changes.

Synthetic fixtures must use obvious non-live values and must not add real credentials or unreleased flags to the repository.

## 7. Detection limits and explicit non-goals

This policy would not prove that a release contains no secrets. It can miss undeclared flags, unrecognized provider formats, custom prefixes not configured by the owner, encoded/split/obfuscated values, secrets in unsupported binary media, unknown credential schemas, and values hidden in nested archives. It does not scan Git history, validate credentials online, execute challenge content, install dependencies, or use AI. A match is evidence of a rule-pattern hit, not proof that a credential is active.

Nested archives, binary-media analysis, Git-history scanning, network validation, and AI detection remain out of scope. Selected unsupported content must be counted as unsupported and make the declared scope incomplete rather than silently disappear from coverage.

## 8. Implementation guardrails

The owner-approved policy is fixed. The following implementation details are enforced in trusted code or the versioned rule set; challenge or policy input cannot relax them:

1. Exact flags come only from explicit `declared_flags`; no metadata adapter or recursive YAML extraction is allowed in V1.
2. The text profile in Section 3.1 includes the approved extensions, template names, `.env` patterns, and common extensionless private-key names. Selected content outside it is incomplete.
3. Provider patterns are reviewed and versioned. Exact provider body grammars are pinned to documented formats; prefix-only matches cannot be blockers.
4. Format counts, prefix/suffix sizes, body sizes, generic placeholders, and rule grammar bounds are fixed trusted constants.
5. Path rules are warnings only; template names affect only path findings, never content findings.
6. Exceptions acknowledge findings only; they never suppress or change finding severity, coverage, or eligibility.
7. Only structurally parsed supported private-key encodings may be blockers. This is not operational key validation; unsupported selected key encodings are incomplete.
8. The AWS blocker requires an explicitly labeled `aws_secret_access_key` value. No access-key ID-only or unlabeled match is a finding.
9. Finding locations are resolved by the parent from validated source identifiers. Arbitrary worker-supplied paths are rejected.
10. Reports separate coverage completeness from release eligibility and expose excluded, unsupported, failed, and incomplete counts distinctly.
11. A release is never eligible with no declared flags, a blocker, incomplete coverage, or an unimplemented or untested mandatory detector. The future packager consumes only the eligible snapshot/scope capability.
12. ZIP worker responses contain only bounded redacted findings and validated counters, never raw member data.

**Implementation gate:** during incremental work, `release_eligible` remains false until every mandatory detector passes its required tests and the complete result is bound to the immutable snapshot, canonical policy, declared scope, and rule-set version.
