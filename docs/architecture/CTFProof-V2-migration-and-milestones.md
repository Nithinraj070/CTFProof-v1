# CTFProof V2 migration and milestone gates

Stage 0 plan checked 2026-12-09. New development starts from the verified Desktop baseline on a separate feature branch. Main and PR #4 remain independently reviewable.

## V1 compatibility

Current CLI remains validate with an explicit external ctfproof.exposure/v1 policy and the existing required root manifest. Preserve its ten rules, severity, exceptions, report fields, exit codes, declared-flag behavior and opaque packaging capability. Before connecting the new core, freeze representative baseline results for eligible, BLOCKER and incomplete cases. Preserve coverage, eligibility, exit code and redaction. Normalize only environment-dependent evidence in comparisons and explain each normalization.

Introduce ctfproof.inspection/v2 and a distinct versioned reporting contract in the V2 path. Require exact source classifications, explicit profile choices and version, and an owner assertion of either a nonempty set of known flags or confirmed no-flag. Treat empty and absent configuration as incomplete. A valid present manifest contributes metadata through the existing constrained schema. Missing manifest is normal for V2. Invalid or ambiguous present manifests fail closed. A manifest never configures security limits or nominates trusted flags. Preserve prior external policies as V1. Migration produces a reviewed V2 policy with explicit scope and profiles, with no implicit conversion at release time. CTFd supports varied workflows, while its ctfcli specification expects a challenge.yml. [CTFd challenge specification](https://docs.ctfd.io/docs/management/ctfcli/challenges/) · [CTFd challenge creation](https://docs.ctfd.io/tutorials/challenges/creating-challenges/)

Intentional-artifact declarations initially record exact evidence and purpose only. Bind an acknowledgement to snapshot identity, source/member, detector, finding coordinate, policy, and a private content fingerprint where applicable. Keep it visible and re-evaluate after any source change. Avoid public fingerprints of secret values. Any rule that would waive an exact flag blocker or potentially active credential requires separate owner approval with positive and negative migration evidence. An explicit no-flag assertion gains no release authority until V2 eligibility semantics pass that review.

## Stages and acceptance

| Stage | Effect and exit criteria |
| --- | --- |
| 0 | Architecture, threat model, format matrix, dependency triage and migration decisions checked against the current branch. No parsing or release behavior changes. |
| 1 | Bounded internal registry and identification, source identity, stream detector, coverage model, authoritative counters, worker protocol and redacted report foundation. V1 compatibility frozen. Complex profiles remain unavailable while sandbox validation is pending. |
| 2 | Candidate text, archive, document, packet, image and static executable profiles each checkpointed with a stated parser revision, Windows tests, isolated handling where needed, measurements and limitations. Avoid additions whose licences or support assumptions are unverified. |
| 3 | RAW strings partial profile and staged EWF/filesystem investigation. No disk mounting. Advance deeper support only after exact-version licence audit, isolation and supported-filesystem fixtures. |
| 4 | Bounded recursion, explicit encrypted/opaque outcomes and aggregate fail-closed tests. Obtain separate approval for any credential handling or decryption. |
| 5 | Strict external `ctfproof.inspection/v2` parser and snapshot binding now exist as an internal foundation. Manifest-optional CLI/Desktop workflow, present-manifest integration, intentional-artifact evidence and migration tests remain outstanding. Keep V2 eligibility default-deny before review. |
| 6 | Engine facts displayed in the Desktop client with format hierarchy, provenance and incomplete status. Fix disposition badge overlap and verify the existing style at supported window widths without changing PR #4. |
| 7 | Regression corpus, fuzzing, package, notices, redaction and documentation verification. Record exactly which Windows targets and profiles passed. Prepare readiness report while keeping release and merge owner-controlled. |

Leave a verified, explicit-file commit at a completed milestone. Stages may continue on independent work while a security, licence or release decision is pending. A blocked format must stay disabled or visibly incomplete, with its missing evidence documented in the matrix.
