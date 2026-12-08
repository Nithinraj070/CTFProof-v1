# Product definition
Proposal dated 2026-12-04.

## Purpose and audience
CTFProof is an offline static release validator that helps challenge authors and reviewers inspect the exact material intended for players. Primary repeat users: maintainers reviewing many challenges and organisers preparing releases. Independent authors and clubs are secondary users. Players and general penetration testers are outside the target workflow.

Core value proposition: get one reproducible inventory and clear, redacted findings before exporting a handout, without a deployment stack.

## Boundaries
| Tier | Capabilities |
|---|---|
| Essential | Bounded manifest parsing, explicit player inventory, path/type checks, exposure rules, text/JSON reports, coverage status |
| Supporting | Policy explanations, narrow exceptions, deterministic ZIP and hashes |
| Optional integrations | CI invocation, later SARIF export and separately installed secret scanner |
| Future | More format adapters, templates if demanded, separate reviewed execution architecture |
| Non-goals | Event hosting, scoring, deployment, AI generation, solving, vulnerability exploitation, full software composition analysis, automatic proof of security |

Scaffolding creates starter files; development creates the puzzle; validation checks declared structure; testing measures behaviour; auditing flags risks; packaging selects and serialises bytes. v0.1 primarily covers validation/auditing/packaging. Scaffolding is deferred because [ctfcli](https://github.com/CTFd/ctfcli) and [NorthSec](https://github.com/nsec/ctf-script) already provide it (accessed 2026-12-04).

## Format decision
Adopt a documented subset of [ctfcli challenge.yml](https://github.com/CTFd/ctfcli/blob/master/ctfcli/spec/challenge-example.yml) first. Evaluate [Pilot schema](https://github.com/ctfpilot/challenge-schema) and NorthSec adapters after pilot demand. Do not translate unknown platform fields destructively or silently claim complete compatibility.

Keep challenge metadata in its existing format. A small CTFProof policy declares release paths, limits and exceptions; it is not a new challenge standard. Require explicit profile selection when multiple manifests exist. Unsupported fields affecting release coverage cause an incomplete result; unrelated extension metadata can be preserved and identified.

## Intent and evidence
Known flags in author metadata are expected there. A finding matters when those values enter player material unexpectedly. Some challenges intentionally distribute a flag-looking decoy or solution fragment. Exceptions must name a rule/path and include a reason; no blanket “safe repository” switch.

The report states what was scanned and skipped. The term “proof” must never imply solvability, absence of hidden answers or security certification.
