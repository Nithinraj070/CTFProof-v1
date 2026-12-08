# Security threat model
Proposal and source access date: 2026-12-04. Method: STRIDE categories with qualitative, uncalibrated likelihood. This is a design model, not an audit of implemented software. Method reference: [OWASP threat modelling](https://community.owasp.org/Threat_Modeling_Process).

## Scope, actors and assets
Protect host files, credentials, private flags/solutions, report integrity, package contents, user resources and release credentials. A challenge submitter may control every repository byte, filename and manifest. A local attacker may mutate files during scanning. A dependency or action maintainer may supply compromised tooling. Trusted owner policy and reviewed executable are separate from untrusted repository configuration.

Trust boundaries: repository → parser/inventory; policy → release selection; scanned bytes → report/package; contributor PR → CI; build job → release publisher. v0.1 has no network clients, hooks, shell, Docker access or repository plugins.

~~~mermaid
flowchart TD
 U[Untrusted repository and ZIP] --> L[Bounded reader and path validation]
 P[Explicit owner policy] --> L
 L --> S[Immutable content snapshot]
 S --> A[Typed adapter and static rules]
 A --> R[Redacted report and coverage]
 S --> Z[Player ZIP writer]
 R --> G[Human release gate]
 Z --> G
~~~

## Threat register
Likelihood H/M/L describes exposure if preconditions hold. Controls and tests are proposed. Residual risk remains until implementation and independent review.

| ID / STRIDE / scope | Asset, scenario and preconditions | Impact; likelihood rationale | Preventive controls | Detection and testing | Residual risk |
|---|---|---|---|---|---|
| T01 T/I MVP | Host data; manifest path escapes root | Read disclosure; H attacker controls paths | Root-relative handle access; reject absolute, drive, UNC, parent paths | Escape corpus on every OS; outside-root sentinel | OS/path semantic gaps |
| T02 T/I MVP | Host data; symlink/junction swapped after check | Disclosure/package contamination; H concurrent mutation possible | Reject links/reparse points; handle-based traversal; scan/package same captured bytes | Race harness, Windows junction fixtures | Hostile mounts/hard links need explicit treatment |
| T03 D MVP | CPU/RAM/disk; oversized files and ZIP bombs | Exhaustion; H easy malicious input | Actual-byte, member, ratio, time and total budgets; no extraction | Compressed high-ratio fixtures, lying sizes; assert bounded resources | Parser metadata allocations may precede limits |
| T04 T MVP | Package paths; malicious archive names/duplicates | Ambiguous extraction later; H archive controlled | Reject traversal, case/Unicode collisions, duplicate names, links and special entries | Cross-platform name corpus, duplicate members | Downstream extractors differ |
| T05 E/D MVP | Host/parser; YAML tags, aliases, deep graphs | Execution or exhaustion; M parser dependent | Data-only node parsing; reject tags/aliases/merge keys, duplicate keys; preparse byte bound and depth/node caps | Adversarial parser/fuzz fixtures; memory/time checks | Library vulnerabilities |
| T06 T MVP | Correct findings; booleans/numbers coerce strings | Missed or false checks; H formats vary | Explicit scalar types and versioned profile; no implicit conversion | Null, zero, timestamps and legacy YAML examples | Profile compatibility drift |
| T07 I MVP | Flag/solution; private metadata enters handout | Puzzle spoiled; H inclusion mistakes plausible | Explicit public allowlist; exact known-flag scan; suspicious path checks | Seeded leak fixtures including ZIP contents | Encoded/encrypted/steganographic leaks undetectable |
| T08 I MVP | Credentials; report/log echoes secret | Wider disclosure; H scanner handles sensitive data | No snippets/raw values; redact diagnostics and filenames where necessary; restricted local report permissions | Canary secrets absent from stdout/stderr/JSON/crash output | Paths themselves may reveal information |
| T09 T/R MVP | Audit record; truncated scan presented as pass | False assurance; H limits necessary | Explicit coverage state; incomplete blocks packaging; versioned inventory/policy hash | Limit/error injection and exit-code checks | Human misuse of stale reports |
| T10 T/E MVP | Host files; output collision or unsafe temp path | Overwrite/permission abuse; M shared workspace | Exclusive output creation; private temp directory; no permission inheritance; atomic publish | Existing target, permission denial, temp races | Platform ACL differences |
| T11 D MVP | Process; FIFO/device/socket or hostile filesystem | Hang or privileged interaction; M unusual inputs | Regular files only; reject special types; hard-link policy; no mount traversal guarantee | Special-file and timeout fixtures | Bind mounts/local privileged attacker |
| T12 E future | Host; solver command/shell interpolation | Arbitrary execution; H if feature exists | Feature absent; future typed worker protocol, no shell command construction | Assert no execution paths in MVP; future injection tests | Worker code is deliberately hostile |
| T13 I/E integration | Environment; dependency installer or plugin reads keys | Credential theft; H with arbitrary plugin | No install/import of repo packages; no executable plugins; explicit trusted adapters compiled in | Poisoned hook/plugin fixtures remain inert | Tool supply-chain compromise |
| T14 E future | Host; container escape or Docker socket access | Host compromise; H consequence, likelihood unquantified | Separate disposable worker host/VM; no privileged mode/socket/host mounts | Specialist escape/configuration review before feature | Kernel/hypervisor vulnerabilities |
| T15 E/I CI | Release token; malicious fork/action | Supply-chain compromise; M common trust boundary | Read-only PR jobs; no secret checkout execution; immutable action SHAs; isolated release job | Workflow permissions review; fork scenario | Compromised trusted maintainer |
| T16 T release | Binary/inventory; dependency or publisher compromise | Malicious distribution; M dependency exposure | Locked versions, licence/SBOM, provenance, checksums, protected release identity | Rebuild comparison; verify provenance subject | Provenance proves origin, not safety |
| T17 S/T MVP | Policy; repository downgrades release gate | Hidden leaks; H attacker controls repository | Explicit owner-selected policy; show effective limits/exceptions; repository config never grants trust | Malicious policy and unused suppression fixtures | Owner can approve unsafe exception |
| T18 T MVP | Reproducibility; file changes between scan/package | Report applies to other bytes; H on active trees | Snapshot once, hash captured bytes; package only snapshot; stable ordering | Concurrent mutation; package/inventory comparison | Snapshot storage and limits |

Filesystem basis: [Go traversal-resistant APIs](https://go.dev/blog/osroot) explicitly describes containment and mount limitations. Archive basis: [ZIP documentation](https://docs.python.org/3/library/zipfile.html). Parsing basis: [YAML 1.2.2](https://yaml.org/spec/1.2.2/). Supply-chain basis: [GitHub secure use](https://docs.github.com/en/actions/reference/security/secure-use).

## Future isolation comparison
| Option | Benefit | Limitation / recommendation |
|---|---|---|
| Rootless Docker | Reduces daemon/container root exposure | Shared host kernel; not sufficient alone for hostile code |
| Namespaces + seccomp + AppArmor | Reduce visibility, syscalls and resource reach | Linux-specific policy engineering; do not prevent every escape |
| Dedicated disposable worker | Separates personal credentials/data | Worker and network remain attack targets; operating cost/hardware |
| VM / microVM | Separate guest kernel and constrained device surface | Hardware virtualisation, image patching, networking and lifecycle work |
| Managed cloud execution | Outsources infrastructure | Conflicts with mandatory ₹0 and no external dependency |

[Docker rootless documentation](https://docs.docker.com/engine/security/rootless/) describes mitigation, not immunity. [Firecracker](https://firecracker-microvm.github.io/) uses KVM microVMs; it is a future Linux worker candidate, not a portable MVP dependency. No untrusted challenge should run on the owner's privileged personal host.

## Mandatory release controls
Containment and race review, bounded parser/archive handling, redaction tests, complete coverage semantics, snapshot-bound packaging, untrusted PR isolation, dependency review and a private disclosure route. Any unresolved host escape, unintended execution, raw secret leak or false-success bug blocks release. External adapters add network/credential threats and require a fresh threat model. A formal dynamic-execution design and explicit security review must precede any execution feature.
