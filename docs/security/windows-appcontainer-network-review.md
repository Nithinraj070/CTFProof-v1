# Windows AppContainer Worker Security Review

Date: 2026-12-10

Branch: `codex/format-aware-inspection`

Reviewed commit: `0a287f570ceae59ca332300ab96a6e1b942b633d`

This review records the Windows-specific evidence collected while evaluating the parser-worker boundary. It is an engineering review of the current implementation, not an external audit or security certification. The worker remains diagnostic-only, and parser activation remains disabled.

## Environment and commands

- Windows 10 Home Single Language, version 26H2, AMD64, build 26300.10248.
- Go 1.27.5, Windows/AMD64.
- Focused command: `go test -mod=vendor -timeout=120s ./internal/parserworker -run '^TestWindowsAppContainerFilesystemAndChildProcessBoundaries$' -count=1 -v`.
- Full regression: `go test -mod=vendor -timeout=240s ./...` — passed all packages.
- Static analysis: `go vet -mod=vendor ./...` — passed.
- Build: `go build -mod=vendor ./...` — passed with isolated temporary Go caches.
- Bounded protocol fuzz: `go test -mod=vendor ./internal/parserworker -run '^$' -fuzz '^FuzzReadResponse$' -fuzztime=5s` — passed 241,356 executions.
- The test was run with `CTFPROOF_ENABLE_APPCONTAINER_TESTS=1`, offline module settings, and a synthetic worker built from `internal/parserworker/testdata/isolationprobe`.
- No challenge executable, production parser, or external network endpoint was used.

## Network diagnosis

| Evidence | Result | Meaning |
| --- | --- | --- |
| Suspended worker token: AppContainer identity and expected profile SID | Verified by the existing parent checks | The probe ran under its intended AppContainer identity. |
| `TokenCapabilities` | Count zero | No capability SID was present in the queried token capability array. |
| Parent listeners and worker | Separate processes; each endpoint passed a parent-side connectivity preflight | The test starts parent-side TCP listeners and launches the synthetic worker through `CreateProcessW`; the listeners accepted worker connections. |
| IPv4 loopback (`127.0.0.1`) | Connection succeeded; the parent listener accepted it | The host did not deny this worker-to-host loopback path. |
| IPv6 loopback (`::1`) | Connection succeeded; the parent listener accepted it | The host did not deny this worker-to-host IPv6 loopback path. |
| Local-interface IPv4 address | Connection succeeded; the parent listener bound to an address assigned to this host and accepted it | The worker reached a host-side endpoint through a non-loopback local address. This did not traverse a separate LAN device. |
| `NetworkIsolationGetAppContainerConfig` | Success, zero configured loopback-exempt SIDs at query time | No configured global loopback exemption was reported by this API. The ephemeral test profile was deleted after the test. |
| Windows Defender Firewall | Domain, Private, and Public profiles enabled; `netsh advfirewall` reported inbound block and outbound allow defaults | Firewall being enabled did not prevent the observed loopback connection. This does not identify the WFP decision for the probe flow. |
| `CheckNetIsolation.exe LoopbackExempt -s` | Access denied without elevation | This command did not provide an independent exemption listing in the ordinary test context. No exemption was added. |

The cause of the successful host-loopback connection is **unresolved**. The available evidence rules out an observed non-empty `TokenCapabilities` array and a reported global loopback-exemption entry, but does not identify the effective Windows Filtering Platform rule or explain the behavior of this unpackaged `CreateProcessW` AppContainer on this build. No firewall, loopback, or network-isolation settings were changed to force a desired result.

The three controlled local endpoints were preflighted from the parent process before the worker probe. The worker connected to all three. External egress against a controlled endpoint and DNS traffic have not been tested; no external endpoint was contacted. A timeout or unavailable endpoint would not count as proof of denial.

Microsoft documents that AppContainer capabilities govern network access and that loopback exemptions are a separate setting. See [AppContainer implementation](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer), [NetworkIsolationGetAppContainerConfig](https://learn.microsoft.com/en-us/windows/win32/api/networkisolation/nf-networkisolation-networkisolationgetappcontainerconfig), and [Windows Firewall AppContainer troubleshooting](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/troubleshooting-uwp-firewall). The observed result on this host does not meet the project requirement to demonstrate that all network paths are denied.

## Isolation and implementation review

| Area | Assessment |
| --- | --- |
| Process creation | **TESTED** — worker is created suspended, assigned to its Job Object, and token/job checks occur before request bytes are released. |
| AppContainer identity and capabilities | **TESTED** — test confirms AppContainer SID, `TokenIsAppContainer`, empty `TokenCapabilities`, and Job membership. |
| Handle inheritance | **IMPLEMENTED** — an explicit process-thread handle list restricts inherited pipe handles; the integration round-trip exercises the channels. Other inherited kernel state has not received a separate exhaustive audit. |
| Filesystem restrictions | **TESTED, LIMITED** — synthetic protected file read, protected directory enumeration, and unauthorized write attempts were denied in the integration probe. This does not prove all filesystem or registry access is denied. |
| Child process restriction | **TESTED** — synthetic child creation failed with Windows error 1816 under the configured active-process limit. |
| Job Object limits | **TESTED** — memory, process-count, CPU, kill-on-close, timeout, crash and cancellation paths have existing integration evidence. Those controls are not a substitute for network isolation. |
| IPC and failure behavior | **PARTIAL** — malformed response, crash, timeout and cancellation are covered. Token-verification, Job assignment, pipe creation/read/write and parent-termination/orphan failure injection are not all covered. |
| Profile and ACL cleanup | **PARTIAL** — owned temporary profiles and synthetic DACL restoration are tested. SACL reading was unavailable to the test token, and deliberate cleanup/restoration failure injection is absent. |
| Worker executable identity | **NOT VERIFIED** — configuration checks an absolute path and expected basename, but the launcher does not pin an expected digest/signature or prove a protected installation root. A mutable worker path is not an acceptable trust anchor. |
| DLL and dependency loading | **NOT VERIFIED** — the process has an explicit executable path and a system working directory, but a production deployment layout and controlled DLL-loading policy have not been established or tested. |
| Resource and output bounds | **TESTED** — existing protocol framing, output validation and Job Object resource tests remain in place. |
| Logging/redaction | **PARTIAL** — the probe reports bounded failure codes, but a complete production logging audit is not possible while the worker is diagnostic-only. |
| TOCTOU and deployment | **NOT VERIFIED** — executable identity, installation ACLs, updates and replacement resistance are not bound to a defined production installation layout. |

## Severity findings

- **Critical — network boundary failed:** a synthetic worker connected to separate host-side IPv4 loopback, IPv6 loopback, and local-interface listeners with an empty `TokenCapabilities` array. Network-denial acceptance criteria fail. Do not activate complex parsers or treat this launcher as a no-network boundary.
- **High — worker trust/deployment unproven:** launch configuration does not establish a trusted binary identity or protected directory; executable replacement and adjacent DLL substitution have not been ruled out for a production installation.
- **High — isolation scope incomplete:** only selected file and process boundaries have been exercised. No full filesystem/registry boundary review or complete Windows Filtering Platform decision trace was collected.
- **Medium — failure-path coverage incomplete:** several native API and cleanup failures listed in the task have no deterministic failure-injection tests.
- **Medium — SACL verification unavailable:** the disposable executable ACL test could not read the SACL with the current token. It verified owner/group/DACL/control state that it changed, but not SACL preservation.

## Alternative boundary considered

An isolated VM with its virtual network adapter disabled is the defensible alternative if this AppContainer/Firewall configuration cannot demonstrate all required denials. Windows Sandbox provides a disposable hypervisor-backed VM and an explicit `<Networking>Disable</Networking>` option, but Microsoft lists Pro, Enterprise, Pro Education/SE, and Education editions; this host is Windows Home Single Language. The sandbox also adds virtualization prerequisites, startup and memory/disk cost, and a carefully designed snapshot/result transfer protocol. See [Windows Sandbox overview](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-overview), [configuration](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file), and [installation prerequisites](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-install/).

The VM approach is not adopted or tested here. A firewall rule scoped to each ephemeral AppContainer would require an independently managed policy and administrative installation behavior; no rule was created, and no global firewall configuration was changed.

## Gate

**Network denial: NOT VERIFIED. Production parser activation: DISABLED.** Resolve the host-loopback behavior with a WFP event/filter trace and an expanded controlled test matrix, or adopt and verify an isolation boundary that can enforce the project’s no-network requirement. Separately define and test the trusted worker installation path, executable identity, ACLs, dependency loading, and remaining failure injection before production integration.
