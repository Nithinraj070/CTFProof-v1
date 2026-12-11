# Network-Isolated Parser VM Feasibility

Date: 2026-12-11

Branch: `codex/format-aware-inspection`

Baseline inspected: `1d069b1510c8cae432d210e6d8065517aa15bd49`

## Status

**Feasibility candidate identified; VM proof of concept not started.** The existing AppContainer network denial failure remains unresolved. Parser profiles remain disabled. No hypervisor configuration, Windows feature, firmware setting, or guest image was changed or installed during this inspection.

## Host observations

- Windows 10 Home Single Language, version 26H2, AMD64.
- Oracle VirtualBox CLI reports version 7.2.14.
- Available host memory was limited at inspection time. Recheck memory headroom immediately before any VM launch; no guest allocation has been selected.
- The processor environment identifies an Intel 64-bit CPU. Firmware VT-x/SLAT status could not be established; the specific processor model is omitted from this public document.
- `VBoxManage --version` succeeded, but read-only `VBoxManage list hostinfo`, `list vms`, and `list runningvms` failed with `E_ACCESSDENIED` from the VirtualBox COM API under this low-integrity session. VM inventory and host acceleration state are therefore **unknown**, not empty or unavailable.
- Windows feature queries and WSL inventory were blocked by access controls. The checked standard Downloads, Documents, and Public Documents folders had no ISO/OVA/virtual-disk image at their top level; this was not a whole-disk search.
- No VMware Workstation or QEMU executable was found on PATH or in the checked standard program locations.
- Read-only `VBoxManage help startvm` output for this installed build exposes `--type=headless`; `help snapshot` lists `take`, `restore`, and `restorecurrent`; `help modifyvm` exposes UART server-pipe and client-pipe modes. These verify CLI command surfaces only. VM startup, snapshot restore, and named-pipe operation remain unverified because host inventory access is denied and no guest VM is available.
- A recursive read-only scan of the profile Downloads, Desktop, Documents, and Public Documents folders found no ISO or VM disk files. The broader `C:\Projects` scan was stopped before completion, so media elsewhere remains unknown.

Microsoft documents that the Hyper-V role cannot be installed on Windows Home and that Windows Sandbox is not supported on Home. Those are not candidates for this host edition without an OS edition change. An OS edition change is out of scope.

## Candidate: existing VirtualBox installation

VirtualBox is the only identified local hypervisor candidate. Oracle's current 7.2 documentation exposes VM settings for disabling NICs, controlling CPU/memory, disabling clipboard and drag-and-drop, and configuring a serial port as a host pipe. On Windows the host-pipe endpoint is a named pipe. The base VirtualBox platform is GPLv3; the optional Extension Pack is separately licensed and is not expected to be needed for the proposed serial transport.

A plausible test architecture, not yet implemented or verified, is:

1. A fixed guest image with a recorded digest and a clean baseline snapshot.
2. All virtual NICs set to `none`; no NAT, bridged, host-only, internal, or generic adapter.
3. Shared folders, clipboard, drag-and-drop, USB/device passthrough, and Guest Additions disabled unless a reviewed need is established.
4. A single bounded serial named-pipe channel for framed host-to-guest input and guest-to-host output, reusing the existing parser-worker protocol. No shared host filesystem mount.
5. A host controller that pins the VM UUID, image/config identity, resource limits, and snapshot; applies an external deadline; rejects malformed or oversized responses; and resets the guest after every session.

The serial pipe is still a host/guest trust boundary: a compromised guest could send malformed or excessive output. The parent must enforce framing, byte caps, source IDs, digests, profile IDs, finding limits, and deadlines. The VM must not receive owner policy, flags, arbitrary host paths, or credentials.

## Candidate comparison

| Candidate | Home edition fit | Current evidence | Assessment |
| --- | --- | --- | --- |
| Hyper-V / Windows Sandbox | Unsupported on Windows Home per Microsoft documentation | Host feature state could not be queried; OS edition is confirmed Home | Not a practical candidate without upgrading Windows; no upgrade recommended here. |
| Oracle VirtualBox | Windows host build is installed | CLI version verified; COM inventory and acceleration queries denied; no guest image found in searched locations | Best candidate to investigate next. No VM configuration or guest execution has been tested. |
| VMware Workstation / QEMU | Potential alternatives | No executable found in checked standard paths; not exhaustively searched | No basis to prefer either or install one. |

## Evidence still required before a VM POC

- Read-only VirtualBox host/VM inventory and hardware-acceleration status from a normal authorized desktop context.
- Confirmation that firmware virtualization is enabled and that VirtualBox can launch a small test VM.
- Owner approval for the exact host changes: create/register one dedicated VM and its virtual disk, with no NICs; download or supply a guest OS ISO; install a minimal guest OS inside that VM; and reserve a bounded amount of RAM, CPU, and disk. The current available-memory observation is low, so this must be rechecked immediately before launch.
- A reviewed, digest-pinned guest image and reproducible build/install process for the diagnostic worker. No image is currently available in the locations inspected.
- Actual guest-side tests for NIC absence, host-local/loopback/DNS/external network denial, no shared host files, serial transfer bounds, timeout, resource enforcement, crash handling, and snapshot reset. A missing or unavailable endpoint must not count as a denial test.
- Host-side proof that every guest exit/reset state is clean and that output is independently validated. Mocked tests alone will not satisfy the VM gate.

## Public-source claims and references

- Microsoft states that the Hyper-V role cannot be installed on Windows 10/11 Home: [Install Hyper-V](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/get-started/Install-Hyper-V).
- Microsoft states Windows Sandbox is unsupported on Home: [Windows Sandbox overview](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-overview).
- Oracle's VirtualBox manual documents no-NIC configuration, VM resource settings, host-pipe serial transport, and integration controls: [VirtualBox 7.2 User Guide](https://download.virtualbox.org/virtualbox/7.2.14/UserManual.pdf).
- Oracle states the base platform is GPLv3 and the Extension Pack is separately licensed: [VirtualBox introduction and licensing](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/Introduction.html), [Oracle VirtualBox licensing overview](https://www.oracle.com/virtualization/virtualbox/).

## Conclusion

VirtualBox is a plausible POC platform because it is already installed and documents the needed no-NIC and serial-pipe controls. It is **not yet a verified isolation boundary**. The session could not inspect virtualization firmware or VirtualBox configuration, the checked locations contained no guest image, and current free memory is limited. Do not activate parsers or claim network isolation. The next step is owner-approved setup of one disposable, resource-capped, network-adapter-free VM after hardware acceleration and available memory are confirmed.
