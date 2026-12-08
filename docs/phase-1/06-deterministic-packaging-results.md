# Deterministic packaging results

Historical feasibility report. The lab sources and raw logs are outside this snapshot. See the [V1 CLI documentation](../cli.md) for current behavior.
Date: 2026-12-05.

## Verified experiment
Both generated artifacts contain identical ZIP bytes and have SHA-256:
bff1e344fd8d818ac445f4f25b3ce4357d3cdc345146e177fb66b8934734a9de.

The fixture selects one public file and leaves an unselected private canary file beside it. The archive contains only the public entry, and its content hash matches the inventory. Changing original source bytes after capture does not change the package.

Stable settings: sorted snapshot entries, STORED method (no compressor-version variability), 1980-01-01 UTC modification time, 0644 regular-file mode, empty archive/member comments and no supplied extra metadata. Names follow the experiment's ASCII path policy. Go's ZIP writer still controls format fields; bitwise portability across other toolchain versions/platforms was not executed and is not claimed.

## Coverage and collision gates
An empty/incomplete snapshot is rejected. ZIP now also requires an explicit complete-coverage assertion bound to the snapshot inventory digest. Tests reject false coverage and a mismatched digest. This is a trusted test-harness assertion, not a full validation engine or an unforgeable approval token. The caller could falsely assert completion or intentionally select private files. Production must construct eligibility only after policy, manifest, archive and scan checks all complete.

WriteNew uses exclusive creation. An existing target remains byte-for-byte unchanged after a rejected second write. It does not overwrite by default. However, the final pathname becomes visible before all bytes finish writing. Crash, short-write, disk-full and cleanup-error behaviour need further work; it is not crash-atomic publication. Output directory trust and Windows DACLs also remain open.

## Interpretation
This verifies reproducible bytes for the same captured fixture, toolchain and settings. It does not verify challenge solvability, runtime reproducibility or absence of sensitive content. Packaging consistency is necessary but does not validate selection intent.

Evidence: two ZIPs and hashes (historical lab evidence), packaging tests (historical lab evidence), coverage entry point (historical lab evidence).
