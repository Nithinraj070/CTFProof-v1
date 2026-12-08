# Snapshot consistency results

Historical feasibility report. The lab sources and raw logs are outside this snapshot. See the [V1 CLI documentation](../cli.md) for current behavior.
Date: 2026-12-05.

## Verified experiment
Capture accepts an explicit selected-name list, checks duplicate/conflicting paths, reads bounded bytes, calculates SHA-256 and sorts entries. Snapshot fields are private, and accessors copy byte slices. Tests mutate an accessor result and confirm the stored snapshot is unaffected. Cumulative capture of two three-byte files fails at a five-byte total cap and succeeds at six.

The package experiment captures “captured”, closes the source root, changes the original fixture to “changed”, then packages. Unzipped bytes remain “captured” and match the inventory content digest:
b737815f5ca9697f685dfe2b5fe1f7b12a180562f97da5a72e90eaedd9890876.

Neither package generation nor hashing reopens original challenge paths. This verifies consistency of captured, inventoried and packaged bytes for the fixture. The captured bytes reside in process memory; the probe does not spill sensitive snapshots to disk.

## Mutation boundary
Tests trigger truncating changes immediately after open and after a read chunk. Both fail. A separate observation rewrites four bytes with four other bytes and restores the previous modification time. The reader accepts the replacement. An attacker could also produce mixed content during a larger read while preserving checked metadata. This is a demonstrated design limitation, not a claim of an observed host attack.

Capture of multiple files is sequential and does not establish a point-in-time filesystem snapshot. The design can promise “these captured bytes were analysed and exported”, conditional on analysis binding; it cannot promise “all source files were unchanged during capture”. An operating-system snapshot or stricter access/sharing strategy would require separate work.

## Memory, temporary storage and output
The snapshot budget counts selected content. Accessor copies and ZIP buffers add memory beyond that budget, so a 1 GiB content allowance is unsuitable as a default for this in-memory prototype. Read errors/truncation discard the partial snapshot; explicit read-error injection beyond truncation is not implemented.

Temporary test directories are inside results/tmp. Test-created directories normally clean up through testing.T; compiler/fuzz work directories may remain. No blanket cleanup of the workspace was attempted. Native Windows DACL inspection showed inherited access for Authenticated Users and Users. POSIX modes 0600/0700 do not establish private Windows ACLs. Production snapshot spill/output must enforce appropriate DACLs or document a single-user trust boundary after review.

Exclusive output creation prevents overwrite, verified separately. Crash-safe publication, secure cleanup failure handling, disk-full testing and restrictive Windows ACL creation remain unresolved.

Evidence: snapshot tests (historical lab evidence), filesystem mutation tests (historical lab evidence), raw results (historical lab evidence).
