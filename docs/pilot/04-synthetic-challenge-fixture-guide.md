# Synthetic challenge fixture guide

Use only synthetic data. Keep the owner policy outside the challenge directory, and explicitly list each captured file as player-facing or author-only. Use fictional flags and credential canaries.

| Variant | Expected V1 result |
| --- | --- |
| Supported player text and a valid policy with a declared flag absent from the player scope | Complete coverage. Eligibility requires verified bindings and zero blockers. |
| Exact declared synthetic flag in player text or a supported ZIP member | Redacted blocker. If the rest of the scan is complete, coverage remains complete and the release is ineligible. |
| Declared flag only in author-only text | Author-only content is excluded from exposure scanning. |
| Unsupported selected content or malformed input | Incomplete coverage. The release is ineligible. |
| Source changes after capture | Validation continues to use the captured bytes. |
| Unsafe or conflicting ZIP member names | Structural rejection and incomplete coverage. |

The Windows production tests create their own synthetic fixtures. See [CLI ZIP coverage and redaction tests](../../cmd/ctfproof/zip_exposure_windows_test.go), [snapshot and validation tests](../../internal/validation/validate_windows_test.go), and [secure filesystem tests](../../internal/securefs/root_windows_test.go). Record any fixture skipped because the host lacks a required privilege.

See [CLI usage](../cli.md) and the [exposure policy](../phase-2.3-content-exposure-policy.md) for current limits. Use only harmless fixture content and keep the tests offline.
