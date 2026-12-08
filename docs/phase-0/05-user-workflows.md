# User workflows
Research/proposal date: 2026-12-04. The journeys below are proposed behaviour.

## Author journey
Obtain a versioned binary and verify its published checksum/provenance, or build from reviewed source. Download once; subsequent scans need neither account nor network. Select a local challenge directory and ctfcli compatibility profile. Review the detected manifest and supported fields. Supply an explicit list of player files in a separate policy. Scan, inspect redacted diagnostics, fix mistakes or add narrow documented exceptions, then generate the player package. Inspect inventory before uploading it with the existing platform tool.

A checksum detects changed bytes relative to a trusted checksum source; it alone does not authenticate the publisher.

~~~mermaid
flowchart LR
 A[Obtain versioned tool] --> B[Select manifest and policy]
 B --> C[Inventory bounded local files]
 C --> D[Static checks]
 D --> E{Complete and acceptable?}
 E -->|No| F[Fix or review exception]
 F --> C
 E -->|Yes| G[Package exact scanned bytes]
 G --> H[Human inventory review]
 H --> I[Publish through existing workflow]
~~~

## Organiser review
The author submits a report, inventory and proposed handout. Reviewer checks exceptions and intended public material, then independently regenerates the package from the same inputs. Reports identify tool/rule/policy versions and coverage limits. A successful static run never substitutes for human solving or deployment testing.

## University club
Use a checked-in policy example and short release checklist. Keep author source/solutions private until the planned disclosure date. Do not publish a private challenge repository just to obtain free public CI. Local scans remain the default.

## Repository maintainer / CI
Use a reviewed tool binary with bounded input, read-only checkout and no challenge execution. Fork submissions receive no secrets or write token. Retain only redacted reports; unpublished challenges should never be uploaded to public logs or artifacts. CI guidance follows [GitHub secure use](https://docs.github.com/en/actions/reference/security/secure-use), accessed 2026-12-04.

## Infrastructure developer
Consume versioned JSON findings and inventory; leave deployment to existing systems. The integration must fail closed on incomplete coverage and must not interpret manifest healthcheck commands as executable instructions. Existing author conventions are grounded in the [ctfcli specification](https://github.com/CTFd/ctfcli/blob/master/ctfcli/spec/challenge-example.yml), accessed 2026-12-04.
