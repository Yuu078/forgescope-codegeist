# ForgeScope Guard — Production Deployment & Installation Proof

- **Forge App ID:** `ari:cloud:ecosystem::app/5bfac7e2-570c-41c7-9646-842b019629cf`
- **Developer Space:** `ForgeScope Lab` (`15e24428-23ac-4ab0-bd87-0860ec6650c9`)
- **Environment:** `production` (Version `2.2.0`, Installation ID `16b8e905-ddf8-48e8-ade5-4117f7c85bce`, Status `Up-to-date`)
- **Target Jira Cloud Site:** `https://triwahyu614.atlassian.net`
- **Live Test Project:** `FSG` (`https://triwahyu614.atlassian.net/jira/software/projects/FSG/apps/5bfac7e2-570c-41c7-9646-842b019629cf/d51c6f13-2d0c-4eb8-9c07-a3d8641b21ac`)
- **Live Jira UI Verification (v2.2.0 scene-locked run + `test-issue-panel`):**
  - `Lock Baseline` stores the approved project permission baseline (`archivedRemediatedIssueKeys` filtered) -> **Emerald `96 / 100` (`COMPLIANT · BASELINE LOCKED`)**
  - `Seed Realistic Drift Scenario` creates 3 live Jira drift issues (`FSG-25`, `FSG-26`, `FSG-27`) with strong-consistency `fetchSingleIssue` refresh -> **Crimson `34 / 100` (`CRITICAL DRIFT`)** + `NEW DRIFT` badges and `KVS Baseline Drift Delta: 3`
  - `Execute Guarded Remediation` labels drift tickets (`forgescope-remediated`, `forgescope-guarded`), posts audit comments, creates live mitigation plan ticket `FSG-28`, writes immutable `@forge/kvs` audit ledger entries, and restores score -> **Emerald `92 / 100` (`GUARDED & MITIGATED`)**
  - Embedded `jira:issuePanel` (`ForgeScope Exposure Panel`) verified visibly mounted inside native Jira issue view (`FSG-16`, `FSG-20`, `FSG-28`) showing `Issue Compliance Score 92`, `Issue Security Level NONE`, `Remediation State GUARDED`, and `Detected Signals (0)`
  - Zero `401`/`403` OAuth scope errors across `read:jira-work`, `write:jira-work`, `read:jira-user`, and `storage:app`
- **Jira REST API v3 Verification:** `GET /rest/api/3/myself` (`HTTP 200`), `GET /rest/api/3/project/FSG/permissionscheme?expand=permissions` (`HTTP 200`), `POST /rest/api/3/search/jql` (`HTTP 200`)
- **Production Webtrigger (`forgescope-mcp-bridge`):** `https://5bfac7e2-570c-41c7-9646-842b019629cf.hello.atlassian-dev.net/x1/fluJDmr_ntK3z2l2nEreYZuvBqk` *(Bearer token protected via Forge KVS `kvs.getSecret`)*
- **Distribution Status:** `Sharing with anyone` enabled in Atlassian Developer Console (`https://developer.atlassian.com/console/myapps/5bfac7e2-570c-41c7-9646-842b019629cf/manage/distribution`, `Jira` product target selected)
- **Official Jira Forge Installation Link (`&product=jira`):**
  `https://developer.atlassian.com/console/install/5bfac7e2-570c-41c7-9646-842b019629cf?signature=AYABeNMKme3op%2BGIY2R3Yq2Gi%2BoAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucBO%2BvPDQTUBEuTE5DGQZ3juwAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDB8eeW5mied4lt81nwIBEIA7hgMUuPyeJxTyG6Vm5UiRdMxNGuTyD3o8hN7mq4WCKiloWhbvsL3RPFJUxTY8weBI3FLZe5FdUWltIQ8AB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgHdfU3pUc0Bfsh3V8FiEl04AAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMTJ5YG3rAqTTxOs5QAgEQgDv7IPpUZZ3eeKOWjjOP3uIZj%2FwkSe%2Bs4sdHxI9%2Bxf8FODWB%2BgUsksUEQnOBTBfpShrJVZCjFNMS2WrtpQAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAc1yNr60Mi2byGtRSduDpgoAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAy6SRD2J79Knij855MCARCAO1jNxt%2BzXOtQEM%2F1V5sMC2MX%2F1KE1ucfmocy4BMxN9gOsoZVETJn94HIRCF%2BMQOMzq%2FieJot%2BV4kvaD4AgAAAAAMAAAQAAAAAAAAAAAAAAAAAB32zL3prO1w5wxYoO3fAyr%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADJnkuXQxSm8yMKBu%2F3aOq%2FnxLOzwaGy4%2FhJnHHyVtfhh9%2BNoC3FE5swHWxxu%2Fgk5Ag0dHcrbS%2FMM1CIYnlinfMpiGo%3D&product=jira`

## Verification Gates
- `forge lint`: **0 errors** (`1` future-deprecation notice for `app.rovo` before Jan 2027)
- `forge deploy --environment production --non-interactive`: **SUCCESS (`Deployed`, v2.2.0, `Dec 18, 2026 12:49:50 UTC`)**
- `forge install --environment production --site triwahyu614.atlassian.net --product jira --confirm-scopes --non-interactive`: **SUCCESS (`Up-to-date`)**
- `npm test` (`Vitest`): **12/12 passed (3 test files)**
- `python _codegeist_runner.py secret-scan`: **`TOTAL_LEAKS: 0` (`35` scanned files)**
