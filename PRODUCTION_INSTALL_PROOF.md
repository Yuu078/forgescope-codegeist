# ForgeScope Guard — Production Deployment & Installation Proof

- **Forge App ID:** `ari:cloud:ecosystem::app/5bfac7e2-570c-41c7-9646-842b019629cf`
- **Developer Space:** `ForgeScope Lab` (`15e24428-23ac-4ab0-bd87-0860ec6650c9`)
- **Environment:** `production` (Version `2.0.0`)
- **Target Jira Cloud Site:** `https://triwahyu614.atlassian.net`
- **Live Test Project (`GET /rest/api/3/project/search`):** `FSG` (`https://triwahyu614.atlassian.net/jira/software/projects/FSG/boards`)
- **Jira REST API v3 Verification:** `GET /rest/api/3/myself` (`HTTP 200`), `GET /rest/api/3/project/FSG/permissionscheme?expand=permissions` (`HTTP 200`), `POST /rest/api/3/search/jql` (`HTTP 200`)
- **Production Webtrigger (`forgescope-mcp-bridge`):** `https://5bfac7e2-570c-41c7-9646-842b019629cf.hello.atlassian-dev.net/x1/fluJDmr_ntK3z2l2nEreYZuvBqk` *(Bearer token protected via Forge KVS `kvs.getSecret`)*
- **Distribution Status:** `Sharing with anyone` enabled in Atlassian Developer Console (`https://developer.atlassian.com/console/myapps/5bfac7e2-570c-41c7-9646-842b019629cf/manage/distribution`)
- **Captured Installation Link (from Console):**
  `https://developer.atlassian.com/console/install/5bfac7e2-570c-41c7-9646-842b019629cf?signature=AYABeH5f4E1ql4WEz4FUxfOuY%2B0AAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucB80jOFe4UKMPQxElU1tY1TAAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDLS3Z4YUylKlipk0yAIBEIA7R1xpy5diUqmtKveE%2FwTwVIbqO%2F84TvYs1PeweC9YAoKvPCAVAI%2FLNOXFlJIp7dughlPitKyGnnAq8SEAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgGrAmLB099d4wBHmL%2FHWf%2BKAAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQM6t4g8n0PnvTCePqiAgEQgDseYFyXm48Kh%2BJZGJ8AXxEFkq2Q5ufyp%2BWHbvMviGsMfepNfLR3F8%2BORy%2B7I5XTCOSwfyVaZ8crp4C2wAAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAWnuHWo25s54ADjBSQxlJTMAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAwuSIm%2BByHqwSrF8o0CARCAO3%2B4wqbXahs39%2FkhdsIRTNRLaNflNJuLIo%2BR%2BITEf%2FveaFSj4bBNNYbXnzOoVlSPW1FdlIy2XlrJubkcAgAAAAAMAAAQAAAAAAAAAAAAAAAAACrkKGgWOG3P%2FieKzSxB%2F2j%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADLMATYhyN9BB0neE76jkH0t51YCxgA4KePAFs%2FOUFA7duLWgiIijVurQ8yEyqv2solQev6Y2bYZofloIxWmUXjJVs4%3D&product=bitbucket`
  > *Note:* Refresh/copy from the `Jira` option in the Developer Console `Installation link` product selector so judges receive `&product=jira`.

## Verification Gates
- `forge lint`: **0 errors** (`1` future-deprecation notice for `app.rovo` before Jan 2027)
- `forge deploy --environment production --non-interactive`: **SUCCESS (`Deployed`)**
- `forge install --environment production --site triwahyu614.atlassian.net --product jira --confirm-scopes --non-interactive`: **SUCCESS (`Install in Jira complete!`)**
- `npm test` (`Vitest`): **11/11 passed (3 test files)**
- `python _codegeist_runner.py secret-scan`: **`TOTAL_LEAKS: 0`**
