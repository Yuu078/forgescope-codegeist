# ForgeScope Guard — Codegeist 2026 Submission Pack (`SUBMISSION_READY_CODEGEIST.md`)

## 1. Devpost Submission Summary
- **Project Name:** ForgeScope Guard
- **Tagline:** Live Jira Cloud permission drift, blast-radius matrix, and guarded remediation sentinel powered by Atlassian Forge, Rovo, and MCP.
- **Category:** Codegeist 2026 — Atlassian Forge + Rovo + MCP
- **Forge App ID:** `ari:cloud:ecosystem::app/5bfac7e2-570c-41c7-9646-842b019629cf` (Production v2.0.0)
- **Public Repository:** `https://github.com/Yuu078/forgescope-codegeist`
- **Public Forge Installation Link (`&product=jira`):** See [PRODUCTION_INSTALL_PROOF.md](file:///C:/Users/HP/.gemini/antigravity/scratch/forgescope-codegeist/PRODUCTION_INSTALL_PROOF.md)
- **Live Jira Cloud Demo Site:** `https://triwahyu614.atlassian.net` (Project `FSG`)
- **Demo Video File (`1080p60`):** `D:\Users\HP\Downloads\UPLOAD_SEKARANG_2026_12_18\08_ForgeScope_Codegeist_1080p60.mp4`

---

## 2. Architecture & Modules (`manifest.yml`)
1. **Jira Project Console (`jira:projectPage` — `ForgeScope Guard`):** Custom UI React/TypeScript dashboard inspecting live Jira permission schemes (`/rest/api/3/project/{key}/permissionscheme?expand=permissions`), project roles, and active issues (`/rest/api/3/search/jql`). Includes **Lock Baseline**, **Seed Realistic Drift Scenario**, and **Execute Guarded Remediation**.
2. **Jira Issue Panel (`jira:issuePanel` — `ForgeScope Exposure Panel`):** Embedded per-issue blast-radius & remediation status inspector inside native Jira tickets (`FSG-4`, `FSG-8`, `FSG-12`, `FSG-16`).
3. **Rovo Sentinel Agent & MCP Server (`rovo:agent`, `rovo:mcp`, `action`):** Exposes `scan-project-permissions`, `create-remediation-plan`, and `export-remediation-policy` both to Atlassian Rovo and to external MCP clients via the `@modelcontextprotocol/sdk` companion server (`mcp-server/`) and Bearer-authenticated Forge Webtrigger (`forgescope-mcp-bridge`).
4. **Immutable KVS Audit Ledger (`@forge/kvs`):** Persists approved permission baseline snapshots, drift deltas, and guarded remediation events with secret bridge token rotation via `kvs.getSecret`.

---

## 3. Quality, Security & Live Verification Evidence
- **Unit Tests (`Vitest`):** `11/11` passed across 3 test files.
- **Forge CLI Gates:** `forge lint` (`0` errors), `forge deploy --environment production` (`Deployed` v2.0.0), `forge install --environment production --site triwahyu614.atlassian.net --product jira` (`Up-to-date`).
- **Live Jira Cloud UI Run (`verify-live`):** Confirmed `Seed Realistic Drift Scenario` created live Jira issues (`FSG-1`, `FSG-2`, `FSG-3`; score `30/100 -> 5/100`) and `Execute Guarded Remediation` created live mitigation ticket `FSG-4` (restoring score to `30/100`) with zero `401`/`403` OAuth scope errors.
- **Secret Scan (`_codegeist_runner.py secret-scan`):** `TOTAL_LEAKS: 0` (no credentials, tokens, or browser auth state tracked).

---

## 4. Demo Video Audit (`08_ForgeScope_Codegeist_1080p60.mp4`)
- **Video Stream (`ffprobe`):** `1920x1080`, `60 fps` (`r_frame_rate=60/1`), `h264` (`yuv420p`), `80.20s` duration (`11,118,081` bytes).
- **Audio Stream (`ffprobe`):** `aac` (`96000 Hz`, mono, `-16 LUFS` normalized), `80.20s` phonetic `edge-tts` narration (`en-US-AndrewNeural`).
- **8-Frame Visual Audit (`_video_work/frames_8/frame_01.png` .. `frame_08.png`):**

| Frame | Timestamp (approx.) | Visual Content Verified |
|---|---|---|
| `frame_01.png` | `8.9s` | Live `ForgeScope Guard` console inside Jira Cloud (`FSG`), baseline locked in Forge KVS (`30/100`), cursor on `Seed Realistic Drift Scenario` |
| `frame_02.png` | `17.8s` | Live click on `Execute Guarded Remediation` (`Remediating...`), `KVS Audit Ledger (10)`, Blast-Radius Matrix rendered |
| `frame_03.png` | `26.7s` | Remediation banner (`created Mitigation Ticket FSG-16. Compliance score recovered to 30/100`), `Rovo Sentinel & MCP Policy Inspector` tab active |
| `frame_04.png` | `35.6s` | Live `Export Remediation Policy JSON` output (`forgescope.remediation-policy.v1`) + MCP Companion Bridge panel |
| `frame_05.png` | `44.5s` | Live `Verified Forge KVS Audit Ledger` (`@forge/kvs persisted history`) showing timestamped `BASELINE_LOCKED`, `DRIFT_SCENARIO_SEEDED`, and `GUARDED_REMEDIATION` rows |
| `frame_06.png` | `53.5s` | Live Jira mitigation ticket `FSG-16` (`[ForgeScope Guard] Permission Drift Remediation Plan — FSG (8 findings)`) with labels `forgescope-mitigation-plan` & `forgescope-remediated` |
| `frame_07.png` | `62.4s` | Live Jira ticket `FSG-16` details, reporter `ForgeScope Guard`, and active HUD caption |
| `frame_08.png` | `71.3s` | Live Jira ticket `FSG-16` smooth scroll motion (zero blank frames, readable caption & cursor) |
