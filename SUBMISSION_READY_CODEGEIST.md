# ForgeScope Guard — Codegeist 2026 Submission Pack (`SUBMISSION_READY_CODEGEIST.md`)

## 1. Devpost Submission Summary
- **Project Name:** ForgeScope Guard
- **Tagline:** Live Jira Cloud permission drift, blast-radius matrix, and guarded remediation sentinel powered by Atlassian Forge, Rovo, and MCP.
- **Category:** Codegeist 2026 — Atlassian Forge + Rovo + MCP
- **Forge App ID:** `ari:cloud:ecosystem::app/5bfac7e2-570c-41c7-9646-842b019629cf` (Production `v2.2.0`)
- **Public Repository:** `https://github.com/Yuu078/forgescope-codegeist`
- **Public Forge Installation Link (`&product=jira`):** See [PRODUCTION_INSTALL_PROOF.md](file:///C:/Users/HP/.gemini/antigravity/scratch/forgescope-codegeist/PRODUCTION_INSTALL_PROOF.md)
- **Live Jira Cloud Demo Site:** `https://triwahyu614.atlassian.net` (Project `FSG`)
- **Demo Video File (`1080p60`):** `D:\Users\HP\Downloads\UPLOAD_SEKARANG_2026_12_18\08_ForgeScope_Codegeist_1080p60.mp4`

---

## 2. Architecture & Modules (`manifest.yml`)
1. **Jira Project Console (`jira:projectPage` — `ForgeScope Guard`):** Custom UI React/TypeScript dashboard inspecting live Jira permission schemes (`/rest/api/3/project/{key}/permissionscheme?expand=permissions`), project roles, and active issues (`/rest/api/3/search/jql` + strongly-consistent `fetchSingleIssue`). Supports deterministic baseline-vs-drift scoring: **`96 / 100` (`COMPLIANT · BASELINE LOCKED`)** -> **`34 / 100` (`CRITICAL DRIFT`)** -> **`92 / 100` (`GUARDED & MITIGATED`)**.
2. **Jira Issue Panel (`jira:issuePanel` — `ForgeScope Exposure Panel`):** Embedded per-issue blast-radius & remediation status inspector mounted directly inside native Jira tickets (`FSG-16`, `FSG-20`, `FSG-28`).
3. **Rovo Sentinel Agent & MCP Server (`rovo:agent`, `rovo:mcp`, `action`):** Exposes `scan-project-permissions`, `create-remediation-plan`, and `export-remediation-policy` to Atlassian Rovo and external MCP clients via the `@modelcontextprotocol/sdk` companion server (`mcp-server/`) and Bearer-authenticated Forge Webtrigger (`forgescope-mcp-bridge`).
4. **Immutable KVS Audit Ledger (`@forge/kvs`):** Persists approved permission baseline snapshots (`archivedRemediatedIssueKeys`), drift deltas, and guarded remediation events with secret bridge token rotation via `kvs.getSecret`.

---

## 3. Quality, Security & Live Verification Evidence
- **Unit Tests (`Vitest`):** `12/12` passed across 3 test files (`driftEngine.test.ts` 6, `remediation.test.ts` 2, `mcpServer.test.ts` 4).
- **Typecheck & Production Build:** `npm.cmd run typecheck` & `npm.cmd run build` (`vite build` + `mcp-server tsc`) exit `0`.
- **Forge CLI Gates:** `forge lint` (`0` errors, 1 pre-2027 `app.rovo` deprecation notice), `forge deploy --environment production --non-interactive` (`Deployed` `v2.2.0`), `forge install --environment production --site triwahyu614.atlassian.net --product jira` (`Up-to-date`).
- **Live Jira Cloud Verification:** `Lock Baseline` (`96/100`), `Seed Realistic Drift Scenario` (`FSG-25`, `FSG-26`, `FSG-27` -> `34/100 CRITICAL DRIFT`), `Execute Guarded Remediation` (`FSG-28` -> `92/100 GUARDED & MITIGATED`), and mounted `ForgeScope Exposure Panel` verified inside `FSG-28` with zero `401`/`403` errors.
- **Secret Scan (`_codegeist_runner.py secret-scan`):** `SCANNED_FILES: 35`, `TOTAL_LEAKS: 0` (no credentials, tokens, or browser auth state tracked).

---

## 4. Scene-Locked Demo Video Audit (`08_ForgeScope_Codegeist_1080p60.mp4` v2)
- **Video Stream (`ffprobe`):** `1920x1080`, `60 fps` (`r_frame_rate=60/1`), `h264` (`yuv420p`), `80.583s` (`12,856,803` bytes).
- **Audio Stream (`ffprobe`):** `aac` (`48000 Hz`, stereo, `-16 LUFS` normalized), `80.632s`, `av_delta = 0.049s` (zero frozen tail).
- **Phonetic `edge-tts` (`en-US-AndrewNeural`) Terms Applied:** `Code-guyst twenty twenty-six`, standard `Jira`, `Roh-voh`, `Forj`, `M C P`, `K V S`, `Vie-test`.

### Per-Scene Audio-Locked Choreography
| Scene | Audio Window | Visual Content Synchronized |
|---|---|---|
| `scene_01` (`16.10s`) | `0.00s – 16.10s` | `ForgeScope Guard` console hydrated in Jira `FSG`, `Lock Baseline` -> Emerald `96 / 100 (COMPLIANT · BASELINE LOCKED)` + Blast-Radius Matrix |
| `scene_02` (`12.20s`) | `16.10s – 28.30s` | `Seed Realistic Drift Scenario` creates `FSG-25..FSG-27` -> Crimson `34 / 100 (CRITICAL DRIFT)` + 3 `NEW DRIFT` cards |
| `scene_03` (`12.90s`) | `28.30s – 41.20s` | `Execute Guarded Remediation` -> creates `FSG-28`, score recovers Emerald `92 / 100 (GUARDED & MITIGATED)` |
| `scene_04` (`12.20s`) | `41.20s – 53.40s` | Live Jira issue `FSG-28` with mounted dark `ForgeScope Exposure Panel` iframe (`Issue Compliance Score 92`, `GUARDED`) |
| `scene_05` (`14.40s`) | `53.40s – 67.80s` | `Rovo Sentinel & MCP Policy Inspector` (`Run Live Rovo Scan`, `Export Remediation Policy JSON`) + `KVS Audit Ledger` |
| `scene_06` (`12.80s`) | `67.80s – 80.60s` | Atlassian Developer Console Distribution (`Sharing with anyone`, `Jira` checked, public `&product=jira` installation link) |

### 10-Frame Evenly-Spaced Visual Audit (`5%..95%`)
| Frame | Timestamp | Scene | Verified Visual Evidence |
|---|---|---|---|
| `frame_01_05pct.png` | `4.03s` | Scene 1 | `ForgeScope Guard` hydrated in Jira `FSG`, baseline locking in progress |
| `frame_02_15pct.png` | `12.09s` | Scene 1 | Emerald `96 / 100 (COMPLIANT · BASELINE LOCKED)` + KVS confirmation banner |
| `frame_03_25pct.png` | `20.16s` | Scene 2 | `Seeding 3 Issues...` active click ripple on `Seed Realistic Drift Scenario` |
| `frame_04_35pct.png` | `28.22s` | Scene 2 | Crimson `34 / 100 (CRITICAL DRIFT)` + `FSG-25, FSG-26, FSG-27` + 3 red `NEW DRIFT` badges |
| `frame_05_45pct.png` | `36.28s` | Scene 3 | Emerald `92 / 100 (GUARDED & MITIGATED)` + `Created Mitigation Ticket FSG-28` banner |
| `frame_06_55pct.png` | `44.35s` | Scene 4 | Native Jira issue `FSG-28` with mounted dark `ForgeScope Exposure Panel` (`Score 92`, `GUARDED`) |
| `frame_07_65pct.png` | `52.41s` | Scene 4 | Embedded `ForgeScope Exposure Panel — FSG-28` clear & active (`Detected Signals (0)`) |
| `frame_08_75pct.png` | `60.47s` | Scene 5 | `ForgeScope Rovo Sentinel Actions` JSON policy (`HARDENED`) + `MCP Companion & Webtrigger Bridge` |
| `frame_09_85pct.png` | `68.54s` | Scene 6 | Developer Console Distribution (`Sharing with anyone`, `[checked] Jira`, `Dec 18, 2026 12:49:50 UTC`) |
| `frame_10_95pct.png` | `76.60s` | Scene 6 | Distribution Installation Link (`&product=jira`) clean to the final second (zero frozen tail) |
