# ForgeScope Guard

> **Jira Permission Drift, Public Exposure & Blast-Radius Sentinel** built for **Codegeist 2026** on **Atlassian Forge**, **Rovo Agent (`rovo:agent` + `action`)**, and **Model Context Protocol (`rovo:mcp` + `mcp-server/`)**.

- **Main Track Target:** Apps for Software Teams
- **Bonus Prize Targets:** Best Agents (Rovo/Assignable agents) & Best App with Atlassian MCP

---

## What ForgeScope Guard Solves

Software teams shipping quickly on Jira Cloud routinely accumulate silent permission drift: anonymous (`anyone`) browse grants on project schemes, broad `applicationRole` / `jira-users` privileges on destructive actions (`DELETE_ISSUES`, `ADMINISTER_PROJECTS`), external group attachments to project roles, and exposed backlog tickets lacking Issue Security Levels.

**ForgeScope Guard** runs natively inside Jira Cloud (`jira:projectPage` + `jira:issuePanel`), continuously evaluates project permission posture against an approved **Forge KVS (`@forge/kvs`)** baseline, and gives engineers + Rovo + external MCP clients an auditable, 1-click remediation workflow.

---

## Architecture

1. **Forge Multi-Module App (`manifest.yml` & `src/`):**
   - `jira:projectPage` (`forgescope-project-console`): Enterprise Dark Console Custom UI (`static/ui/`) featuring:
     - **Permission Blast-Radius Matrix** across `anyone`, `applicationRole`, `group`, `projectRole`, and issue exposure vectors.
     - **1-Click Judge Sandbox Seeder (`Seed Realistic Drift Scenario`):** Creates 3 realistic drift issues in the active Jira Cloud project via Jira Cloud REST API v3 (`/rest/api/3/issue`) so judges on an empty test site can immediately trigger live drift detection.
     - **1-Click Live Remediation (`Execute Guarded Remediation`):** Labels exposed issues (`forgescope-remediated`, `forgescope-guarded`), attaches ADF audit comments, creates a structured Jira mitigation ticket, writes a verified ledger entry to Forge KVS, and recalculates compliance score in real time.
   - `jira:issuePanel` (`forgescope-issue-sentinel`): Embedded inside every Jira issue view to display single-issue exposure verdicts, missing security-level alerts, and 1-click guarded labeling.
   - `rovo:agent` (`forgescope-rovo-sentinel`) + `action` (`scan-project-permissions`, `create-remediation-plan`, `export-remediation-policy`): Live Jira-backed Rovo Sentinel agent and actions.
   - `rovo:mcp` (`forgescope-mcp-server`) + `webtrigger` (`forgescope-mcp-bridge`): Exposes native Forge MCP tools and a Bearer-token-protected JSON bridge backed by `kvs.getSecret`.
2. **Standalone MCP Companion (`mcp-server/`):**
   - TypeScript `@modelcontextprotocol/sdk` server exposing `audit_jira_project_drift`, `verify_issue_exposure`, and `export_remediation_policy`, designed to run alongside **Atlassian Remote MCP** (`https://mcp.atlassian.com/v1/mcp`).

---

## Local Development, Build, & Verification

```bash
# 1. Install dependencies
npm install
npm --prefix static/ui install
npm --prefix mcp-server install

# 2. Build Custom UI & MCP Companion Server
npm run build

# 3. Run Vitest unit tests
npm test

# 4. Validate Forge manifest & least-privilege scopes
forge lint
```

---

## Environment Setup for Forge Deployment

Copy `.env.example` to `.env.local` (never commit `.env.local`):

```env
FORGE_EMAIL=<your-atlassian-email>
FORGE_API_TOKEN=<your-atlassian-api-token>
ATLASSIAN_SITE_DOMAIN=<yourdevsite>.atlassian.net
```

Then deploy and install to Jira Cloud:

```bash
forge register "ForgeScope Guard"
forge deploy --environment production --non-interactive
forge install --environment production --site <ATLASSIAN_SITE_DOMAIN> --product jira --non-interactive
```

---

## Production Deployment & Judge Access

- **Forge App ID:** `ari:cloud:ecosystem::app/5bfac7e2-570c-41c7-9646-842b019629cf`
- **Production Status:** Deployed & installed on Jira Cloud (`production` environment)
- **Installation Proof:** See [`PRODUCTION_INSTALL_PROOF.md`](./PRODUCTION_INSTALL_PROOF.md)
- **Privacy Policy:** See [`PRIVACY.md`](./PRIVACY.md)

## Open Source License

Licensed under the [MIT License](./LICENSE).
