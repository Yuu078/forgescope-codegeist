# Privacy Policy — ForgeScope Guard

**Effective Date:** December 18, 2026  
**Vendor / Team:** ForgeScope Lab  
**Support Contact:** https://github.com/Yuu078/forgescope-codegeist/issues

## 1. Zero External Database / Atlassian-Hosted Storage
ForgeScope Guard is built on **Atlassian Forge** (`@forge/api`, `@forge/kvs`, `@forge/resolver`) and stores all application state exclusively inside your Atlassian-hosted **Forge Key-Value Store (`@forge/kvs`)**, scoped per Jira Cloud site installation.

## 2. Data Processed
- **Jira Project & Permission Metadata:** Project keys, permission scheme grants, project role membership summaries, and issue exposure labels/security levels fetched via Jira Cloud REST API v3 using least-privilege Forge scopes (`read:jira-work`, `write:jira-work`, `read:jira-user`, `storage:app`).
- **Audit Ledger & Baselines:** Stored inside Forge KVS (`baseline:<PROJECT_KEY>` and `audit:<PROJECT_KEY>`).
- **MCP Bridge Token:** Stored encrypted via `kvs.setSecret` / `kvs.getSecret` inside Forge KVS.

## 3. Personal Data & Third-Party Sharing
- ForgeScope Guard **does not** transmit, sell, or persist customer PII to any external database or third-party analytics service.
- No personal data is retained outside your Atlassian Cloud site and Forge KVS storage.
- Uninstalling the Forge app from your Atlassian site immediately revokes all API access and removes app-scoped storage per Atlassian's Forge lifecycle policy.
