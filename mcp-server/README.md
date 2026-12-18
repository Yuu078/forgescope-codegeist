# ForgeScope Guard — MCP Companion & Atlassian MCP Bridge

ForgeScope Guard exposes Model Context Protocol (MCP) capabilities through **two complementary layers**:

1. **Native Forge `rovo:mcp` Module (`manifest.yml`):**
   - Exposes `scan-project-permissions`, `create-remediation-plan`, and `export-remediation-policy` natively through Atlassian's Forge `rovo:mcp` server for Rovo Studio and Atlassian MCP-enabled clients.
2. **Standalone TypeScript MCP Companion (`mcp-server/`):**
   - Built with `@modelcontextprotocol/sdk` (`StdioServerTransport`) so local AI IDEs (Claude Desktop, Cursor, Antigravity) can pair **Atlassian Remote MCP** (`https://mcp.atlassian.com/v1/mcp`) with ForgeScope Guard's security guardrail tools:
     - `audit_jira_project_drift`
     - `verify_issue_exposure`
     - `export_remediation_policy`

## Build & Run

```bash
npm --prefix mcp-server install
npm --prefix mcp-server run build
```

Configure `FORGESCOPE_WEBTRIGGER_URL` + `FORGESCOPE_MCP_TOKEN` (from the **Rovo Sentinel & MCP** tab inside ForgeScope Guard in Jira), or provide `JIRA_BASE_URL` + `JIRA_EMAIL` + `JIRA_API_TOKEN` for direct Jira Cloud REST API v3 fallback.
