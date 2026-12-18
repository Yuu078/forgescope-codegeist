#!/usr/bin/env node
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  AuditProjectArgsSchema,
  ExportPolicyArgsSchema,
  VerifyIssueArgsSchema,
  auditJiraProjectDrift,
  exportRemediationPolicy,
  verifyIssueExposure,
} from './client.js';

export function createForgeScopeMcpServer(): McpServer {
  const server = new McpServer({
    name: 'forgescope-guard-mcp',
    version: '1.0.0',
  });

  server.tool(
    'audit_jira_project_drift',
    'Audits live Jira project permissions, project roles, and exposed drift issues via ForgeScope Guard.',
    AuditProjectArgsSchema.shape,
    async (args) => {
      const result = await auditJiraProjectDrift(args);
      return {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
      };
    },
  );

  server.tool(
    'verify_issue_exposure',
    'Evaluates a single Jira issue for exposure labels, security level presence, and guarded remediation status.',
    VerifyIssueArgsSchema.shape,
    async (args) => {
      const result = await verifyIssueExposure(args);
      return {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
      };
    },
  );

  server.tool(
    'export_remediation_policy',
    'Exports a JSON or Markdown permission guardrail policy from live Jira project security posture.',
    ExportPolicyArgsSchema.shape,
    async (args) => {
      const result = await exportRemediationPolicy(args);
      return {
        content: [{ type: 'text', text: typeof result === 'string' ? result : JSON.stringify(result, null, 2) }],
      };
    },
  );

  return server;
}

async function main() {
  const server = createForgeScopeMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error('ForgeScope MCP server failed:', err);
  process.exit(1);
});
