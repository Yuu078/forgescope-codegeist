import { describe, expect, it, vi } from 'vitest';
import {
  AuditProjectArgsSchema,
  ExportPolicyArgsSchema,
  VerifyIssueArgsSchema,
  auditJiraProjectDrift,
  exportRemediationPolicy,
  verifyIssueExposure,
} from '../mcp-server/src/client';

describe('mcp-server client & schemas', () => {
  it('validates zod schemas for all 3 MCP tools', () => {
    expect(AuditProjectArgsSchema.parse({ projectKey: 'OPS' }).projectKey).toBe('OPS');
    expect(VerifyIssueArgsSchema.parse({ issueKey: 'OPS-12' }).issueKey).toBe('OPS-12');
    expect(ExportPolicyArgsSchema.parse({ projectKey: 'OPS', format: 'markdown' }).format).toBe('markdown');
  });

  it('dispatches audit_jira_project_drift through Forge Webtrigger with Bearer auth', async () => {
    const mockFetch = vi.fn(async () => ({
      ok: true,
      status: 200,
      text: async () =>
        JSON.stringify({
          report: { projectKey: 'OPS', complianceScore: 92, riskTier: 'HARDENED' },
        }),
    })) as unknown as typeof fetch;

    const res = (await auditJiraProjectDrift(
      { projectKey: 'ops' },
      {
        webtriggerUrl: 'https://example.atlassian-dev.net/x1/abc',
        mcpToken: 'fsg_test_token_1234567890',
        fetchImpl: mockFetch,
      },
    )) as { report: { projectKey: string; complianceScore: number } };

    expect(res.report.projectKey).toBe('OPS');
    expect(res.report.complianceScore).toBe(92);
    expect(mockFetch).toHaveBeenCalledTimes(1);
    const callArgs = (mockFetch as unknown as { mock: { calls: unknown[][] } }).mock.calls[0];
    expect((callArgs[1] as { headers: Record<string, string> }).headers.Authorization).toBe(
      'Bearer fsg_test_token_1234567890',
    );
  });

  it('supports direct Jira Cloud REST API v3 fallback for verify_issue_exposure and export_remediation_policy', async () => {
    const mockFetch = vi.fn(async (url: string) => {
      if (String(url).includes('/rest/api/3/issue/OPS-5')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            key: 'OPS-5',
            fields: {
              summary: '[DRIFT-01] Anonymous Browse',
              status: { name: 'To Do' },
              labels: ['forgescope-drift'],
              security: null,
            },
          }),
        };
      }
      if (String(url).includes('/rest/api/3/project/OPS')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ key: 'OPS', name: 'Operations' }),
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          issues: [
            {
              key: 'OPS-5',
              fields: { labels: ['forgescope-drift'] },
            },
          ],
        }),
      };
    }) as unknown as typeof fetch;

    const cfg = {
      jiraBaseUrl: 'https://example.atlassian.net',
      jiraEmail: 'sec@example.com',
      jiraApiToken: 'mock-api-token',
      fetchImpl: mockFetch,
    };

    const issueRes = (await verifyIssueExposure({ issueKey: 'OPS-5' }, cfg)) as {
      riskLevel: string;
      remediated: boolean;
    };
    expect(issueRes.riskLevel).toBe('HIGH');
    expect(issueRes.remediated).toBe(false);

    const policyRes = (await exportRemediationPolicy({ projectKey: 'OPS', format: 'markdown' }, cfg)) as {
      format: string;
      policy: string;
    };
    expect(policyRes.format).toBe('markdown');
    expect(policyRes.policy).toContain('Compliance Score: 78/100');
  });

  it('throws clear error when neither webtrigger nor Jira credentials are configured', async () => {
    await expect(auditJiraProjectDrift({ projectKey: 'OPS' }, {})).rejects.toThrow(
      /Configure either/,
    );
  });
});
