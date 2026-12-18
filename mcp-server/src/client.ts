import { z } from 'zod';

export interface McpRuntimeConfig {
  webtriggerUrl?: string;
  mcpToken?: string;
  jiraBaseUrl?: string;
  jiraEmail?: string;
  jiraApiToken?: string;
  fetchImpl?: typeof fetch;
}

export const AuditProjectArgsSchema = z.object({
  projectKey: z.string().min(1).max(30).describe('Jira project key, e.g. OPS or SEC'),
});

export const VerifyIssueArgsSchema = z.object({
  issueKey: z.string().min(2).max(40).describe('Jira issue key, e.g. OPS-12'),
});

export const ExportPolicyArgsSchema = z.object({
  projectKey: z.string().min(1).max(30).describe('Jira project key, e.g. OPS or SEC'),
  format: z.enum(['json', 'markdown']).default('json').describe('Policy output format'),
});

export function getEnvMcpConfig(): McpRuntimeConfig {
  return {
    webtriggerUrl: process.env.FORGESCOPE_WEBTRIGGER_URL,
    mcpToken: process.env.FORGESCOPE_MCP_TOKEN,
    jiraBaseUrl: process.env.JIRA_BASE_URL,
    jiraEmail: process.env.JIRA_EMAIL,
    jiraApiToken: process.env.JIRA_API_TOKEN,
  };
}

async function callForgeWebtrigger(
  config: McpRuntimeConfig,
  payload: Record<string, unknown>,
): Promise<unknown> {
  if (!config.webtriggerUrl || !config.mcpToken) {
    throw new Error('Missing FORGESCOPE_WEBTRIGGER_URL or FORGESCOPE_MCP_TOKEN');
  }
  const fetchFn = config.fetchImpl ?? fetch;
  const res = await fetchFn(config.webtriggerUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${config.mcpToken}`,
    },
    body: JSON.stringify(payload),
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`Forge MCP Bridge HTTP ${res.status}: ${text}`);
  }
  return JSON.parse(text) as unknown;
}

async function callDirectJiraApi(
  config: McpRuntimeConfig,
  path: string,
  init?: RequestInit,
): Promise<Record<string, unknown>> {
  if (!config.jiraBaseUrl || !config.jiraEmail || !config.jiraApiToken) {
    throw new Error(
      'Configure either (FORGESCOPE_WEBTRIGGER_URL + FORGESCOPE_MCP_TOKEN) or (JIRA_BASE_URL + JIRA_EMAIL + JIRA_API_TOKEN).',
    );
  }
  const fetchFn = config.fetchImpl ?? fetch;
  const base = config.jiraBaseUrl.replace(/\/+$/, '');
  const auth = Buffer.from(`${config.jiraEmail}:${config.jiraApiToken}`).toString('base64');
  const res = await fetchFn(`${base}${path}`, {
    ...init,
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      Authorization: `Basic ${auth}`,
      ...(init?.headers ?? {}),
    },
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Jira Cloud API HTTP ${res.status}: ${errText}`);
  }
  return (await res.json()) as Record<string, unknown>;
}

export async function auditJiraProjectDrift(
  args: z.infer<typeof AuditProjectArgsSchema>,
  config: McpRuntimeConfig = getEnvMcpConfig(),
): Promise<unknown> {
  const projectKey = args.projectKey.trim().toUpperCase();
  if (config.webtriggerUrl && config.mcpToken) {
    return callForgeWebtrigger(config, { action: 'audit_project', projectKey });
  }

  const project = await callDirectJiraApi(config, `/rest/api/3/project/${encodeURIComponent(projectKey)}`);
  const search = await callDirectJiraApi(config, '/rest/api/3/search/jql', {
    method: 'POST',
    body: JSON.stringify({
      jql: `project = "${projectKey}" ORDER BY updated DESC`,
      maxResults: 25,
      fields: ['summary', 'status', 'labels', 'security'],
    }),
  });
  const issues = Array.isArray(search.issues) ? search.issues : [];
  const exposed = issues.filter((item: unknown) => {
    const node = item as { fields?: { labels?: string[]; summary?: string } };
    const labels = (node.fields?.labels ?? []).map((l) => l.toLowerCase());
    return (
      labels.some((l) => ['forgescope-drift', 'public-exposure', 'blast-radius-high', 'external-access'].includes(l)) &&
      !labels.includes('forgescope-remediated')
    );
  });

  return {
    source: 'jira-direct-fallback',
    projectKey,
    projectName: String(project.name ?? projectKey),
    totalIssuesScanned: issues.length,
    activeExposedIssuesCount: exposed.length,
    complianceScore: Math.max(10, 100 - exposed.length * 22),
  };
}

export async function verifyIssueExposure(
  args: z.infer<typeof VerifyIssueArgsSchema>,
  config: McpRuntimeConfig = getEnvMcpConfig(),
): Promise<unknown> {
  const issueKey = args.issueKey.trim().toUpperCase();
  if (config.webtriggerUrl && config.mcpToken) {
    return callForgeWebtrigger(config, { action: 'verify_issue', issueKey });
  }

  const issue = await callDirectJiraApi(
    config,
    `/rest/api/3/issue/${encodeURIComponent(issueKey)}?fields=summary,status,labels,security`,
  );
  const fields = (issue.fields ?? {}) as {
    summary?: string;
    status?: { name?: string };
    labels?: string[];
    security?: { name?: string } | null;
  };
  const labels = (fields.labels ?? []).map((l) => l.toLowerCase());
  const remediated = labels.includes('forgescope-remediated');
  const hasDriftLabel = labels.some((l) =>
    ['forgescope-drift', 'public-exposure', 'blast-radius-high', 'external-access'].includes(l),
  );

  return {
    source: 'jira-direct-fallback',
    issueKey,
    summary: fields.summary ?? '',
    status: fields.status?.name ?? 'Open',
    hasSecurityLevel: Boolean(fields.security?.name),
    remediated,
    riskLevel: remediated ? 'LOW' : hasDriftLabel ? 'HIGH' : 'LOW',
  };
}

export async function exportRemediationPolicy(
  args: z.infer<typeof ExportPolicyArgsSchema>,
  config: McpRuntimeConfig = getEnvMcpConfig(),
): Promise<unknown> {
  const projectKey = args.projectKey.trim().toUpperCase();
  const format = args.format ?? 'json';
  if (config.webtriggerUrl && config.mcpToken) {
    return callForgeWebtrigger(config, { action: 'export_policy', projectKey, format });
  }

  const audit = (await auditJiraProjectDrift({ projectKey }, config)) as Record<string, unknown>;
  const policyObj = {
    schema: 'forgescope.remediation-policy.v1',
    projectKey,
    complianceScore: audit.complianceScore,
    guardrails: {
      blockAnonymousGrants: true,
      requireRemediationLabels: ['forgescope-remediated', 'forgescope-guarded'],
    },
  };
  if (format === 'markdown') {
    return {
      projectKey,
      format: 'markdown',
      policy: `# ForgeScope Remediation Policy (${projectKey})\n\n- Compliance Score: ${String(audit.complianceScore)}/100\n- Block \`anyone\` grants\n- Enforce \`forgescope-remediated\` labels`,
    };
  }
  return { projectKey, format: 'json', policy: JSON.stringify(policyObj, null, 2) };
}
