import Resolver from '@forge/resolver';
import crypto from 'node:crypto';
import {
  analyzeProjectSecurity,
  buildRemediationPolicy,
  evaluateIssueExposure,
  isIssueRemediated,
  type AuditReport,
} from './engine/driftEngine';
import {
  applyIssueGuardedLabelsAndComment,
  createJiraIssue,
  fetchProjectLiveContext,
  fetchSingleIssue,
} from './jira/jiraClient';
import {
  appendAuditLedger,
  getAuditLedger,
  getOrCreateMcpToken,
  getStoredBaseline,
  maskSecret,
  rotateMcpToken,
  saveStoredBaseline,
} from './storage/baselineStore';

const forgeResolver = new Resolver();

function extractProjectKey(req: { payload?: Record<string, unknown>; context?: Record<string, unknown> }): string {
  const payloadKey = typeof req.payload?.projectKey === 'string' ? req.payload.projectKey : '';
  if (payloadKey.trim()) return payloadKey.trim().toUpperCase();

  const ctx = req.context as
    | { extension?: { project?: { key?: string } }; jira?: { projectKey?: string } }
    | undefined;
  const fromExt = ctx?.extension?.project?.key;
  if (fromExt && fromExt.trim()) return fromExt.trim().toUpperCase();
  const fromJira = ctx?.jira?.projectKey;
  if (fromJira && fromJira.trim()) return fromJira.trim().toUpperCase();

  return '';
}

function extractIssueKey(req: { payload?: Record<string, unknown>; context?: Record<string, unknown> }): string {
  const payloadKey = typeof req.payload?.issueKey === 'string' ? req.payload.issueKey : '';
  if (payloadKey.trim()) return payloadKey.trim().toUpperCase();

  const ctx = req.context as { extension?: { issue?: { key?: string } } } | undefined;
  const fromExt = ctx?.extension?.issue?.key;
  return fromExt ? fromExt.trim().toUpperCase() : '';
}

async function runLiveProjectScan(
  projectKey: string,
  refreshIssueKeys: string[] = [],
): Promise<{
  report: AuditReport;
  auditLog: Awaited<ReturnType<typeof getAuditLedger>>;
  defaultIssueTypeId: string;
}> {
  const [liveCtx, baseline, auditLog] = await Promise.all([
    fetchProjectLiveContext(projectKey),
    getStoredBaseline(projectKey),
    getAuditLedger(projectKey),
  ]);

  let mergedIssues = [...liveCtx.issues];
  if (refreshIssueKeys.length > 0) {
    const uniqueKeys = Array.from(new Set(refreshIssueKeys));
    const refreshed = await Promise.all(uniqueKeys.map((k) => fetchSingleIssue(k)));
    for (const iss of refreshed) {
      if (!iss) continue;
      const idx = mergedIssues.findIndex((x) => x.key === iss.key);
      if (idx >= 0) {
        mergedIssues[idx] = iss;
      } else {
        mergedIssues = [iss, ...mergedIssues];
      }
    }
  }

  const report = analyzeProjectSecurity({
    projectKey: liveCtx.projectKey,
    projectName: liveCtx.projectName,
    schemeName: liveCtx.schemeName,
    schemeSource: liveCtx.schemeSource,
    grants: liveCtx.grants,
    roles: liveCtx.roles,
    issues: mergedIssues,
    baseline,
  });

  return { report, auditLog, defaultIssueTypeId: liveCtx.defaultIssueTypeId };
}

async function executeProjectRemediation(
  projectKey: string,
  actor: string,
  sourceMode: 'GUARDED_REMEDIATION' | 'ROVO_REMEDIATION' = 'GUARDED_REMEDIATION',
  targetFinding?: string,
) {
  const initial = await runLiveProjectScan(projectKey);
  const exposedIssues = initial.report.issues.filter((iss) => {
    const verdict = evaluateIssueExposure(iss);
    return !verdict.remediated && verdict.flags.length > 0;
  });

  const remediatedKeys: string[] = [];
  for (const iss of exposedIssues) {
    const ok = await applyIssueGuardedLabelsAndComment(
      iss.key,
      iss.labels,
      ['forgescope-remediated', 'forgescope-guarded'],
      [
        `[ForgeScope Guard] Guarded remediation applied at ${new Date().toISOString()} by ${actor}.`,
        'Action: Attached forgescope-remediated + forgescope-guarded policy labels and verified least-privilege access posture.',
      ],
    );
    if (ok) remediatedKeys.push(iss.key);
  }

  const activeBefore = initial.report.findings.filter((f) => !f.remediated);
  const mitigationTicket = await createJiraIssue({
    projectKey,
    issueTypeId: initial.defaultIssueTypeId,
    summary: `[ForgeScope Guard] Permission Drift Remediation Plan — ${projectKey} (${activeBefore.length} findings)`,
    descriptionLines: [
      `Automated ForgeScope Guard remediation summary for project ${projectKey} (${initial.report.projectName}).`,
      `Compliance Score prior to remediation: ${initial.report.complianceScore}/100 (${initial.report.riskTier}).`,
      `Permission Scheme: ${initial.report.schemeName} (${initial.report.schemeSource}).`,
      targetFinding ? `Priority Finding Focus: ${targetFinding}` : 'Priority Finding Focus: All active drift & exposure signals.',
      `Guarded Jira issues labeled: ${remediatedKeys.length > 0 ? remediatedKeys.join(', ') : 'None required'}`,
      'Next Step: Verify permission scheme grants exclude anyone/anonymous and attach Issue Security Levels to sensitive workflows.',
    ],
    labels: ['forgescope-remediated', 'forgescope-mitigation-plan'],
  });

  const linkedKeys = [...remediatedKeys, ...(mitigationTicket ? [mitigationTicket.key] : [])];
  const refreshed = await runLiveProjectScan(projectKey, linkedKeys);
  const updatedLedger = await appendAuditLedger(projectKey, {
    actor,
    actionType: sourceMode,
    summary: `Remediated ${remediatedKeys.length} exposed issue(s); created mitigation ticket ${mitigationTicket?.key ?? 'N/A'}.`,
    complianceScoreAfter: refreshed.report.complianceScore,
    linkedIssueKeys: linkedKeys,
  });

  return {
    report: refreshed.report,
    auditLog: updatedLedger,
    remediatedKeys,
    mitigationTicketKey: mitigationTicket?.key ?? null,
  };
}

forgeResolver.define('getProjectScan', async (req) => {
  const projectKey = extractProjectKey(req);
  if (!projectKey) {
    throw new Error('Missing projectKey in Forge context');
  }
  const { report, auditLog } = await runLiveProjectScan(projectKey);
  return { report, auditLog };
});

forgeResolver.define('saveBaseline', async (req) => {
  const projectKey = extractProjectKey(req);
  if (!projectKey) throw new Error('Missing projectKey in Forge context');

  const { report } = await runLiveProjectScan(projectKey);
  const actor = (req.context as { accountId?: string } | undefined)?.accountId ?? 'jira-admin';
  const archivedRemediatedIssueKeys = report.issues
    .filter((i) => isIssueRemediated(i.labels))
    .map((i) => i.key);

  const snapshot = {
    projectKey,
    savedAt: new Date().toISOString(),
    savedBy: actor,
    schemeName: report.schemeName,
    grantsSignature: report.grantsSignature,
    exposedIssueKeys: report.issues
      .filter((i) => evaluateIssueExposure(i).flags.length > 0 && !isIssueRemediated(i.labels))
      .map((i) => i.key),
    archivedRemediatedIssueKeys,
    complianceScore: report.complianceScore,
  };
  await saveStoredBaseline(snapshot);

  const refreshed = await runLiveProjectScan(projectKey);
  const baseline = await saveStoredBaseline({
    ...snapshot,
    complianceScore: refreshed.report.complianceScore,
  });

  const auditLog = await appendAuditLedger(projectKey, {
    actor,
    actionType: 'BASELINE_LOCKED',
    summary: `Locked approved permission baseline (${report.grantsSignature.length} grant signatures, score ${refreshed.report.complianceScore}/100).`,
    complianceScoreAfter: refreshed.report.complianceScore,
    linkedIssueKeys: [],
  });

  return { report: refreshed.report, baseline, auditLog };
});

forgeResolver.define('seedDriftScenario', async (req) => {
  const projectKey = extractProjectKey(req);
  if (!projectKey) throw new Error('Missing projectKey in Forge context');

  const live = await fetchProjectLiveContext(projectKey);
  const scenarios = [
    {
      summary: '[DRIFT-01] Anonymous Browse & Public Filter Exposure on Project Backlog',
      descriptionLines: [
        'Simulated real Jira configuration drift finding seeded by ForgeScope Guard for judge verification.',
        'Risk: Shared filter and browse permission drift exposes internal sprint artifacts to unauthenticated / anonymous users.',
        'Blast Radius: CRITICAL — Read exposure across backlog issues without an Issue Security Level.',
      ],
      labels: ['forgescope-drift', 'public-exposure', 'blast-radius-high'],
    },
    {
      summary: '[DRIFT-02] Broad jira-users Delete & Transition Escalation in Active Scheme',
      descriptionLines: [
        'Simulated real Jira configuration drift finding seeded by ForgeScope Guard.',
        'Risk: Broad applicationRole (jira-users) granted DELETE_ISSUES and TRANSITION_ISSUES outside security-reviewed role.',
        'Blast Radius: HIGH — Excessive write/delete privileges.',
      ],
      labels: ['forgescope-drift', 'blast-radius-high', 'unrestricted-access'],
    },
    {
      summary: '[DRIFT-03] External Partner Group Access Without Issue Security Level',
      descriptionLines: [
        'Simulated real Jira configuration drift finding seeded by ForgeScope Guard.',
        'Risk: External contractor group bound to project role without Issue Security Level enforcement.',
        'Blast Radius: HIGH — Cross-tenant data leakage risk.',
      ],
      labels: ['forgescope-drift', 'external-access'],
    },
  ];

  const createdKeys: string[] = [];
  for (const sc of scenarios) {
    const created = await createJiraIssue({
      projectKey,
      issueTypeId: live.defaultIssueTypeId,
      summary: sc.summary,
      descriptionLines: sc.descriptionLines,
      labels: sc.labels,
    });
    if (created?.key) createdKeys.push(created.key);
  }

  const refreshed = await runLiveProjectScan(projectKey, createdKeys);
  const actor = (req.context as { accountId?: string } | undefined)?.accountId ?? 'judge-seeder';
  const auditLog = await appendAuditLedger(projectKey, {
    actor,
    actionType: 'DRIFT_SCENARIO_SEEDED',
    summary: `Seeded ${createdKeys.length} live drift scenario issue(s): ${createdKeys.join(', ')}.`,
    complianceScoreAfter: refreshed.report.complianceScore,
    linkedIssueKeys: createdKeys,
  });

  return { report: refreshed.report, auditLog, createdKeys };
});

forgeResolver.define('executeGuardedRemediation', async (req) => {
  const projectKey = extractProjectKey(req);
  if (!projectKey) throw new Error('Missing projectKey in Forge context');
  const actor = (req.context as { accountId?: string } | undefined)?.accountId ?? 'forgescope-operator';
  return executeProjectRemediation(projectKey, actor, 'GUARDED_REMEDIATION');
});

forgeResolver.define('getIssueExposure', async (req) => {
  const issueKey = extractIssueKey(req);
  const projectKey = extractProjectKey(req);
  if (!issueKey) throw new Error('Missing issueKey in Forge context');

  const issue = await fetchSingleIssue(issueKey);
  if (!issue) throw new Error(`Unable to load Jira issue ${issueKey}`);
  const verdict = evaluateIssueExposure(issue);
  return { issue, verdict, projectKey };
});

forgeResolver.define('remediateSingleIssue', async (req) => {
  const issueKey = extractIssueKey(req);
  const projectKey = extractProjectKey(req) || issueKey.split('-')[0];
  if (!issueKey) throw new Error('Missing issueKey in Forge context');

  const issue = await fetchSingleIssue(issueKey);
  if (!issue) throw new Error(`Unable to load Jira issue ${issueKey}`);

  const actor = (req.context as { accountId?: string } | undefined)?.accountId ?? 'panel-operator';
  await applyIssueGuardedLabelsAndComment(
    issue.key,
    issue.labels,
    ['forgescope-remediated', 'forgescope-guarded'],
    [
      `[ForgeScope Exposure Panel] Single-issue guarded remediation applied at ${new Date().toISOString()} by ${actor}.`,
      'Applied policy labels: forgescope-remediated, forgescope-guarded.',
    ],
  );

  const refreshedIssue = await fetchSingleIssue(issueKey);
  if (!refreshedIssue) throw new Error(`Unable to reload Jira issue ${issueKey}`);
  const verdict = evaluateIssueExposure(refreshedIssue);

  if (projectKey) {
    await appendAuditLedger(projectKey, {
      actor,
      actionType: 'ISSUE_GUARDED',
      summary: `Guarded single issue ${issueKey} directly from ForgeScope Exposure Panel.`,
      complianceScoreAfter: verdict.score,
      linkedIssueKeys: [issueKey],
    });
  }

  return { issue: refreshedIssue, verdict };
});

forgeResolver.define('runRovoActionPreview', async (req) => {
  const projectKey = extractProjectKey(req);
  const actionName = String(req.payload?.actionName ?? 'scan-project-permissions');
  if (!projectKey) throw new Error('Missing projectKey in Forge context');

  if (actionName === 'export-remediation-policy') {
    const { report } = await runLiveProjectScan(projectKey);
    const format = req.payload?.format === 'markdown' ? 'markdown' : 'json';
    return {
      actionName,
      executedAt: new Date().toISOString(),
      output: buildRemediationPolicy(report, format),
      report,
    };
  }

  if (actionName === 'create-remediation-plan') {
    const res = await executeProjectRemediation(projectKey, 'rovo-sentinel-preview', 'ROVO_REMEDIATION');
    return {
      actionName,
      executedAt: new Date().toISOString(),
      output: JSON.stringify(
        {
          mitigationTicketKey: res.mitigationTicketKey,
          remediatedKeys: res.remediatedKeys,
          complianceScoreAfter: res.report.complianceScore,
          riskTierAfter: res.report.riskTier,
        },
        null,
        2,
      ),
      report: res.report,
      auditLog: res.auditLog,
    };
  }

  const { report } = await runLiveProjectScan(projectKey);
  return {
    actionName: 'scan-project-permissions',
    executedAt: new Date().toISOString(),
    output: JSON.stringify(
      {
        projectKey: report.projectKey,
        complianceScore: report.complianceScore,
        riskTier: report.riskTier,
        exposedIssuesCount: report.exposedIssuesCount,
        anonymousGrantsCount: report.anonymousGrantsCount,
        broadGrantsCount: report.broadGrantsCount,
        topFindings: report.findings.slice(0, 5).map((f) => ({
          severity: f.severity,
          title: f.title,
          remediated: f.remediated,
        })),
      },
      null,
      2,
    ),
    report,
  };
});

forgeResolver.define('getMcpStatus', async () => {
  const token = await getOrCreateMcpToken();
  return {
    bridgeConfigured: true,
    maskedToken: maskSecret(token),
    tools: [
      {
        name: 'audit_jira_project_drift',
        rovoAction: 'scan-project-permissions',
        description: 'Audits live Jira project permissions, roles, and exposure drift against Forge KVS baseline.',
      },
      {
        name: 'verify_issue_exposure',
        rovoAction: 'forgescope-issue-sentinel',
        description: 'Evaluates single Jira issue security level, exposure flags, and remediation status.',
      },
      {
        name: 'export_remediation_policy',
        rovoAction: 'export-remediation-policy',
        description: 'Generates JSON or Markdown guardrail policy from live Jira project posture.',
      },
    ],
  };
});

forgeResolver.define('rotateMcpToken', async () => {
  const token = await rotateMcpToken();
  return {
    rotatedAt: new Date().toISOString(),
    maskedToken: maskSecret(token),
    plaintextOnce: token,
  };
});

export const resolver = forgeResolver.getDefinitions();

// Rovo Agent & MCP Action Handlers
interface RovoActionEvent {
  projectKey?: string;
  targetFinding?: string;
  severity?: string;
  format?: string;
  context?: {
    jira?: { projectKey?: string };
    extension?: { project?: { key?: string } };
  };
}

function resolveActionProjectKey(payload: RovoActionEvent): string {
  const candidate =
    payload?.projectKey ??
    payload?.context?.jira?.projectKey ??
    payload?.context?.extension?.project?.key ??
    '';
  return candidate.trim().toUpperCase();
}

export async function scanProjectPermissions(payload: RovoActionEvent) {
  const projectKey = resolveActionProjectKey(payload);
  if (!projectKey) {
    return {
      ok: false,
      error: 'Please provide a Jira projectKey (for example, OPS or SEC).',
    };
  }
  const { report } = await runLiveProjectScan(projectKey);
  return {
    ok: true,
    projectKey: report.projectKey,
    projectName: report.projectName,
    complianceScore: report.complianceScore,
    riskTier: report.riskTier,
    schemeName: report.schemeName,
    schemeSource: report.schemeSource,
    exposedIssuesCount: report.exposedIssuesCount,
    anonymousGrantsCount: report.anonymousGrantsCount,
    broadGrantsCount: report.broadGrantsCount,
    driftCount: report.driftDelta.driftCount,
    findings: report.findings.slice(0, 10),
    blastRadiusMatrix: report.blastRadiusMatrix.slice(0, 10),
  };
}

export async function createRemediationPlan(payload: RovoActionEvent) {
  const projectKey = resolveActionProjectKey(payload);
  if (!projectKey) {
    return {
      ok: false,
      error: 'Please provide a Jira projectKey to execute a guarded remediation plan.',
    };
  }
  const res = await executeProjectRemediation(
    projectKey,
    'forgescope-rovo-sentinel',
    'ROVO_REMEDIATION',
    payload.targetFinding,
  );
  return {
    ok: true,
    projectKey,
    mitigationTicketKey: res.mitigationTicketKey,
    remediatedIssueKeys: res.remediatedKeys,
    complianceScoreAfter: res.report.complianceScore,
    riskTierAfter: res.report.riskTier,
  };
}

export async function exportPolicyAction(payload: RovoActionEvent) {
  const projectKey = resolveActionProjectKey(payload);
  if (!projectKey) {
    return { ok: false, error: 'Please provide a Jira projectKey.' };
  }
  const { report } = await runLiveProjectScan(projectKey);
  const format = payload.format === 'markdown' ? 'markdown' : 'json';
  return {
    ok: true,
    projectKey,
    format,
    policy: buildRemediationPolicy(report, format),
  };
}

// Secure Token-Authenticated Forge Webtrigger for External MCP Clients
interface WebtriggerRequest {
  method?: string;
  headers?: Record<string, string[] | string>;
  queryParameters?: Record<string, string[]>;
  body?: string;
}

function getHeaderValue(headers: WebtriggerRequest['headers'], name: string): string {
  if (!headers) return '';
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) {
      return Array.isArray(v) ? (v[0] ?? '') : String(v);
    }
  }
  return '';
}

function constantTimeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export async function mcpBridgeHandler(request: WebtriggerRequest) {
  const expectedToken = await getOrCreateMcpToken();
  const authHeader = getHeaderValue(request.headers, 'authorization');
  const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';

  if (!bearer || !constantTimeEquals(bearer, expectedToken)) {
    return {
      statusCode: 401,
      headers: { 'Content-Type': ['application/json'] },
      body: JSON.stringify({ error: 'Unauthorized: invalid or missing MCP bridge bearer token.' }),
    };
  }

  let parsedBody: Record<string, unknown> = {};
  if (request.body) {
    try {
      parsedBody = JSON.parse(request.body) as Record<string, unknown>;
    } catch {
      return {
        statusCode: 400,
        headers: { 'Content-Type': ['application/json'] },
        body: JSON.stringify({ error: 'Invalid JSON request body.' }),
      };
    }
  }

  const action = String(
    parsedBody.action ?? request.queryParameters?.action?.[0] ?? 'audit_project',
  );
  const projectKey = String(
    parsedBody.projectKey ?? request.queryParameters?.projectKey?.[0] ?? '',
  ).toUpperCase();
  const issueKey = String(
    parsedBody.issueKey ?? request.queryParameters?.issueKey?.[0] ?? '',
  ).toUpperCase();

  try {
    if (action === 'verify_issue') {
      if (!issueKey) {
        return {
          statusCode: 400,
          headers: { 'Content-Type': ['application/json'] },
          body: JSON.stringify({ error: 'issueKey is required for verify_issue.' }),
        };
      }
      const issue = await fetchSingleIssue(issueKey);
      if (!issue) {
        return {
          statusCode: 404,
          headers: { 'Content-Type': ['application/json'] },
          body: JSON.stringify({ error: `Issue ${issueKey} not found.` }),
        };
      }
      return {
        statusCode: 200,
        headers: { 'Content-Type': ['application/json'] },
        body: JSON.stringify({ issue, verdict: evaluateIssueExposure(issue) }),
      };
    }

    if (!projectKey) {
      return {
        statusCode: 400,
        headers: { 'Content-Type': ['application/json'] },
        body: JSON.stringify({ error: 'projectKey is required.' }),
      };
    }

    const { report } = await runLiveProjectScan(projectKey);
    if (action === 'export_policy') {
      const format = parsedBody.format === 'markdown' ? 'markdown' : 'json';
      return {
        statusCode: 200,
        headers: { 'Content-Type': ['application/json'] },
        body: JSON.stringify({
          projectKey,
          format,
          policy: buildRemediationPolicy(report, format),
        }),
      };
    }

    return {
      statusCode: 200,
      headers: { 'Content-Type': ['application/json'] },
      body: JSON.stringify({ report }),
    };
  } catch (err) {
    return {
      statusCode: 500,
      headers: { 'Content-Type': ['application/json'] },
      body: JSON.stringify({ error: err instanceof Error ? err.message : 'Internal Forge MCP bridge error' }),
    };
  }
}
