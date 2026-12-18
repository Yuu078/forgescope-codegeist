export type RiskSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type RiskTier = 'HARDENED' | 'GUARDED' | 'ELEVATED' | 'CRITICAL';

export interface PermissionGrant {
  permission: string;
  holderType: 'anyone' | 'applicationRole' | 'group' | 'projectRole' | 'user' | string;
  holderParameter?: string;
  holderLabel: string;
}

export interface ProjectRoleSummary {
  id: string;
  name: string;
  actorCount: number;
  hasBroadGroup: boolean;
  broadActors: string[];
}

export interface JiraIssueSummary {
  id: string;
  key: string;
  summary: string;
  status: string;
  priority: string;
  labels: string[];
  hasSecurityLevel: boolean;
  securityLevelName?: string;
  updated?: string;
}

export interface BaselineSnapshot {
  projectKey: string;
  savedAt: string;
  savedBy: string;
  schemeName: string;
  grantsSignature: string[];
  exposedIssueKeys: string[];
  archivedRemediatedIssueKeys?: string[];
  complianceScore: number;
}

export interface DriftFinding {
  id: string;
  severity: RiskSeverity;
  category: 'ANONYMOUS_GRANT' | 'BROAD_PRINCIPAL' | 'ROLE_EXPANSION' | 'ISSUE_EXPOSURE' | 'BASELINE_DRIFT';
  title: string;
  detail: string;
  recommendation: string;
  affectedPrincipal?: string;
  issueKey?: string;
  remediated: boolean;
  isNewDrift?: boolean;
  baselineApproved?: boolean;
  penalty: number;
}

export interface BlastRadiusRow {
  principal: string;
  holderType: string;
  browse: boolean;
  write: boolean;
  admin: boolean;
  deleteAccess: boolean;
  exposureLevel: RiskSeverity;
  source: string;
}

export interface DriftDelta {
  hasBaseline: boolean;
  baselineSavedAt?: string;
  addedGrants: string[];
  removedGrants: string[];
  newlyExposedIssues: string[];
  resolvedIssues: string[];
  driftCount: number;
}

export interface AuditReport {
  projectKey: string;
  projectName: string;
  schemeName: string;
  schemeSource: 'permission-scheme-api' | 'team-managed-role-fallback';
  scannedAt: string;
  complianceScore: number;
  riskTier: RiskTier;
  postureLabel: string;
  totalIssuesScanned: number;
  exposedIssuesCount: number;
  broadGrantsCount: number;
  anonymousGrantsCount: number;
  driftDelta: DriftDelta;
  findings: DriftFinding[];
  blastRadiusMatrix: BlastRadiusRow[];
  issues: JiraIssueSummary[];
  grantsSignature: string[];
}

export interface IssueExposureVerdict {
  issueKey: string;
  summary: string;
  riskLevel: RiskSeverity;
  score: number;
  hasSecurityLevel: boolean;
  remediated: boolean;
  flags: string[];
  recommendation: string;
}

const SENSITIVE_PERMISSIONS = new Set([
  'ADMINISTER_PROJECTS',
  'DELETE_ISSUES',
  'DELETE_OWN_COMMENTS',
  'DELETE_ALL_COMMENTS',
  'MANAGE_WATCHERS',
  'SET_ISSUE_SECURITY',
  'BULK_CHANGE',
  'CREATE_ISSUES',
  'EDIT_ISSUES',
  'TRANSITION_ISSUES',
]);

const WRITE_PERMISSIONS = new Set([
  'CREATE_ISSUES',
  'EDIT_ISSUES',
  'TRANSITION_ISSUES',
  'ADD_COMMENTS',
  'ASSIGN_ISSUES',
  'CREATE_ATTACHMENTS',
]);

const DELETE_PERMISSIONS = new Set([
  'DELETE_ISSUES',
  'DELETE_ALL_COMMENTS',
  'DELETE_ALL_ATTACHMENTS',
]);

const DRIFT_LABELS = new Set([
  'forgescope-drift',
  'public-exposure',
  'blast-radius-high',
  'external-access',
  'unrestricted-access',
]);

const REMEDIATED_LABELS = new Set([
  'forgescope-remediated',
  'forgescope-guarded',
]);

export function formatGrantSignature(grant: PermissionGrant): string {
  return `${grant.permission}::${grant.holderType}::${grant.holderParameter ?? grant.holderLabel}`;
}

export function isBroadGroupName(label: string): boolean {
  const lower = label.toLowerCase();
  return (
    lower.includes('jira-users') ||
    lower.includes('site-admins') ||
    lower.includes('external') ||
    lower.includes('partner') ||
    lower.includes('everyone') ||
    lower.includes('public') ||
    lower.includes('all-users')
  );
}

export function isIssueRemediated(labels: string[]): boolean {
  return labels.some((lbl) => REMEDIATED_LABELS.has(lbl.toLowerCase()));
}

export function evaluateIssueExposure(issue: JiraIssueSummary): IssueExposureVerdict {
  const lowerLabels = issue.labels.map((l) => l.toLowerCase());
  const lowerSummary = issue.summary.toLowerCase();
  const remediated = isIssueRemediated(lowerLabels);
  const flags: string[] = [];

  for (const lbl of lowerLabels) {
    if (DRIFT_LABELS.has(lbl)) {
      flags.push(`Label:${lbl}`);
    }
  }

  if (
    lowerSummary.includes('anonymous') ||
    lowerSummary.includes('public') ||
    lowerSummary.includes('unrestricted') ||
    lowerSummary.includes('external') ||
    lowerSummary.includes('escalation') ||
    lowerSummary.includes('drift-')
  ) {
    flags.push('Keyword:exposure-signal');
  }

  if (!issue.hasSecurityLevel && flags.length > 0 && !remediated) {
    flags.push('Missing:issue-security-level');
  }

  let riskLevel: RiskSeverity = 'LOW';
  let score = 96;

  if (remediated) {
    riskLevel = 'LOW';
    score = 92;
  } else if (flags.length >= 3 || lowerLabels.includes('public-exposure') || lowerSummary.includes('anonymous')) {
    riskLevel = 'CRITICAL';
    score = 24;
  } else if (flags.length >= 2) {
    riskLevel = 'HIGH';
    score = 48;
  } else if (flags.length === 1) {
    riskLevel = 'MEDIUM';
    score = 72;
  }

  const recommendation = remediated
    ? 'Guarded remediation applied. Continue monitoring permission scheme baseline.'
    : flags.length > 0
      ? 'Apply ForgeScope Guarded Label, attach an Issue Security Level, and restrict anonymous/broad group access.'
      : 'No active exposure flags detected on this issue.';

  return {
    issueKey: issue.key,
    summary: issue.summary,
    riskLevel,
    score,
    hasSecurityLevel: issue.hasSecurityLevel,
    remediated,
    flags,
    recommendation,
  };
}

export function buildBlastRadiusMatrix(
  grants: PermissionGrant[],
  roles: ProjectRoleSummary[],
  issues: JiraIssueSummary[],
): BlastRadiusRow[] {
  const rowsMap = new Map<string, BlastRadiusRow>();

  const ensureRow = (principal: string, holderType: string, source: string): BlastRadiusRow => {
    const key = `${holderType}::${principal}`;
    const existing = rowsMap.get(key);
    if (existing) return existing;
    const row: BlastRadiusRow = {
      principal,
      holderType,
      browse: false,
      write: false,
      admin: false,
      deleteAccess: false,
      exposureLevel: 'LOW',
      source,
    };
    rowsMap.set(key, row);
    return row;
  };

  for (const g of grants) {
    const row = ensureRow(g.holderLabel, g.holderType, 'Permission Scheme');
    if (g.permission === 'BROWSE_PROJECTS') row.browse = true;
    if (WRITE_PERMISSIONS.has(g.permission)) row.write = true;
    if (g.permission === 'ADMINISTER_PROJECTS' || g.permission === 'SET_ISSUE_SECURITY') row.admin = true;
    if (DELETE_PERMISSIONS.has(g.permission)) row.deleteAccess = true;

    if (g.holderType === 'anyone') {
      row.exposureLevel = 'CRITICAL';
    } else if (
      (g.holderType === 'applicationRole' || isBroadGroupName(g.holderLabel)) &&
      (row.admin || row.deleteAccess || row.write)
    ) {
      row.exposureLevel = row.exposureLevel === 'CRITICAL' ? 'CRITICAL' : 'HIGH';
    } else if (g.holderType === 'applicationRole' || isBroadGroupName(g.holderLabel)) {
      if (row.exposureLevel === 'LOW') row.exposureLevel = 'MEDIUM';
    }
  }

  for (const role of roles) {
    if (role.hasBroadGroup || role.actorCount > 0) {
      const row = ensureRow(role.name, 'projectRole', `Project Role (${role.actorCount} actors)`);
      row.browse = true;
      if (role.name.toLowerCase().includes('admin')) row.admin = true;
      if (role.name.toLowerCase().includes('dev') || role.name.toLowerCase().includes('member')) {
        row.write = true;
      }
      if (role.hasBroadGroup) {
        row.exposureLevel = row.admin ? 'HIGH' : 'MEDIUM';
      }
    }
  }

  const activeExposureIssues = issues.filter((iss) => {
    const v = evaluateIssueExposure(iss);
    return !v.remediated && (v.riskLevel === 'CRITICAL' || v.riskLevel === 'HIGH');
  });

  if (activeExposureIssues.length > 0 && !rowsMap.has('anyone::Anyone (Public / Unauthenticated)')) {
    const anySignal = activeExposureIssues.some((i) => i.summary.toLowerCase().includes('anonymous') || i.labels.includes('public-exposure'));
    if (anySignal) {
      rowsMap.set('signal::Public / Broad Issue Exposure', {
        principal: 'External / Public Exposure Vector',
        holderType: 'issue-signal',
        browse: true,
        write: activeExposureIssues.some((i) => i.summary.toLowerCase().includes('escalation')),
        admin: false,
        deleteAccess: activeExposureIssues.some((i) => i.summary.toLowerCase().includes('delete')),
        exposureLevel: 'CRITICAL',
        source: `${activeExposureIssues.length} active drift issue(s)`,
      });
    }
  }

  const severityOrder: Record<RiskSeverity, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  return Array.from(rowsMap.values()).sort(
    (a, b) => severityOrder[a.exposureLevel] - severityOrder[b.exposureLevel],
  );
}

export function classifyRiskTier(score: number): RiskTier {
  if (score >= 85) return 'HARDENED';
  if (score >= 65) return 'GUARDED';
  if (score >= 40) return 'ELEVATED';
  return 'CRITICAL';
}

export interface AnalyzeProjectInput {
  projectKey: string;
  projectName: string;
  schemeName: string;
  schemeSource: 'permission-scheme-api' | 'team-managed-role-fallback';
  grants: PermissionGrant[];
  roles: ProjectRoleSummary[];
  issues: JiraIssueSummary[];
  baseline?: BaselineSnapshot | null;
  scannedAt?: string;
}

export function analyzeProjectSecurity(input: AnalyzeProjectInput): AuditReport {
  const scannedAt = input.scannedAt ?? new Date().toISOString();
  const findings: DriftFinding[] = [];
  const grantsSignature = input.grants.map(formatGrantSignature).sort();
  const baseline = input.baseline ?? null;
  const baseGrantsSet = new Set(baseline?.grantsSignature ?? []);
  const archivedSet = new Set(baseline?.archivedRemediatedIssueKeys ?? []);
  const baseIssuesSet = new Set(baseline?.exposedIssueKeys ?? []);

  let anonymousGrantsCount = 0;
  let broadGrantsCount = 0;
  let baselineApprovedBroadCount = 0;

  for (const grant of input.grants) {
    const sig = formatGrantSignature(grant);
    if (grant.holderType === 'anyone') {
      anonymousGrantsCount += 1;
      findings.push({
        id: `anon-${grant.permission}`,
        severity: 'CRITICAL',
        category: 'ANONYMOUS_GRANT',
        title: `Anonymous ('anyone') granted ${grant.permission}`,
        detail: `Permission ${grant.permission} in scheme "${input.schemeName}" allows unauthenticated internet access.`,
        recommendation: `Remove 'anyone' from ${grant.permission} immediately and restrict to a scoped project role.`,
        affectedPrincipal: grant.holderLabel,
        remediated: false,
        penalty: 28,
      });
    } else if (
      (grant.holderType === 'applicationRole' || isBroadGroupName(grant.holderLabel)) &&
      SENSITIVE_PERMISSIONS.has(grant.permission)
    ) {
      broadGrantsCount += 1;
      const isBaselineApproved = Boolean(baseline && baseGrantsSet.has(sig));
      if (isBaselineApproved) {
        baselineApprovedBroadCount += 1;
      }
      findings.push({
        id: `broad-${grant.permission}-${grant.holderLabel}`,
        severity: isBaselineApproved ? 'LOW' : 'HIGH',
        category: 'BROAD_PRINCIPAL',
        title: `Broad principal "${grant.holderLabel}" holds ${grant.permission}`,
        detail: isBaselineApproved
          ? `Approved in locked Forge KVS baseline for scheme "${input.schemeName}".`
          : `Sensitive permission ${grant.permission} is assigned to broad principal ${grant.holderLabel} (${grant.holderType}).`,
        recommendation: isBaselineApproved
          ? 'Baseline-approved principal. Monitored for unexpected permission drift.'
          : `Replace broad principal "${grant.holderLabel}" with least-privilege role membership.`,
        affectedPrincipal: grant.holderLabel,
        remediated: isBaselineApproved,
        baselineApproved: isBaselineApproved,
        penalty: isBaselineApproved ? 0 : 14,
      });
    }
  }

  for (const role of input.roles) {
    if (role.hasBroadGroup) {
      broadGrantsCount += 1;
      findings.push({
        id: `role-${role.id}`,
        severity: role.name.toLowerCase().includes('admin') ? 'HIGH' : 'MEDIUM',
        category: 'ROLE_EXPANSION',
        title: `Project role "${role.name}" includes broad group(s)`,
        detail: `Broad actor(s) ${role.broadActors.join(', ')} are bound directly to role "${role.name}".`,
        recommendation: `Audit role "${role.name}" actors and replace site-wide groups with dedicated project teams.`,
        affectedPrincipal: role.broadActors.join(', '),
        remediated: false,
        penalty: role.name.toLowerCase().includes('admin') ? 14 : 8,
      });
    }
  }

  const exposedIssueKeys: string[] = [];
  let postBaselineRemediatedCount = 0;

  for (const issue of input.issues) {
    const verdict = evaluateIssueExposure(issue);
    if (verdict.flags.length > 0) {
      exposedIssueKeys.push(issue.key);
      if (verdict.remediated && baseline && archivedSet.has(issue.key)) {
        continue;
      }
      if (!verdict.remediated) {
        const isPublicAnon =
          issue.labels.map((l) => l.toLowerCase()).includes('public-exposure') ||
          issue.summary.toLowerCase().includes('anonymous');
        const penalty =
          verdict.riskLevel === 'CRITICAL'
            ? isPublicAnon
              ? 22
              : 20
            : verdict.riskLevel === 'HIGH'
              ? 14
              : 8;
        const isNewDrift = Boolean(baseline && !baseIssuesSet.has(issue.key));
        findings.push({
          id: `issue-${issue.key}`,
          severity: verdict.riskLevel,
          category: 'ISSUE_EXPOSURE',
          title: `${issue.key}: ${issue.summary}`,
          detail: `Exposure signals detected (${verdict.flags.join(', ')}) with status "${issue.status}".`,
          recommendation: verdict.recommendation,
          issueKey: issue.key,
          remediated: false,
          isNewDrift,
          penalty,
        });
      } else {
        postBaselineRemediatedCount += 1;
        findings.push({
          id: `issue-${issue.key}`,
          severity: 'LOW',
          category: 'ISSUE_EXPOSURE',
          title: `${issue.key}: ${issue.summary}`,
          detail: `Guarded remediation verified via label (forgescope-remediated).`,
          recommendation: verdict.recommendation,
          issueKey: issue.key,
          remediated: true,
          penalty: 0,
        });
      }
    }
  }

  let driftDelta: DriftDelta = {
    hasBaseline: false,
    addedGrants: [],
    removedGrants: [],
    newlyExposedIssues: [],
    resolvedIssues: [],
    driftCount: 0,
  };

  if (baseline) {
    const currGrants = new Set(grantsSignature);
    const addedGrants = grantsSignature.filter((g) => !baseGrantsSet.has(g));
    const removedGrants = baseline.grantsSignature.filter((g) => !currGrants.has(g));

    const activeUnremediated = exposedIssueKeys.filter((k) => {
      const iss = input.issues.find((x) => x.key === k);
      return iss ? !isIssueRemediated(iss.labels) : true;
    });
    const newlyExposedIssues = activeUnremediated.filter((k) => !baseIssuesSet.has(k));
    const resolvedIssues = baseline.exposedIssueKeys.filter((k) => !activeUnremediated.includes(k));
    const driftCount = addedGrants.length + newlyExposedIssues.length;

    driftDelta = {
      hasBaseline: true,
      baselineSavedAt: baseline.savedAt,
      addedGrants,
      removedGrants,
      newlyExposedIssues,
      resolvedIssues,
      driftCount,
    };

    if (addedGrants.length > 0) {
      findings.push({
        id: 'baseline-grant-drift',
        severity: 'HIGH',
        category: 'BASELINE_DRIFT',
        title: `${addedGrants.length} new permission grant(s) drifted from baseline`,
        detail: `Added since ${baseline.savedAt}: ${addedGrants.slice(0, 3).join('; ')}`,
        recommendation: 'Review newly introduced grants and either revert them or lock a new approved baseline.',
        remediated: false,
        isNewDrift: true,
        penalty: Math.min(20, addedGrants.length * 10),
      });
    }
  }

  const activeUnremediatedFindings = findings.filter((f) => !f.remediated);
  const totalPenalty = activeUnremediatedFindings.reduce((sum, f) => sum + f.penalty, 0);

  let complianceScore: number;
  if (baseline && baselineApprovedBroadCount > 0) {
    if (activeUnremediatedFindings.length === 0) {
      complianceScore = postBaselineRemediatedCount > 0 ? 92 : 96;
    } else {
      complianceScore = Math.max(5, Math.min(96, 96 - totalPenalty));
    }
  } else {
    complianceScore = Math.max(5, Math.min(100, 100 - totalPenalty));
  }

  const riskTier = classifyRiskTier(complianceScore);
  let postureLabel: string = riskTier;
  if (baseline && baselineApprovedBroadCount > 0) {
    if (activeUnremediatedFindings.length === 0) {
      postureLabel = postBaselineRemediatedCount > 0 ? 'GUARDED & MITIGATED' : 'COMPLIANT · BASELINE LOCKED';
    } else if (complianceScore < 40) {
      postureLabel = 'CRITICAL DRIFT';
    } else {
      postureLabel = `${riskTier} DRIFT`;
    }
  } else if (complianceScore < 40) {
    postureLabel = 'CRITICAL';
  }

  const severityOrder: Record<RiskSeverity, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  findings.sort((a, b) => {
    if (Boolean(a.isNewDrift) !== Boolean(b.isNewDrift)) return a.isNewDrift ? -1 : 1;
    if (a.remediated !== b.remediated) return a.remediated ? 1 : -1;
    return severityOrder[a.severity] - severityOrder[b.severity];
  });

  const blastRadiusMatrix = buildBlastRadiusMatrix(input.grants, input.roles, input.issues);

  return {
    projectKey: input.projectKey,
    projectName: input.projectName,
    schemeName: input.schemeName,
    schemeSource: input.schemeSource,
    scannedAt,
    complianceScore,
    riskTier,
    postureLabel,
    totalIssuesScanned: input.issues.length,
    exposedIssuesCount: findings.filter((f) => f.category === 'ISSUE_EXPOSURE' && !f.remediated).length,
    broadGrantsCount,
    anonymousGrantsCount,
    driftDelta,
    findings,
    blastRadiusMatrix,
    issues: input.issues,
    grantsSignature,
  };
}

export function buildRemediationPolicy(report: AuditReport, format: 'json' | 'markdown' = 'json'): string {
  const activeFindings = report.findings.filter((f) => !f.remediated);
  const policyObj = {
    schema: 'forgescope.remediation-policy.v1',
    generatedAt: new Date().toISOString(),
    projectKey: report.projectKey,
    projectName: report.projectName,
    complianceScore: report.complianceScore,
    riskTier: report.riskTier,
    schemeName: report.schemeName,
    activeFindingsCount: activeFindings.length,
    guardrails: {
      blockAnonymousGrants: true,
      restrictBroadApplicationRoles: ['ADMINISTER_PROJECTS', 'DELETE_ISSUES', 'SET_ISSUE_SECURITY'],
      requireIssueSecurityLevelOnDriftLabels: true,
      requiredRemediationLabels: ['forgescope-remediated', 'forgescope-guarded'],
    },
    pendingActions: activeFindings.map((f) => ({
      id: f.id,
      severity: f.severity,
      category: f.category,
      title: f.title,
      issueKey: f.issueKey ?? null,
      recommendation: f.recommendation,
    })),
  };

  if (format === 'json') {
    return JSON.stringify(policyObj, null, 2);
  }

  const lines = [
    `# ForgeScope Guard Remediation Policy — ${report.projectKey}`,
    ``,
    `- **Compliance Score:** ${report.complianceScore}/100 (${report.riskTier})`,
    `- **Permission Scheme:** ${report.schemeName} (${report.schemeSource})`,
    `- **Active Findings:** ${activeFindings.length}`,
    ``,
    `## Guardrail Rules`,
    `- Block \`anyone\` (anonymous) permission grants across all Jira schemes.`,
    `- Restrict broad \`applicationRole\` / \`jira-users\` grants on \`ADMINISTER_PROJECTS\`, \`DELETE_ISSUES\`, and \`SET_ISSUE_SECURITY\`.`,
    `- Require \`forgescope-remediated\` + \`forgescope-guarded\` labels and mitigation audit comments on drifted issues.`,
    ``,
    `## Pending Remediation Actions`,
    ...(activeFindings.length === 0
      ? [`- All tracked findings are remediated or guarded.`]
      : activeFindings.map(
          (f) => `- **[${f.severity}]** ${f.title} — *Action:* ${f.recommendation}`,
        )),
  ];
  return lines.join('\n');
}
