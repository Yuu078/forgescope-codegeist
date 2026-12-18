import { describe, expect, it } from 'vitest';
import {
  analyzeProjectSecurity,
  buildRemediationPolicy,
  evaluateIssueExposure,
  type JiraIssueSummary,
} from '../src/engine/driftEngine';

describe('remediation & policy export', () => {
  const seededIssues: JiraIssueSummary[] = [
    {
      id: '1',
      key: 'OPS-10',
      summary: '[DRIFT-01] Anonymous Browse & Public Filter Exposure',
      status: 'To Do',
      priority: 'High',
      labels: ['forgescope-drift', 'public-exposure', 'blast-radius-high'],
      hasSecurityLevel: false,
    },
    {
      id: '2',
      key: 'OPS-11',
      summary: '[DRIFT-02] Broad jira-users Delete & Transition Escalation',
      status: 'To Do',
      priority: 'High',
      labels: ['forgescope-drift', 'unrestricted-access'],
      hasSecurityLevel: false,
    },
  ];

  it('lifts compliance score after applying guarded remediation labels', () => {
    const before = analyzeProjectSecurity({
      projectKey: 'OPS',
      projectName: 'Ops',
      schemeName: 'Team-Managed Role Model',
      schemeSource: 'team-managed-role-fallback',
      grants: [],
      roles: [],
      issues: seededIssues,
    });

    expect(before.exposedIssuesCount).toBe(2);
    expect(before.complianceScore).toBeLessThan(70);

    const remediatedIssues = seededIssues.map((iss) => ({
      ...iss,
      labels: [...iss.labels, 'forgescope-remediated', 'forgescope-guarded'],
    }));

    const after = analyzeProjectSecurity({
      projectKey: 'OPS',
      projectName: 'Ops',
      schemeName: 'Team-Managed Role Model',
      schemeSource: 'team-managed-role-fallback',
      grants: [],
      roles: [],
      issues: remediatedIssues,
    });

    expect(after.exposedIssuesCount).toBe(0);
    expect(after.complianceScore).toBe(100);
    expect(after.riskTier).toBe('HARDENED');
    expect(evaluateIssueExposure(remediatedIssues[0]).remediated).toBe(true);
  });

  it('exports valid JSON and Markdown remediation policies', () => {
    const report = analyzeProjectSecurity({
      projectKey: 'OPS',
      projectName: 'Ops',
      schemeName: 'Default Scheme',
      schemeSource: 'permission-scheme-api',
      grants: [],
      roles: [],
      issues: seededIssues,
    });

    const jsonStr = buildRemediationPolicy(report, 'json');
    const parsed = JSON.parse(jsonStr) as {
      schema: string;
      projectKey: string;
      activeFindingsCount: number;
      pendingActions: Array<{ issueKey: string }>;
    };
    expect(parsed.schema).toBe('forgescope.remediation-policy.v1');
    expect(parsed.projectKey).toBe('OPS');
    expect(parsed.activeFindingsCount).toBe(2);
    expect(parsed.pendingActions.map((a) => a.issueKey)).toEqual(['OPS-10', 'OPS-11']);

    const md = buildRemediationPolicy(report, 'markdown');
    expect(md).toContain('# ForgeScope Guard Remediation Policy — OPS');
    expect(md).toContain('OPS-10');
  });
});
