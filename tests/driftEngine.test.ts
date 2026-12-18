import { describe, expect, it } from 'vitest';
import {
  analyzeProjectSecurity,
  classifyRiskTier,
  evaluateIssueExposure,
  formatGrantSignature,
  type BaselineSnapshot,
  type JiraIssueSummary,
  type PermissionGrant,
  type ProjectRoleSummary,
} from '../src/engine/driftEngine';

describe('driftEngine', () => {
  const cleanIssues: JiraIssueSummary[] = [
    {
      id: '101',
      key: 'OPS-1',
      summary: 'Configure production alert routing',
      status: 'In Progress',
      priority: 'Medium',
      labels: ['ops', 'monitoring'],
      hasSecurityLevel: true,
      securityLevelName: 'Internal Security',
    },
  ];

  const cleanGrants: PermissionGrant[] = [
    {
      permission: 'BROWSE_PROJECTS',
      holderType: 'projectRole',
      holderParameter: '10002',
      holderLabel: 'Developers',
    },
  ];

  it('returns HARDENED score when no anonymous, broad, or exposure issues exist', () => {
    const report = analyzeProjectSecurity({
      projectKey: 'OPS',
      projectName: 'Operations Security',
      schemeName: 'Restricted Ops Scheme',
      schemeSource: 'permission-scheme-api',
      grants: cleanGrants,
      roles: [],
      issues: cleanIssues,
    });

    expect(report.complianceScore).toBe(100);
    expect(report.riskTier).toBe('HARDENED');
    expect(report.anonymousGrantsCount).toBe(0);
    expect(report.broadGrantsCount).toBe(0);
    expect(report.findings).toHaveLength(0);
  });

  it('flags anyone/anonymous grants as CRITICAL and builds blast-radius matrix', () => {
    const grants: PermissionGrant[] = [
      ...cleanGrants,
      {
        permission: 'BROWSE_PROJECTS',
        holderType: 'anyone',
        holderLabel: 'Anyone (Public / Unauthenticated)',
      },
      {
        permission: 'DELETE_ISSUES',
        holderType: 'applicationRole',
        holderParameter: 'jira-software',
        holderLabel: 'jira-users',
      },
    ];

    const report = analyzeProjectSecurity({
      projectKey: 'SEC',
      projectName: 'Security Core',
      schemeName: 'Default Software Scheme',
      schemeSource: 'permission-scheme-api',
      grants,
      roles: [],
      issues: cleanIssues,
    });

    expect(report.anonymousGrantsCount).toBe(1);
    expect(report.broadGrantsCount).toBe(1);
    expect(report.complianceScore).toBeLessThan(65);
    expect(report.findings.some((f) => f.category === 'ANONYMOUS_GRANT' && f.severity === 'CRITICAL')).toBe(true);
    expect(report.findings.some((f) => f.category === 'BROAD_PRINCIPAL' && f.severity === 'HIGH')).toBe(true);

    const anonRow = report.blastRadiusMatrix.find((r) => r.holderType === 'anyone');
    expect(anonRow).toBeDefined();
    expect(anonRow?.browse).toBe(true);
    expect(anonRow?.exposureLevel).toBe('CRITICAL');
  });

  it('detects project role expansion with broad groups', () => {
    const roles: ProjectRoleSummary[] = [
      {
        id: '10002',
        name: 'Administrators',
        actorCount: 4,
        hasBroadGroup: true,
        broadActors: ['jira-users'],
      },
    ];

    const report = analyzeProjectSecurity({
      projectKey: 'OPS',
      projectName: 'Operations',
      schemeName: 'Team-Managed Role Model',
      schemeSource: 'team-managed-role-fallback',
      grants: [],
      roles,
      issues: [],
    });

    expect(report.broadGrantsCount).toBe(1);
    expect(report.findings[0]?.category).toBe('ROLE_EXPANSION');
    expect(report.findings[0]?.severity).toBe('HIGH');
  });

  it('computes baseline drift delta when new grants or exposed issues appear', () => {
    const baseline: BaselineSnapshot = {
      projectKey: 'OPS',
      savedAt: '2026-12-18T00:00:00.000Z',
      savedBy: 'admin-1',
      schemeName: 'Restricted Ops Scheme',
      grantsSignature: [formatGrantSignature(cleanGrants[0])],
      exposedIssueKeys: [],
      complianceScore: 100,
    };

    const driftedGrants: PermissionGrant[] = [
      ...cleanGrants,
      {
        permission: 'ADMINISTER_PROJECTS',
        holderType: 'group',
        holderParameter: 'external-partners',
        holderLabel: 'external-partners',
      },
    ];

    const driftedIssue: JiraIssueSummary = {
      id: '102',
      key: 'OPS-9',
      summary: '[DRIFT-01] Anonymous Browse & Public Filter Exposure',
      status: 'To Do',
      priority: 'Highest',
      labels: ['forgescope-drift', 'public-exposure'],
      hasSecurityLevel: false,
    };

    const report = analyzeProjectSecurity({
      projectKey: 'OPS',
      projectName: 'Operations',
      schemeName: 'Restricted Ops Scheme',
      schemeSource: 'permission-scheme-api',
      grants: driftedGrants,
      roles: [],
      issues: [...cleanIssues, driftedIssue],
      baseline,
    });

    expect(report.driftDelta.hasBaseline).toBe(true);
    expect(report.driftDelta.addedGrants).toHaveLength(1);
    expect(report.driftDelta.newlyExposedIssues).toEqual(['OPS-9']);
    expect(report.driftDelta.driftCount).toBe(2);
    expect(report.findings.some((f) => f.category === 'BASELINE_DRIFT')).toBe(true);
  });

  it('evaluates single issue exposure accurately', () => {
    const criticalVerdict = evaluateIssueExposure({
      id: '201',
      key: 'OPS-11',
      summary: '[DRIFT-01] Anonymous Browse Exposure',
      status: 'Open',
      priority: 'High',
      labels: ['forgescope-drift', 'public-exposure'],
      hasSecurityLevel: false,
    });

    expect(criticalVerdict.riskLevel).toBe('CRITICAL');
    expect(criticalVerdict.remediated).toBe(false);
    expect(criticalVerdict.flags).toContain('Missing:issue-security-level');
    expect(classifyRiskTier(criticalVerdict.score)).toBe('CRITICAL');
  });

  it('produces 96 -> 34 -> 92 score swing across baseline lock, 3 drift issues, and remediation', () => {
    const simplifiedGrants: PermissionGrant[] = [
      'CREATE_ISSUES',
      'DELETE_OWN_COMMENTS',
      'EDIT_ISSUES',
      'SET_ISSUE_SECURITY',
      'TRANSITION_ISSUES',
    ].map((permission) => ({
      permission,
      holderType: 'applicationRole',
      holderParameter: 'jira-software',
      holderLabel: 'applicationRole',
    }));

    const historicalRemediated: JiraIssueSummary = {
      id: '99',
      key: 'FSG-1',
      summary: '[DRIFT-01] Old remediated issue',
      status: 'To Do',
      priority: 'High',
      labels: ['forgescope-drift', 'public-exposure', 'forgescope-remediated'],
      hasSecurityLevel: false,
    };

    const lockedBaseline: BaselineSnapshot = {
      projectKey: 'FSG',
      savedAt: '2026-12-18T12:00:00.000Z',
      savedBy: 'admin-1',
      schemeName: 'FSG: Simplified Permission Scheme',
      grantsSignature: simplifiedGrants.map(formatGrantSignature).sort(),
      exposedIssueKeys: [],
      archivedRemediatedIssueKeys: ['FSG-1'],
      complianceScore: 96,
    };

    // 1. Locked baseline -> 96 / 100 (COMPLIANT · BASELINE LOCKED)
    const afterLock = analyzeProjectSecurity({
      projectKey: 'FSG',
      projectName: 'FSG',
      schemeName: 'FSG: Simplified Permission Scheme',
      schemeSource: 'permission-scheme-api',
      grants: simplifiedGrants,
      roles: [],
      issues: [historicalRemediated],
      baseline: lockedBaseline,
    });
    expect(afterLock.complianceScore).toBe(96);
    expect(afterLock.postureLabel).toBe('COMPLIANT · BASELINE LOCKED');
    expect(afterLock.riskTier).toBe('HARDENED');

    // 2. Seed 3 realistic drift issues -> 34 / 100 (CRITICAL DRIFT)
    const seeded3: JiraIssueSummary[] = [
      {
        id: '201',
        key: 'FSG-17',
        summary: '[DRIFT-01] Anonymous Browse & Public Filter Exposure on Project Backlog',
        status: 'To Do',
        priority: 'High',
        labels: ['forgescope-drift', 'public-exposure', 'blast-radius-high'],
        hasSecurityLevel: false,
      },
      {
        id: '202',
        key: 'FSG-18',
        summary: '[DRIFT-02] Broad jira-users Delete & Transition Escalation in Active Scheme',
        status: 'To Do',
        priority: 'High',
        labels: ['forgescope-drift', 'blast-radius-high', 'unrestricted-access'],
        hasSecurityLevel: false,
      },
      {
        id: '203',
        key: 'FSG-19',
        summary: '[DRIFT-03] External Partner Group Access Without Issue Security Level',
        status: 'To Do',
        priority: 'High',
        labels: ['forgescope-drift', 'external-access'],
        hasSecurityLevel: false,
      },
    ];

    const afterSeed = analyzeProjectSecurity({
      projectKey: 'FSG',
      projectName: 'FSG',
      schemeName: 'FSG: Simplified Permission Scheme',
      schemeSource: 'permission-scheme-api',
      grants: simplifiedGrants,
      roles: [],
      issues: [historicalRemediated, ...seeded3],
      baseline: lockedBaseline,
    });
    expect(afterSeed.complianceScore).toBe(34);
    expect(afterSeed.postureLabel).toBe('CRITICAL DRIFT');
    expect(afterSeed.riskTier).toBe('CRITICAL');
    expect(afterSeed.findings.filter((f) => f.isNewDrift)).toHaveLength(3);

    // 3. Remediate the 3 drift issues -> 92 / 100 (GUARDED & MITIGATED)
    const remediated3 = seeded3.map((i) => ({
      ...i,
      labels: [...i.labels, 'forgescope-remediated', 'forgescope-guarded'],
    }));
    const afterRemediate = analyzeProjectSecurity({
      projectKey: 'FSG',
      projectName: 'FSG',
      schemeName: 'FSG: Simplified Permission Scheme',
      schemeSource: 'permission-scheme-api',
      grants: simplifiedGrants,
      roles: [],
      issues: [historicalRemediated, ...remediated3],
      baseline: lockedBaseline,
    });
    expect(afterRemediate.complianceScore).toBe(92);
    expect(afterRemediate.postureLabel).toBe('GUARDED & MITIGATED');
    expect(afterRemediate.riskTier).toBe('HARDENED');
  });
});
