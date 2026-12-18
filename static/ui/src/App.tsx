import { useEffect, useState } from 'react';
import { invoke, router, view } from '@forge/bridge';
import type {
  AuditLedgerEntry,
  AuditReport,
  IssueExposureVerdict,
  McpStatusResponse,
  RiskSeverity,
  RiskTier,
} from './types';

function badgeClassForSeverity(sev: RiskSeverity): string {
  if (sev === 'CRITICAL') return 'badge badge-critical';
  if (sev === 'HIGH') return 'badge badge-high';
  if (sev === 'MEDIUM') return 'badge badge-medium';
  return 'badge badge-low';
}

function badgeClassForTier(tier: RiskTier, postureLabel?: string): string {
  if (postureLabel?.includes('COMPLIANT') || postureLabel?.includes('MITIGATED') || tier === 'HARDENED') {
    return 'badge badge-ok';
  }
  if (tier === 'GUARDED') return 'badge badge-medium';
  if (tier === 'ELEVATED') return 'badge badge-high';
  return 'badge badge-critical';
}

function badgeClassForScore(score: number): string {
  if (score >= 85) return 'badge badge-ok mono';
  if (score >= 40) return 'badge badge-high mono';
  return 'badge badge-critical mono';
}

function scoreColorClass(score: number): string {
  if (score >= 85) return 'text-ok';
  if (score >= 65) return 'text-accent';
  if (score >= 40) return 'text-warn';
  return 'text-danger';
}

function openJiraIssue(issueKey: string) {
  router.open(`/browse/${issueKey}`);
}

function IssuePanelView({
  initialIssueKey,
  projectKey,
}: {
  initialIssueKey: string;
  projectKey: string;
}) {
  const [verdict, setVerdict] = useState<IssueExposureVerdict | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  async function loadIssue() {
    setLoading(true);
    setError('');
    try {
      const res = await invoke<{ verdict: IssueExposureVerdict }>('getIssueExposure', {
        issueKey: initialIssueKey,
        projectKey,
      });
      setVerdict(res.verdict);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to inspect issue exposure');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadIssue();
  }, [initialIssueKey]);

  async function handleRemediate() {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const res = await invoke<{ verdict: IssueExposureVerdict }>('remediateSingleIssue', {
        issueKey: initialIssueKey,
        projectKey,
      });
      setVerdict(res.verdict);
      setNotice(`Applied guarded policy labels to ${initialIssueKey} and recorded KVS audit entry.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to apply guarded label');
    } finally {
      setBusy(false);
    }
  }

  if (loading) {
    return (
      <div className="panel-shell">
        <div className="card">Scanning live Jira issue exposure for {initialIssueKey}...</div>
      </div>
    );
  }

  return (
    <div className="panel-shell">
      {error && <div className="banner banner-error">{error}</div>}
      {notice && <div className="banner banner-ok">{notice}</div>}
      {verdict && (
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">
              ForgeScope Exposure Panel — <span className="mono">{verdict.issueKey}</span>
            </h2>
            <span className={badgeClassForSeverity(verdict.riskLevel)}>{verdict.riskLevel}</span>
          </div>

          <div className="kpi-grid" style={{ gridTemplateColumns: 'repeat(3, minmax(0, 1fr))' }}>
            <div className="kpi-card">
              <div className="kpi-label">Issue Compliance Score</div>
              <div className={`kpi-value mono ${scoreColorClass(verdict.score)}`}>{verdict.score}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Issue Security Level</div>
              <div className="kpi-value mono" style={{ fontSize: 16 }}>
                {verdict.hasSecurityLevel ? 'ASSIGNED' : 'NONE'}
              </div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Remediation State</div>
              <div className="kpi-value mono" style={{ fontSize: 16 }}>
                {verdict.remediated ? 'GUARDED' : 'UNMITIGATED'}
              </div>
            </div>
          </div>

          <div className="finding-item" style={{ marginBottom: 12 }}>
            <div className="finding-title" style={{ marginBottom: 4 }}>
              Detected Signals ({verdict.flags.length})
            </div>
            <div className="finding-detail mono">
              {verdict.flags.length > 0 ? verdict.flags.join(' | ') : 'No exposure flags detected'}
            </div>
            <div className="finding-rec">{verdict.recommendation}</div>
          </div>

          <div className="action-bar">
            {!verdict.remediated && (
              <button className="btn btn-ok" disabled={busy} onClick={() => void handleRemediate()}>
                {busy ? 'Applying Guard...' : 'Apply Guarded Label'}
              </button>
            )}
            <button className="btn" onClick={() => void loadIssue()} disabled={busy}>
              Re-scan Issue
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

function ProjectConsoleView({ projectKey }: { projectKey: string }) {
  const [report, setReport] = useState<AuditReport | null>(null);
  const [auditLog, setAuditLog] = useState<AuditLedgerEntry[]>([]);
  const [mcpStatus, setMcpStatus] = useState<McpStatusResponse | null>(null);
  const [rotatedPlaintext, setRotatedPlaintext] = useState('');
  const [rovoOutput, setRovoOutput] = useState('');
  const [activeTab, setActiveTab] = useState<'overview' | 'rovo' | 'ledger'>('overview');
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState('');
  const [error, setError] = useState('');
  const [statusBanner, setStatusBanner] = useState('');

  async function refreshAll() {
    setLoading(true);
    setError('');
    try {
      const [scanRes, mcpRes] = await Promise.all([
        invoke<{ report: AuditReport; auditLog: AuditLedgerEntry[] }>('getProjectScan', { projectKey }),
        invoke<McpStatusResponse>('getMcpStatus'),
      ]);
      setReport(scanRes.report);
      setAuditLog(scanRes.auditLog);
      setMcpStatus(mcpRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load ForgeScope project scan');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void refreshAll();
  }, [projectKey]);

  async function handleSeedDrift() {
    setBusyAction('seed');
    setError('');
    setStatusBanner('');
    try {
      const res = await invoke<{
        report: AuditReport;
        auditLog: AuditLedgerEntry[];
        createdKeys: string[];
      }>('seedDriftScenario', { projectKey });
      setReport(res.report);
      setAuditLog(res.auditLog);
      setStatusBanner(
        `Seeded ${res.createdKeys.length} live Jira drift issues (${res.createdKeys.join(', ')}). Score dropped to ${res.report.complianceScore}/100.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to seed drift scenario');
    } finally {
      setBusyAction('');
    }
  }

  async function handleExecuteRemediation() {
    setBusyAction('remediate');
    setError('');
    setStatusBanner('');
    try {
      const res = await invoke<{
        report: AuditReport;
        auditLog: AuditLedgerEntry[];
        remediatedKeys: string[];
        mitigationTicketKey: string | null;
      }>('executeGuardedRemediation', { projectKey });
      setReport(res.report);
      setAuditLog(res.auditLog);
      setStatusBanner(
        `Guarded remediation complete: labeled ${res.remediatedKeys.length} issue(s) and created Mitigation Ticket ${res.mitigationTicketKey ?? 'N/A'}. Compliance score recovered to ${res.report.complianceScore}/100.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to execute guarded remediation');
    } finally {
      setBusyAction('');
    }
  }

  async function handleLockBaseline() {
    setBusyAction('baseline');
    setError('');
    setStatusBanner('');
    try {
      const res = await invoke<{ report: AuditReport; auditLog: AuditLedgerEntry[] }>('saveBaseline', {
        projectKey,
      });
      setReport(res.report);
      setAuditLog(res.auditLog);
      setStatusBanner(
        `Locked approved permission baseline in Forge KVS for ${projectKey} (${res.report.complianceScore}/100).`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save baseline');
    } finally {
      setBusyAction('');
    }
  }

  async function handleRunRovoAction(actionName: string) {
    setBusyAction(`rovo-${actionName}`);
    setError('');
    try {
      const res = await invoke<{
        output: string;
        report?: AuditReport;
        auditLog?: AuditLedgerEntry[];
      }>('runRovoActionPreview', { projectKey, actionName, format: 'json' });
      setRovoOutput(res.output);
      if (res.report) setReport(res.report);
      if (res.auditLog) setAuditLog(res.auditLog);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to run Rovo action');
    } finally {
      setBusyAction('');
    }
  }

  async function handleRotateMcpToken() {
    setBusyAction('rotate-token');
    setError('');
    try {
      const res = await invoke<{ maskedToken: string; plaintextOnce: string }>('rotateMcpToken');
      setRotatedPlaintext(res.plaintextOnce);
      setMcpStatus((prev) => (prev ? { ...prev, maskedToken: res.maskedToken } : prev));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to rotate MCP token');
    } finally {
      setBusyAction('');
    }
  }

  if (loading && !report) {
    return (
      <div className="console-shell">
        <div className="card">Connecting to live Jira Cloud REST API v3 and Forge KVS for {projectKey}...</div>
      </div>
    );
  }

  const activeFindings = report?.findings.filter((f) => !f.remediated) ?? [];

  return (
    <div className="console-shell">
      <header className="topbar">
        <div>
          <h1 className="brand-title">ForgeScope Guard</h1>
          <div className="subtitle-row">
            <span>
              Project <strong className="mono">{report?.projectKey ?? projectKey}</strong> (
              {report?.projectName ?? projectKey})
            </span>
            <span>
              Scheme: <span className="mono">{report?.schemeName ?? 'Loading'}</span>
            </span>
            {report && (
              <span className={badgeClassForTier(report.riskTier, report.postureLabel)}>
                {report.postureLabel ?? report.riskTier}
              </span>
            )}
          </div>
        </div>

        <div className="action-bar">
          <button
            className="btn"
            disabled={Boolean(busyAction)}
            onClick={() => void refreshAll()}
          >
            Refresh Live Scan
          </button>
          <button
            className="btn"
            disabled={Boolean(busyAction)}
            onClick={() => void handleLockBaseline()}
          >
            {busyAction === 'baseline' ? 'Locking...' : 'Lock Baseline'}
          </button>
          <button
            className="btn btn-danger"
            disabled={Boolean(busyAction)}
            onClick={() => void handleSeedDrift()}
          >
            {busyAction === 'seed' ? 'Seeding 3 Issues...' : 'Seed Realistic Drift Scenario'}
          </button>
          <button
            className="btn btn-primary"
            disabled={Boolean(busyAction)}
            onClick={() => void handleExecuteRemediation()}
          >
            {busyAction === 'remediate' ? 'Remediating...' : 'Execute Guarded Remediation'}
          </button>
        </div>
      </header>

      {error && <div className="banner banner-error">{error}</div>}
      {statusBanner && <div className="banner banner-ok">{statusBanner}</div>}

      <nav className="tabs" aria-label="Console Views">
        <button
          className={`tab-btn ${activeTab === 'overview' ? 'active' : ''}`}
          onClick={() => setActiveTab('overview')}
        >
          Overview &amp; Blast-Radius
        </button>
        <button
          className={`tab-btn ${activeTab === 'rovo' ? 'active' : ''}`}
          onClick={() => setActiveTab('rovo')}
        >
          Rovo Sentinel &amp; MCP Policy Inspector
        </button>
        <button
          className={`tab-btn ${activeTab === 'ledger' ? 'active' : ''}`}
          onClick={() => setActiveTab('ledger')}
        >
          KVS Audit Ledger ({auditLog.length})
        </button>
      </nav>

      {activeTab === 'overview' && report && (
        <>
          <section className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-label">Compliance Score</div>
              <div className={`kpi-value mono ${scoreColorClass(report.complianceScore)}`}>
                {report.complianceScore} / 100
              </div>
              <div className={`kpi-note ${scoreColorClass(report.complianceScore)}`} style={{ fontWeight: 600 }}>
                {report.postureLabel ?? `Tier: ${report.riskTier}`}
              </div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Active Drift &amp; Exposure Findings</div>
              <div className="kpi-value mono">{activeFindings.length}</div>
              <div className="kpi-note">
                {report.exposedIssuesCount} unmitigated issue(s) across {report.totalIssuesScanned} scanned
              </div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Broad &amp; Anonymous Grants</div>
              <div className="kpi-value mono">
                {report.anonymousGrantsCount + report.broadGrantsCount}
              </div>
              <div className="kpi-note">
                {report.anonymousGrantsCount} anyone grant(s), {report.broadGrantsCount} broad principal(s)
              </div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">KVS Baseline Drift Delta</div>
              <div className="kpi-value mono">{report.driftDelta.driftCount}</div>
              <div className="kpi-note">
                {report.driftDelta.hasBaseline
                  ? `Compared vs baseline (${report.driftDelta.baselineSavedAt?.slice(0, 10)})`
                  : 'No baseline locked yet'}
              </div>
            </div>
          </section>

          <section className="split-grid">
            <div className="card">
              <div className="card-header">
                <h2 className="card-title">Permission Blast-Radius Matrix</h2>
                <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                  {report.schemeSource}
                </span>
              </div>
              <table className="matrix-table">
                <thead>
                  <tr>
                    <th>Principal</th>
                    <th>Browse</th>
                    <th>Write</th>
                    <th>Admin</th>
                    <th>Delete</th>
                    <th>Exposure</th>
                  </tr>
                </thead>
                <tbody>
                  {report.blastRadiusMatrix.slice(0, 10).map((row) => (
                    <tr key={`${row.holderType}-${row.principal}`}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{row.principal}</div>
                        <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                          {row.holderType}
                        </div>
                      </td>
                      <td className={row.browse ? 'cell-allow' : 'cell-scoped'}>
                        {row.browse ? 'ALLOW' : '—'}
                      </td>
                      <td className={row.write ? 'cell-allow' : 'cell-scoped'}>
                        {row.write ? 'ALLOW' : '—'}
                      </td>
                      <td className={row.admin ? 'cell-allow' : 'cell-scoped'}>
                        {row.admin ? 'ALLOW' : '—'}
                      </td>
                      <td className={row.deleteAccess ? 'cell-allow' : 'cell-scoped'}>
                        {row.deleteAccess ? 'ALLOW' : '—'}
                      </td>
                      <td>
                        <span className={badgeClassForSeverity(row.exposureLevel)}>
                          {row.exposureLevel}
                        </span>
                      </td>
                    </tr>
                  ))}
                  {report.blastRadiusMatrix.length === 0 && (
                    <tr>
                      <td colSpan={6} style={{ color: 'var(--text-muted)' }}>
                        No broad permission grants detected in current scheme.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            <div className="card">
              <div className="card-header">
                <h2 className="card-title">Active Drift &amp; Exposure Findings</h2>
                <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                  {report.findings.length} total
                </span>
              </div>
              <div className="finding-list">
                {report.findings.length === 0 && (
                  <div className="finding-item">
                    <div className="finding-title text-ok">No permission drift detected</div>
                    <div className="finding-detail">
                      Use "Seed Realistic Drift Scenario" to test real Jira issue detection and remediation.
                    </div>
                  </div>
                )}
                {report.findings.slice(0, 8).map((f) => (
                  <div key={f.id} className="finding-item">
                    <div className="finding-top">
                      <div className="finding-title">
                        {f.issueKey ? (
                          <button
                            className="link-btn"
                            onClick={() => openJiraIssue(f.issueKey as string)}
                          >
                            {f.issueKey}
                          </button>
                        ) : null}{' '}
                        {f.issueKey ? f.title.replace(`${f.issueKey}: `, '') : f.title}
                      </div>
                      <div className="action-bar" style={{ gap: 6 }}>
                        {f.isNewDrift && <span className="badge badge-critical">NEW DRIFT</span>}
                        <span
                          className={
                            f.baselineApproved
                              ? 'badge badge-medium'
                              : f.remediated
                                ? 'badge badge-ok'
                                : badgeClassForSeverity(f.severity)
                          }
                        >
                          {f.baselineApproved ? 'BASELINE APPROVED' : f.remediated ? 'REMEDIATED' : f.severity}
                        </span>
                      </div>
                    </div>
                    <div className="finding-detail">{f.detail}</div>
                    <div className="finding-rec">{f.recommendation}</div>
                  </div>
                ))}
              </div>
            </div>
          </section>
        </>
      )}

      {activeTab === 'rovo' && (
        <section className="split-grid">
          <div className="card">
            <div className="card-header">
              <h2 className="card-title">ForgeScope Rovo Sentinel Actions</h2>
              <span className="badge badge-medium">rovo:agent + rovo:mcp</span>
            </div>
            <p style={{ color: 'var(--text-muted)', marginTop: 0 }}>
              Invoke the exact backend Forge action handlers exposed to Rovo Sentinel and Atlassian MCP
              clients using live Jira Cloud project data.
            </p>
            <div className="action-bar" style={{ marginBottom: 14 }}>
              <button
                className="btn btn-primary"
                disabled={Boolean(busyAction)}
                onClick={() => void handleRunRovoAction('scan-project-permissions')}
              >
                Run Live Rovo Scan
              </button>
              <button
                className="btn"
                disabled={Boolean(busyAction)}
                onClick={() => void handleRunRovoAction('export-remediation-policy')}
              >
                Export Remediation Policy JSON
              </button>
              <button
                className="btn btn-ok"
                disabled={Boolean(busyAction)}
                onClick={() => void handleRunRovoAction('create-remediation-plan')}
              >
                Run Rovo Remediation Action
              </button>
            </div>
            <div className="pre-box">
              {rovoOutput || 'Click "Run Live Rovo Scan" to inspect live Rovo Sentinel action output.'}
            </div>
          </div>

          <div className="card">
            <div className="card-header">
              <h2 className="card-title">MCP Companion &amp; Webtrigger Bridge</h2>
              <span className="badge badge-ok">MCP READY</span>
            </div>
            <div className="finding-list" style={{ marginBottom: 14 }}>
              {(mcpStatus?.tools ?? []).map((tool) => (
                <div key={tool.name} className="finding-item">
                  <div className="finding-top">
                    <span className="mono" style={{ fontWeight: 600 }}>
                      {tool.name}
                    </span>
                    <span className="badge badge-medium mono">{tool.rovoAction}</span>
                  </div>
                  <div className="finding-detail" style={{ marginBottom: 0 }}>
                    {tool.description}
                  </div>
                </div>
              ))}
            </div>
            <div className="finding-item">
              <div className="finding-top">
                <span style={{ fontWeight: 600 }}>KVS Secret Bridge Token</span>
                <span className="mono" style={{ color: 'var(--text-muted)' }}>
                  {mcpStatus?.maskedToken ?? 'Not initialized'}
                </span>
              </div>
              <div className="action-bar" style={{ marginTop: 8 }}>
                <button
                  className="btn"
                  disabled={Boolean(busyAction)}
                  onClick={() => void handleRotateMcpToken()}
                >
                  Rotate Bridge Token
                </button>
              </div>
              {rotatedPlaintext && (
                <div className="pre-box" style={{ marginTop: 10 }}>
                  {`FORGESCOPE_MCP_TOKEN=${rotatedPlaintext}`}
                </div>
              )}
            </div>
          </div>
        </section>
      )}

      {activeTab === 'ledger' && (
        <section className="card">
          <div className="card-header">
            <h2 className="card-title">Verified Forge KVS Audit Ledger</h2>
            <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
              @forge/kvs persisted history
            </span>
          </div>
          <div className="finding-list">
            {auditLog.length === 0 && (
              <div className="finding-item">
                <div className="finding-detail" style={{ marginBottom: 0 }}>
                  No KVS audit entries recorded yet for {projectKey}. Lock a baseline or seed a drift scenario.
                </div>
              </div>
            )}
            {auditLog.map((entry) => (
              <div key={entry.id} className="finding-item">
                <div className="finding-top">
                  <div className="finding-title">
                    <span className="mono">{entry.actionType}</span> — {entry.summary}
                  </div>
                  <span className={badgeClassForScore(entry.complianceScoreAfter)}>
                    Score {entry.complianceScoreAfter}
                  </span>
                </div>
                <div className="finding-detail mono" style={{ marginBottom: entry.linkedIssueKeys.length ? 6 : 0 }}>
                  {entry.timestamp} | Actor: {entry.actor}
                </div>
                {entry.linkedIssueKeys.length > 0 && (
                  <div className="action-bar">
                    {entry.linkedIssueKeys.map((k) => (
                      <button key={k} className="link-btn" onClick={() => openJiraIssue(k)}>
                        {k}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

export default function App() {
  const [moduleKey, setModuleKey] = useState<string>('');
  const [projectKey, setProjectKey] = useState<string>('OPS');
  const [issueKey, setIssueKey] = useState<string>('');
  const [ready, setReady] = useState(false);

  useEffect(() => {
    let active = true;
    view
      .getContext()
      .then((ctx) => {
        if (!active) return;
        const ext = (ctx.extension ?? {}) as {
          project?: { key?: string };
          issue?: { key?: string };
        };
        setModuleKey(ctx.moduleKey ?? 'forgescope-project-console');
        if (ext.project?.key) setProjectKey(ext.project.key);
        if (ext.issue?.key) setIssueKey(ext.issue.key);
        setReady(true);
      })
      .catch(() => {
        if (!active) return;
        setModuleKey('forgescope-project-console');
        setReady(true);
      });
    return () => {
      active = false;
    };
  }, []);

  if (!ready) {
    return (
      <div className="console-shell">
        <div className="card">Initializing ForgeScope Guard context...</div>
      </div>
    );
  }

  if (moduleKey === 'forgescope-issue-sentinel' && issueKey) {
    return <IssuePanelView initialIssueKey={issueKey} projectKey={projectKey} />;
  }

  return <ProjectConsoleView projectKey={projectKey} />;
}
