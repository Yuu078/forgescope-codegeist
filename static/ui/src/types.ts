export type RiskSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type RiskTier = 'HARDENED' | 'GUARDED' | 'ELEVATED' | 'CRITICAL';

export interface DriftFinding {
  id: string;
  severity: RiskSeverity;
  category: string;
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
  schemeSource: string;
  scannedAt: string;
  complianceScore: number;
  riskTier: RiskTier;
  postureLabel?: string;
  totalIssuesScanned: number;
  exposedIssuesCount: number;
  broadGrantsCount: number;
  anonymousGrantsCount: number;
  driftDelta: DriftDelta;
  findings: DriftFinding[];
  blastRadiusMatrix: BlastRadiusRow[];
}

export interface AuditLedgerEntry {
  id: string;
  timestamp: string;
  actor: string;
  actionType: string;
  summary: string;
  complianceScoreAfter: number;
  linkedIssueKeys: string[];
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

export interface McpToolSpec {
  name: string;
  rovoAction: string;
  description: string;
}

export interface McpStatusResponse {
  bridgeConfigured: boolean;
  maskedToken: string;
  tools: McpToolSpec[];
}
