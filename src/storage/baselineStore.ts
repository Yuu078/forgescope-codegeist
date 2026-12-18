import { kvs } from '@forge/kvs';
import crypto from 'node:crypto';
import type { BaselineSnapshot } from '../engine/driftEngine';

export interface AuditLedgerEntry {
  id: string;
  timestamp: string;
  actor: string;
  actionType: 'BASELINE_LOCKED' | 'DRIFT_SCENARIO_SEEDED' | 'GUARDED_REMEDIATION' | 'ISSUE_GUARDED' | 'ROVO_REMEDIATION';
  summary: string;
  complianceScoreAfter: number;
  linkedIssueKeys: string[];
}

const MAX_AUDIT_ENTRIES = 25;
const MCP_SECRET_KEY = 'mcp-bridge-token';

function baselineKey(projectKey: string): string {
  return `baseline:${projectKey.toUpperCase()}`;
}

function auditKey(projectKey: string): string {
  return `audit:${projectKey.toUpperCase()}`;
}

export async function getStoredBaseline(projectKey: string): Promise<BaselineSnapshot | null> {
  const val = await kvs.get<BaselineSnapshot>(baselineKey(projectKey));
  return val ?? null;
}

export async function saveStoredBaseline(snapshot: BaselineSnapshot): Promise<BaselineSnapshot> {
  await kvs.set(baselineKey(snapshot.projectKey), snapshot);
  return snapshot;
}

export async function getAuditLedger(projectKey: string): Promise<AuditLedgerEntry[]> {
  const entries = await kvs.get<AuditLedgerEntry[]>(auditKey(projectKey));
  return Array.isArray(entries) ? entries : [];
}

export async function appendAuditLedger(
  projectKey: string,
  entry: Omit<AuditLedgerEntry, 'id' | 'timestamp'>,
): Promise<AuditLedgerEntry[]> {
  const existing = await getAuditLedger(projectKey);
  const fullEntry: AuditLedgerEntry = {
    id: `aud-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
    timestamp: new Date().toISOString(),
    ...entry,
  };
  const next = [fullEntry, ...existing].slice(0, MAX_AUDIT_ENTRIES);
  await kvs.set(auditKey(projectKey), next);
  return next;
}

export async function getOrCreateMcpToken(): Promise<string> {
  const existing = await kvs.getSecret<string>(MCP_SECRET_KEY);
  if (typeof existing === 'string' && existing.length >= 24) {
    return existing;
  }
  const generated = `fsg_${crypto.randomBytes(24).toString('hex')}`;
  await kvs.setSecret(MCP_SECRET_KEY, generated);
  return generated;
}

export async function rotateMcpToken(): Promise<string> {
  const generated = `fsg_${crypto.randomBytes(24).toString('hex')}`;
  await kvs.setSecret(MCP_SECRET_KEY, generated);
  return generated;
}

export function maskSecret(token: string): string {
  if (token.length <= 10) return '**********';
  return `${token.slice(0, 8)}...${token.slice(-4)}`;
}
