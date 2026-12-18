import api, { route } from '@forge/api';
import {
  isBroadGroupName,
  type JiraIssueSummary,
  type PermissionGrant,
  type ProjectRoleSummary,
} from '../engine/driftEngine';

export interface ProjectLiveContext {
  projectKey: string;
  projectName: string;
  defaultIssueTypeId: string;
  schemeName: string;
  schemeSource: 'permission-scheme-api' | 'team-managed-role-fallback';
  grants: PermissionGrant[];
  roles: ProjectRoleSummary[];
  issues: JiraIssueSummary[];
}

async function requestJiraJson<T>(
  pathRoute: ReturnType<typeof route>,
  init?: Parameters<ReturnType<typeof api.asApp>['requestJira']>[1],
  preferUser = false,
): Promise<{ ok: boolean; status: number; data: T | null }> {
  const tryClient = async (mode: 'app' | 'user') => {
    const client = mode === 'user' ? api.asUser() : api.asApp();
    const res = await client.requestJira(pathRoute, {
      headers: {
        Accept: 'application/json',
        ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      },
      ...init,
    });
    if (!res.ok) {
      return { ok: false, status: res.status, data: null as T | null };
    }
    if (res.status === 204) {
      return { ok: true, status: 204, data: null as T | null };
    }
    const json = (await res.json()) as T;
    return { ok: true, status: res.status, data: json };
  };

  try {
    const primary = await tryClient(preferUser ? 'user' : 'app');
    if (primary.ok || primary.status === 404) {
      return primary;
    }
    if (primary.status === 401 || primary.status === 403) {
      return await tryClient(preferUser ? 'app' : 'user');
    }
    return primary;
  } catch {
    try {
      return await tryClient(preferUser ? 'app' : 'user');
    } catch {
      return { ok: false, status: 500, data: null };
    }
  }
}

interface RawProjectResponse {
  key: string;
  name: string;
  issueTypes?: Array<{ id: string; name: string; subtask?: boolean }>;
}

interface RawPermissionSchemeResponse {
  name?: string;
  permissions?: Array<{
    permission?: string;
    holder?: {
      type?: string;
      parameter?: string;
      value?: string;
      expand?: string;
      group?: { name?: string };
      projectRole?: { name?: string };
      applicationRole?: { key?: string; name?: string };
      user?: { displayName?: string };
    };
  }>;
}

interface RawRoleDetailResponse {
  id?: number;
  name?: string;
  actors?: Array<{
    type?: string;
    displayName?: string;
    name?: string;
  }>;
}

interface RawIssueNode {
  id: string;
  key: string;
  fields?: {
    summary?: string;
    status?: { name?: string };
    priority?: { name?: string };
    labels?: string[];
    security?: { name?: string } | null;
    updated?: string;
  };
}

interface RawSearchJqlResponse {
  issues?: RawIssueNode[];
}

function mapJiraIssue(node: RawIssueNode): JiraIssueSummary {
  const fields = node.fields ?? {};
  return {
    id: node.id,
    key: node.key,
    summary: fields.summary ?? '(Untitled Issue)',
    status: fields.status?.name ?? 'Open',
    priority: fields.priority?.name ?? 'Medium',
    labels: Array.isArray(fields.labels) ? fields.labels : [],
    hasSecurityLevel: Boolean(fields.security && fields.security.name),
    securityLevelName: fields.security?.name,
    updated: fields.updated,
  };
}

function formatHolderLabel(holder?: NonNullable<RawPermissionSchemeResponse['permissions']>[number]['holder']): string {
  if (!holder) return 'Unknown Principal';
  if (holder.type === 'anyone') return 'Anyone (Public / Unauthenticated)';
  if (holder.group?.name) return holder.group.name;
  if (holder.projectRole?.name) return holder.projectRole.name;
  if (holder.applicationRole?.name || holder.applicationRole?.key) {
    return holder.applicationRole.name ?? holder.applicationRole.key ?? 'applicationRole';
  }
  if (holder.user?.displayName) return holder.user.displayName;
  if (holder.parameter) return holder.parameter;
  if (holder.value) return holder.value;
  return holder.type ?? 'Unknown';
}

export async function fetchProjectLiveContext(projectKey: string): Promise<ProjectLiveContext> {
  const projectRes = await requestJiraJson<RawProjectResponse>(route`/rest/api/3/project/${projectKey}`);
  const projectName = projectRes.data?.name ?? projectKey;
  const issueTypes = projectRes.data?.issueTypes ?? [];
  const preferredType =
    issueTypes.find((t) => !t.subtask && /task|story|bug/i.test(t.name)) ??
    issueTypes.find((t) => !t.subtask) ??
    issueTypes[0];
  const defaultIssueTypeId = preferredType?.id ?? '10001';

  // Fetch permission scheme (gracefully falls back for team-managed projects)
  let schemeName = 'Team-Managed Role Model';
  let schemeSource: 'permission-scheme-api' | 'team-managed-role-fallback' = 'team-managed-role-fallback';
  const grants: PermissionGrant[] = [];

  const schemeRes = await requestJiraJson<RawPermissionSchemeResponse>(
    route`/rest/api/3/project/${projectKey}/permissionscheme?expand=permissions`,
  );
  if (schemeRes.ok && schemeRes.data && Array.isArray(schemeRes.data.permissions)) {
    schemeSource = 'permission-scheme-api';
    schemeName = schemeRes.data.name ?? 'Project Permission Scheme';
    for (const perm of schemeRes.data.permissions) {
      if (!perm.permission) continue;
      const holderType = perm.holder?.type ?? 'unknown';
      grants.push({
        permission: perm.permission,
        holderType,
        holderParameter: perm.holder?.parameter ?? perm.holder?.value,
        holderLabel: formatHolderLabel(perm.holder),
      });
    }
  } else {
    const myPermsRes = await requestJiraJson<{ permissions?: Record<string, { havePermission?: boolean }> }>(
      route`/rest/api/3/mypermissions?projectKey=${projectKey}`,
    );
    if (myPermsRes.ok && myPermsRes.data?.permissions) {
      for (const [permKey, permObj] of Object.entries(myPermsRes.data.permissions)) {
        if (permObj?.havePermission) {
          grants.push({
            permission: permKey,
            holderType: 'projectRole',
            holderLabel: 'Project Members',
          });
        }
      }
    }
  }

  // Fetch project roles (capped at 6 roles to preserve latency budget)
  const roles: ProjectRoleSummary[] = [];
  const rolesMapRes = await requestJiraJson<Record<string, string>>(route`/rest/api/3/project/${projectKey}/role`);
  if (rolesMapRes.ok && rolesMapRes.data) {
    const roleEntries = Object.entries(rolesMapRes.data).slice(0, 6);
    for (const [roleName, roleUrl] of roleEntries) {
      const idMatch = /\/role\/(\d+)/.exec(roleUrl);
      const roleId = idMatch?.[1];
      if (!roleId) continue;
      const detail = await requestJiraJson<RawRoleDetailResponse>(
        route`/rest/api/3/project/${projectKey}/role/${roleId}`,
      );
      const actors = detail.data?.actors ?? [];
      const broadActors = actors
        .map((a) => a.displayName ?? a.name ?? '')
        .filter((name) => name && isBroadGroupName(name));
      roles.push({
        id: roleId,
        name: detail.data?.name ?? roleName,
        actorCount: actors.length,
        hasBroadGroup: broadActors.length > 0,
        broadActors,
      });
    }
  }

  // Fetch recent project issues via modern /rest/api/3/search/jql
  const jql = `project = "${projectKey}" ORDER BY updated DESC`;
  const searchRes = await requestJiraJson<RawSearchJqlResponse>(
    route`/rest/api/3/search/jql`,
    {
      method: 'POST',
      body: JSON.stringify({
        jql,
        maxResults: 30,
        fields: ['summary', 'status', 'priority', 'labels', 'security', 'issuetype', 'updated'],
      }),
    },
  );
  const issues = (searchRes.data?.issues ?? []).map(mapJiraIssue);

  return {
    projectKey,
    projectName,
    defaultIssueTypeId,
    schemeName,
    schemeSource,
    grants,
    roles,
    issues,
  };
}

export async function fetchSingleIssue(issueKey: string): Promise<JiraIssueSummary | null> {
  const res = await requestJiraJson<RawIssueNode>(
    route`/rest/api/3/issue/${issueKey}?fields=summary,status,priority,labels,security,updated`,
  );
  if (!res.ok || !res.data) return null;
  return mapJiraIssue(res.data);
}

export function buildAdfParagraphs(paragraphs: string[]) {
  return {
    type: 'doc',
    version: 1,
    content: paragraphs.map((text) => ({
      type: 'paragraph',
      content: [{ type: 'text', text }],
    })),
  };
}

export async function createJiraIssue(params: {
  projectKey: string;
  issueTypeId: string;
  summary: string;
  descriptionLines: string[];
  labels: string[];
}): Promise<{ id: string; key: string } | null> {
  const res = await requestJiraJson<{ id: string; key: string }>(
    route`/rest/api/3/issue`,
    {
      method: 'POST',
      body: JSON.stringify({
        fields: {
          project: { key: params.projectKey },
          issuetype: { id: params.issueTypeId },
          summary: params.summary,
          description: buildAdfParagraphs(params.descriptionLines),
          labels: params.labels,
        },
      }),
    },
  );
  if (!res.ok || !res.data?.key) return null;
  return res.data;
}

export async function applyIssueGuardedLabelsAndComment(
  issueKey: string,
  existingLabels: string[],
  newLabels: string[],
  commentLines: string[],
): Promise<boolean> {
  const merged = Array.from(new Set([...existingLabels, ...newLabels]));
  const putRes = await requestJiraJson<unknown>(
    route`/rest/api/3/issue/${issueKey}`,
    {
      method: 'PUT',
      body: JSON.stringify({
        fields: {
          labels: merged,
        },
      }),
    },
  );

  const commentRes = await requestJiraJson<unknown>(
    route`/rest/api/3/issue/${issueKey}/comment`,
    {
      method: 'POST',
      body: JSON.stringify({
        body: buildAdfParagraphs(commentLines),
      }),
    },
  );

  return putRes.ok || commentRes.ok;
}
