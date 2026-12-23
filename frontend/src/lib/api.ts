import type {
  ApplicationCredentials,
  AuditEvent,
  AuthzDiscoveryItem,
  AuthzDiscoveryRun,
  DiscoverySyncRun,
  Endpoint,
  EntityKind,
  IdentityModeInfo,
  IdentityProviderRecord,
  MetricPoint,
  MetricsSummary,
  PrimaryApplication,
  ProvisioningRule,
  RecordItem,
  ScopeInstanceItem,
  ScopeTypeItem,
  SecurityPolicyData,
  SetupStatus,
  SimulatorInput,
  SimulatorResult,
  SyncHistoryItem,
} from './types'
import { auth } from './auth'

const base = auth.live ? (import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000/api/v1') : '/api'

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${base}${path}`, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(auth.token ? { Authorization: `Bearer ${auth.token}` } : {}),
      ...init?.headers,
    },
  })
  if (response.status === 401 && auth.live) {
    sessionStorage.removeItem('nexyom-access-token')
    location.reload()
    throw new Error('Session expired')
  }
  if (!response.ok) {
    const error = await response.json().catch(() => ({ message: 'Request failed' })) as { message?: string; detail?: string | Array<{ msg: string }> }
    throw new Error(typeof error.detail === 'string' ? error.detail : Array.isArray(error.detail) ? error.detail.map(item => item.msg).join('; ') : error.message || 'Request failed')
  }
  return response.json() as Promise<T>
}

const json = (value: unknown) => JSON.stringify(value)

export const api = {
  // Single-Application Configuration & 13-Step Setup Workflow
  getApplication: () => request<PrimaryApplication>('/application'),
  saveApplication: (payload: Record<string, unknown>) => request<PrimaryApplication>('/application', { method: 'PUT', body: json(payload) }),
  validateApplication: () => request<{ success: boolean; message: string; statusCode: number | null; status: string; validatedAt: string }>('/application/validate', { method: 'POST' }),
  getApplicationCredentials: () => request<ApplicationCredentials>('/application/credentials'),
  saveApplicationCredentials: (payload: Record<string, unknown>) => request<ApplicationCredentials>('/application/credentials', { method: 'PUT', body: json(payload) }),
  testApplicationVault: () => request<{ success: boolean; message: string; availableKeys: string[] }>('/application/vault/test', { method: 'POST' }),
  rotateApplicationAccessKey: () => request<{ accessKey: string; prefix: string; createdAt: string }>('/application/access-key/rotate', { method: 'POST' }),
  revokeApplicationAccessKey: () => request<{ revoked: boolean }>('/application/access-key', { method: 'DELETE' }),
  getSetupStatus: () => request<SetupStatus>('/setup/status'),
  getEnforcement: () => request<{ mode: 'Disabled'|'Shadow'|'Enforced'; appId: string; appName: string; apisixEnabled: boolean; apisixUrl: string; readiness: { ready: boolean; checks: { id: string; label: string; passed: boolean }[]; summary: Record<string, number> } }>('/enforcement'),
  setEnforcement: (mode: 'Disabled'|'Shadow'|'Enforced', confirm = false) => request<{ mode: string; previousMode: string }>('/enforcement', { method: 'PUT', body: json({ mode, confirm }) }),

  // Identity & Authentication (RBAC=local | on-premises)
  identityMode: () => request<IdentityModeInfo>('/identity/mode'),
  listIdentityProviders: () => request<IdentityProviderRecord[]>('/identity/providers'),
  createIdentityProvider: (payload: Record<string, unknown>) => request<IdentityProviderRecord>('/identity/providers', { method: 'POST', body: json(payload) }),
  updateIdentityProvider: (id: string, payload: Record<string, unknown>) => request<IdentityProviderRecord>(`/identity/providers/${encodeURIComponent(id)}`, { method: 'PATCH', body: json(payload) }),
  deleteIdentityProvider: (id: string) => request<{ success: boolean }>(`/identity/providers/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  testIdentityProvider: (id: string) => request<{ success: boolean; message: string; testedAt?: string }>(`/identity/providers/${encodeURIComponent(id)}/test`, { method: 'POST' }),
  listLdapProviderGroups: (id: string) => request<{ dn: string; name: string }[]>(`/identity/providers/${encodeURIComponent(id)}/groups`),
  getSecurityPolicies: () => request<SecurityPolicyData>('/identity/security-policies'),
  saveSecurityPolicies: (payload: Record<string, unknown>) => request<Record<string, unknown>>('/identity/security-policies', { method: 'PUT', body: json(payload) }),

  // Directory Sync
  syncDirectory: (_appId = 'primary', opts?: { source?: string; incremental?: boolean; reconcileDeleted?: boolean }) =>
    request<{ status: string; source?: string; groups?: number; users?: number; disabled?: number; imported: number }>('/directory/sync', { method: 'POST', body: json(opts || { source: 'auto', incremental: false, reconcileDeleted: true }) }),
  syncRoles: () => request<{ status: string; created: number; skipped: number; total: number }>('/directory/sync-roles', { method: 'POST' }),
  directorySyncHistory: () => request<SyncHistoryItem[]>('/directory/sync-history'),
  availableKeycloakGroups: (_appId = 'primary') => request<{ id: string; name: string; selected: boolean }[]>('/directory/available-groups'),
  importKeycloakGroups: (_appId: string, groupIds: string[], roleId?: string) => request<{ status: string; groups: number; users: number }>('/directory/import-groups', { method: 'POST', body: json({ groupIds, roleId: roleId || null }) }),

  // Hybrid Resource Discovery & Optional APISIX
  apisixConfig: () => request<{ enabled: boolean; baseUrl: string; hasApiKey: boolean; verifyTls: boolean; lastTestedAt?: string | null; lastTestStatus?: string | null; lastTestMessage?: string | null; optional: boolean }>('/discovery/apisix/config'),
  saveApisixConfig: (payload: { enabled: boolean; baseUrl: string; apiKey?: string; verifyTls: boolean }) => request<Record<string, unknown>>('/discovery/apisix/config', { method: 'PUT', body: json(payload) }),
  testApisix: () => request<{ success: boolean; message: string; routeCount?: number }>('/discovery/apisix/test', { method: 'POST' }),
  syncApisix: () => request<Record<string, unknown>>('/discovery/apisix/sync', { method: 'POST' }),
  bulkImportEndpoints: (payload: { endpoints: { method: string; path: string; operation?: string; serviceName?: string }[]; source?: string }) => request<Record<string, unknown>>('/discovery/bulk-import', { method: 'POST', body: json(payload) }),
  discoveryHistory: () => request<DiscoverySyncRun[]>('/discovery/history'),
  reconcileEndpoints: (action: 'prune_deprecated' | 'restore_deprecated', endpointIds: string[] = []) => request<{ action: string; affected: number }>('/discovery/reconcile', { method: 'POST', body: json({ action, endpointIds }) }),

  // Authorization Discovery (Keycloak & Connectors)
  authzDiscoveryRuns: () => request<AuthzDiscoveryRun[]>('/authorization-discovery/runs'),
  authzDiscoveryRunDetail: (runId: string) => request<{ run: AuthzDiscoveryRun; items: AuthzDiscoveryItem[] }>(`/authorization-discovery/runs/${encodeURIComponent(runId)}`),
  scanKeycloakAuthz: (clientId?: string) => request<AuthzDiscoveryRun>('/authorization-discovery/keycloak/scan', { method: 'POST', body: json({ clientId: clientId || null }) }),
  stageAuthzBundle: (connectorName: string, bundle: Record<string, unknown>) => request<AuthzDiscoveryRun>('/authorization-discovery/connector/stage', { method: 'POST', body: json({ connectorName, bundle }) }),
  updateAuthzItemReview: (itemId: string, reviewAction: 'Approve' | 'Skip' | 'Pending') => request<{ id: string; reviewAction: string }>(`/authorization-discovery/items/${encodeURIComponent(itemId)}`, { method: 'PATCH', body: json({ reviewAction }) }),
  applyAuthzRun: (runId: string, overwriteConflicts = false) => request<{ runId: string; imported: number; skipped: number; blockedUnsupported: number }>(`/authorization-discovery/runs/${encodeURIComponent(runId)}/apply`, { method: 'POST', body: json({ overwriteConflicts }) }),

  // Dynamic RBAC, Scope Hierarchy & Scoped Assignments
  listScopeTypes: () => request<ScopeTypeItem[]>('/scope-types'),
  createScopeType: (payload: Record<string, unknown>) => request<{ id: string; name: string }>('/scope-types', { method: 'POST', body: json(payload) }),
  deleteScopeType: (id: string) => request<{ success: boolean }>(`/scope-types/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  listScopeInstances: (scopeId: string) => request<ScopeInstanceItem[]>(`/scopes/${encodeURIComponent(scopeId)}/instances`),
  listAllScopeInstances: () => request<ScopeInstanceItem[]>('/scope-instances'),
  createScopeInstance: (scopeId: string, payload: Record<string, unknown>) => request<{ id: string; value: string }>(`/scopes/${encodeURIComponent(scopeId)}/instances`, { method: 'POST', body: json(payload) }),
  deleteScopeInstance: (id: string) => request<{ success: boolean }>(`/scope-instances/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  listProvisioningRules: () => request<ProvisioningRule[]>('/identity/provisioning-rules'),
  createProvisioningRule: (payload: Record<string, unknown>) => request<ProvisioningRule>('/identity/provisioning-rules', { method: 'POST', body: json(payload) }),
  updateProvisioningRule: (id: string, payload: Record<string, unknown>) => request<ProvisioningRule>(`/identity/provisioning-rules/${encodeURIComponent(id)}`, { method: 'PATCH', body: json(payload) }),
  deleteProvisioningRule: (id: string) => request<{ success: boolean }>(`/identity/provisioning-rules/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  revokeUserAccess: (userId: string, reason = 'Revoked by administrator') => request<{ revoked: boolean; status: string }>(`/users/${encodeURIComponent(userId)}/revoke-access`, { method: 'POST', body: json({ reason }) }),
  restoreUserAccess: (userId: string) => request<{ restored: boolean; status: string }>(`/users/${encodeURIComponent(userId)}/restore-access`, { method: 'POST' }),
  resourceScopeActions: () => request<{ scopes: { id: string; name: string; inheritPermissions: boolean }[]; resourceActions: { resourceActionId: string; resourceId: string; resource: string; actionId: string; action: string; allowedScopeIds: string[] }[] }>('/resource-scope-actions'),
  saveResourceScopeActions: (resourceActionId: string, scopeIds: string[]) => request<{ updated: boolean }>('/resource-scope-actions', { method: 'PUT', body: json({ resourceActionId, scopeIds }) }),
  listAssignments: () => request<{ userAssignments: Array<Record<string, string | boolean | null>>; groupAssignments: Array<Record<string, string | boolean | null>> }>('/assignments'),
  assignUserRole: (payload: { userId: string; roleId: string; scopeInstanceId?: string | null }) => request<{ id: string; assigned: boolean }>('/assignments/users', { method: 'POST', body: json(payload) }),
  assignGroupRole: (payload: { groupId: string; roleId: string; scopeInstanceId?: string | null }) => request<{ id: string; mapped: boolean }>('/assignments/groups', { method: 'POST', body: json(payload) }),
  deleteAssignment: (kind: string, id: string) => request<{ success: boolean }>(`/assignments/${encodeURIComponent(kind)}/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  listGroupMemberships: () => request<{ id: string; userId: string; userName: string; groupId: string; groupName: string; createdAt?: string }[]>('/group-memberships'),
  addGroupMember: (userId: string, groupId: string) => request<{ id: string; added: boolean }>('/group-memberships', { method: 'POST', body: json({ userId, groupId }) }),
  removeGroupMember: (membershipId: string) => request<{ success: boolean }>(`/group-memberships/${encodeURIComponent(membershipId)}`, { method: 'DELETE' }),

  // Catalog CRUD (single-app default)
  list: (kind: EntityKind, appId?: string) => request<RecordItem[]>(`/records/${kind}${appId && appId !== 'global' ? `?appId=${encodeURIComponent(appId)}` : ''}`),
  create: (kind: EntityKind, item: Partial<RecordItem>) => request<RecordItem>(`/records/${kind}`, { method: 'POST', body: json(item) }),
  update: (kind: EntityKind, id: string, item: Partial<RecordItem>, appId?: string) => request<RecordItem>(`/records/${kind}/${id}${auth.live && appId && appId !== 'global' ? `?appId=${encodeURIComponent(appId)}` : ''}`, { method: 'PATCH', body: json(item) }),
  remove: (kind: EntityKind, id: string, appId?: string) => request<{ success: boolean }>(`/records/${kind}/${id}${auth.live && appId && appId !== 'global' ? `?appId=${encodeURIComponent(appId)}` : ''}`, { method: 'DELETE' }),
  checkApplicationConnection: (appId: string) => request<{ success: boolean; message: string; statusCode: number | null }>(`/records/applications/${encodeURIComponent(appId)}/connection-check`, { method: 'POST' }),

  // Endpoints
  endpoints: (appId = 'primary') => request<Endpoint[]>(`/endpoints?appId=${encodeURIComponent(appId)}`),
  createEndpoint: (endpoint: Partial<Endpoint> & { appId?: string }) => request<Endpoint>('/endpoints', { method: 'POST', body: json({ appId: 'primary', ...endpoint }) }),
  updateEndpoint: (id: string, endpoint: Partial<Endpoint>, appId = 'primary') => request<Endpoint>(`/endpoints/${id}?appId=${encodeURIComponent(appId)}`, { method: 'PATCH', body: json(endpoint) }),
  bulkMapEndpoints: (input: { appId: string; ids: string[]; resource: string; action: string }) => request<{ mapped: number; ids: string[]; resource: string; action: string }>('/endpoints/bulk-map', { method: 'POST', body: json(input) }),
  bulkMapEndpointsMulti: (input: { appId: string; mappings: { id: string; resource: string; action: string }[] }) => request<{ mapped: number; ids: string[] }>('/endpoints/bulk-map-multi', { method: 'POST', body: json(input) }),
  importOpenAPI: (appId: string, document: object) => request<{ imported: number }>('/endpoints/import', { method: 'POST', body: json({ appId: appId || 'primary', document }) }),

  // Operations, Audit, Metrics, Simulation & Settings
  audit: (params?: string | { search?: string; result?: string; category?: string; from_date?: string; to_date?: string }) => {
    if (typeof params === 'string' || !params) {
      return request<AuditEvent[]>(`/audit?appId=primary`)
    }
    const qs = new URLSearchParams({ appId: 'primary' })
    Object.entries(params).forEach(([k, v]) => { if (v) qs.set(k, v) })
    return request<AuditEvent[]>(`/audit?${qs.toString()}`)
  },
  metrics: (_appId = 'primary') => request<MetricPoint[]>('/metrics?appId=primary'),
  metricsSummary: () => request<MetricsSummary>('/metrics/summary'),
  syncHistory: () => request<SyncHistoryItem[]>('/sync-history'),
  simulate: (input: SimulatorInput & { appId?: string }) => request<SimulatorResult>('/simulate', { method: 'POST', body: json(auth.live ? { appId: input.appId || 'primary', principal: input.principal, resource: input.resource, action: input.action, scope: input.scope, context: input.context ? JSON.parse(input.context) : {} } : input) }),
  simulateEndpoint: (input: { principal: string; method: string; path: string; scope: string; context: string }) => request<SimulatorResult>('/simulate/endpoint', { method: 'POST', body: json({ appId: 'primary', principal: input.principal, method: input.method, path: input.path, scope: input.scope, context: input.context ? JSON.parse(input.context) : {} }) }),
  settings: () => request<Record<string, unknown>>('/settings'),
  saveSettings: (settings: object) => request<Record<string, unknown>>('/settings', { method: 'PUT', body: json(settings) }),
  resetPlatform: () => request<{ applicationsRemoved: number; tenantDatabasesRemoved: number }>('/platform/reset', { method: 'POST', body: json({ confirmation: 'FORMAT ALL DATA' }) }),
}
