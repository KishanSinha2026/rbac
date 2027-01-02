import type {
  ApplicationCredentials,
  ApplicationAuthentication,
  ApplicationAuthorization,
  IntegrationValidation,
  IntegrationKit,
  AuditEvent,
  AuthzDiscoveryItem,
  AuthzDiscoveryRun,
  DiscoverySyncRun,
  Endpoint,
  EntityKind,
  IdentityModeInfo,
  IdentityProviderRecord,
  LifecycleWebhookRecord,
  MetricPoint,
  MetricsSummary,
  PrimaryApplication,
  ProvisioningRule,
  RecordItem,
  RevokedTokenRecord,
  RolePolicyLinkRecord,
  RoleDetailData,
  UserDetailData,
  GroupDetailData,
  EffectivePermissionRow,
  ScopeInstanceItem,
  ScopeTypeItem,
  SecurityPolicyData,
  ServiceAccountRecord,
  SetupStatus,
  SimulatorInput,
  SimulatorResult,
  SyncHistoryItem,
} from './types'
import { auth } from './auth'
import { useUI } from '../app/store'

const base = auth.live ? (import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000/api/v1') : '/api'

async function request<T>(path: string, init?: RequestInit, explicitAppId?: string): Promise<T> {
  const rawAppId = explicitAppId !== undefined ? explicitAppId : useUI.getState().appId
  const activeAppId = rawAppId && rawAppId !== 'global' ? rawAppId : ''
  const response = await fetch(`${base}${path}`, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(activeAppId ? { 'X-Nexyom-App-Id': activeAppId } : {}),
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
const currentAppId = (explicit?: string) => {
  const candidate = explicit && explicit !== 'global' && explicit !== 'primary' ? explicit : useUI.getState().appId
  return candidate && candidate !== 'global' ? candidate : (explicit && explicit !== 'global' ? explicit : '')
}
const scopedPath = (path: string, appId?: string) => {
  const resolved = currentAppId(appId)
  return resolved ? `/apps/${encodeURIComponent(resolved)}${path}` : path
}

export const api = {
  // Multi-Application Control Plane
  listApplications: () => request<Array<{
    id: string; name: string; slug: string; description: string; type: string; status: string
    isPrimary: boolean; enforcementMode: 'Disabled'|'Shadow'|'Enforced'
    authConfigured: boolean; authorizationConfigured: boolean; linkedIdentityProviderCount: number
    database: { name: string | null; status: string; migrationRevision: string | null; isolated: boolean }
    counts: Record<string, number>
    onboardingState: { currentStep: number; completedSteps: number[]; skippedSteps: number[] }
    lastValidatedAt?: string | null; lastValidationStatus?: string | null; lastValidationMessage?: string | null
  }>>('/applications'),
  createApplication: (payload: Record<string, unknown>) => request<{
    id: string; name: string; slug: string; status: string; database: { name: string | null; status: string; isolated: boolean }
  }>('/applications', { method: 'POST', body: json(payload) }),
  deactivateApplication: (id: string) => request<Record<string, unknown>>(`/applications/${encodeURIComponent(id)}/deactivate`, { method: 'POST' }),
  activateApplication: (id: string) => request<Record<string, unknown>>(`/applications/${encodeURIComponent(id)}/activate`, { method: 'POST' }),
  migrateApplication: (id: string) => request<Record<string, unknown>>(`/applications/${encodeURIComponent(id)}/migrate`, { method: 'POST' }),
  migrateAllApplications: () => request<{ results: Array<Record<string, unknown>> }>('/applications/migrate-all', { method: 'POST' }),
  getOnboarding: (appId: string) => request<{
    applicationId: string; applicationName: string; currentStep: number; completedSteps: number[]; skippedSteps: number[]
    enforcementMode: string; readyToEnforce: boolean
    checks: { id: string; label: string; passed: boolean }[]
    steps: { step: number; key: string; title: string; description: string; complete: boolean; skipped: boolean; detail: string }[]
  }>(`/applications/${encodeURIComponent(appId)}/onboarding`),
  saveOnboarding: (appId: string, payload: { currentStep: number; completedSteps: number[]; skippedSteps: number[]; notes?: string }) =>
    request<Record<string, unknown>>(`/applications/${encodeURIComponent(appId)}/onboarding`, { method: 'PUT', body: json(payload) }),

  // Single-Application Configuration & 13-Step Setup Workflow
  getApplication: () => request<PrimaryApplication>('/application'),
  authenticationProviders: () => request<{ id: string; name: string; protocol: string; issuerUrl: string }[]>('/application/authentication/providers'),
  getApplicationAuthentication: () => request<ApplicationAuthentication>('/application/authentication'),
  saveApplicationAuthentication: (payload: Record<string, unknown>) => request<ApplicationAuthentication>('/application/authentication', { method: 'PUT', body: json(payload) }),
  getApplicationAuthorization: () => request<ApplicationAuthorization>('/application/authorization'),
  saveApplicationAuthorization: (payload: Record<string, unknown>) => request<ApplicationAuthorization>('/application/authorization', { method: 'PUT', body: json(payload) }),
  getIntegrationKit: () => request<IntegrationKit>('/application/integration-kit'),
  generateIntegrationKit: () => request<IntegrationKit>('/application/integration-kit/generate', { method: 'POST' }),
  downloadIntegrationKitZip: async (mode: 'all'|'gateway'|'direct' = 'all', includeUi = false) => {
    const activeAppId = useUI.getState().appId
    const response = await fetch(`${base}/application/integration-kit/download?mode=${encodeURIComponent(mode)}&ui=${includeUi ? 'true' : 'false'}`, {
      headers: {
        ...(activeAppId && activeAppId !== 'global' ? { 'X-Nexyom-App-Id': activeAppId } : {}),
        ...(auth.token ? { Authorization: `Bearer ${auth.token}` } : {}),
      },
    })
    if (response.status === 401 && auth.live) {
      sessionStorage.removeItem('nexyom-access-token')
      location.reload()
      throw new Error('Session expired')
    }
    if (!response.ok) {
      throw new Error(`Download failed (HTTP ${response.status})`)
    }
    const disposition = response.headers.get('content-disposition') || ''
    const match = disposition.match(/filename="?([^";]+)"?/i)
    return { blob: await response.blob(), filename: match?.[1] || `nexyom-rbac-${mode}-${includeUi ? 'with-ui' : 'backend-only'}.zip` }
  },
  getIntegrationValidation: () => request<IntegrationValidation>('/application/validation'),
  runIntegrationValidation: (id: string) => request<{ status: string; reason: string }>('/application/validation/run/' + encodeURIComponent(id), { method: 'POST' }),
  probeApplicationRuntime: (payload: { checkId: 'authorized'|'unauthorized'|'cross_scope'|'revocation'; bearerToken: string; path: string; deniedPath?: string }) => request<{ status: string; reason: string }>('/application/validation/runtime', { method: 'POST', body: json(payload) }),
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
  syncDirectory: (appId?: string, opts?: { source?: string; scope?: 'all' | 'users' | 'groups'; incremental?: boolean; reconcileDeleted?: boolean; allowEmptyReconcile?: boolean }) =>
    request<{ status: string; source?: string; scope?: string; groups?: number; users?: number; disabled?: number; imported: number }>(scopedPath('/directory/sync', appId), { method: 'POST', body: json(opts || { source: 'auto', scope: 'all', incremental: false, reconcileDeleted: true }) }),
  syncRoles: (appId?: string) => request<{ status: string; created: number; skipped: number; total: number }>(scopedPath('/directory/sync-roles', appId), { method: 'POST' }),
  directorySyncHistory: (appId?: string) => request<SyncHistoryItem[]>(scopedPath('/directory/sync-history', appId)),
  availableKeycloakGroups: (appId?: string) => request<{ id: string; name: string; selected: boolean }[]>(scopedPath('/directory/available-groups', appId)),
  importKeycloakGroups: (appId: string, groupIds: string[], roleId?: string) => request<{ status: string; groups: number; users: number }>(scopedPath('/directory/import-groups', appId), { method: 'POST', body: json({ groupIds, roleId: roleId || null }) }),
  importCsvDirectory: (payload: { csvText: string; dryRun?: boolean; reconcileDeleted?: boolean; defaultRoleId?: string | null }, appId?: string) =>
    request<{ dryRun?: boolean; status?: string; validRows?: number; errorCount?: number; errors?: { line: number; message: string }[]; usersToCreate?: number; usersToUpdate?: number; groupsToCreate?: string[]; createdUsers?: number; updatedUsers?: number; createdGroups?: number; disabled?: number }>(scopedPath('/directory/import-csv', appId), { method: 'POST', body: json(payload) }),
  csvTemplateUrl: '/api/v1/directory/csv-template',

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
  listScopeTypes: (appId?: string) => request<ScopeTypeItem[]>('/scope-types', undefined, appId),
  createScopeType: (payload: Record<string, unknown>, appId?: string) => request<{ id: string; name: string }>('/scope-types', { method: 'POST', body: json(payload) }, appId),
  deleteScopeType: (id: string, appId?: string) => request<{ success: boolean }>(`/scope-types/${encodeURIComponent(id)}`, { method: 'DELETE' }, appId),
  listScopeInstances: (scopeId: string, appId?: string) => request<ScopeInstanceItem[]>(`/scopes/${encodeURIComponent(scopeId)}/instances`, undefined, appId),
  listAllScopeInstances: (appId?: string) => request<ScopeInstanceItem[]>('/scope-instances', undefined, appId),
  createScopeInstance: (scopeId: string, payload: Record<string, unknown>, appId?: string) => request<{ id: string; value: string }>(`/scopes/${encodeURIComponent(scopeId)}/instances`, { method: 'POST', body: json(payload) }, appId),
  deleteScopeInstance: (id: string, appId?: string) => request<{ success: boolean }>(`/scope-instances/${encodeURIComponent(id)}`, { method: 'DELETE' }, appId),
  listScopePolicies: (scopeId: string, appId?: string) => request<Array<{ id: string; name: string; description: string; effect: string; type?: string; isSystem?: boolean; priority: number; status: string; scopeInstanceLabel: string; resourceName: string; actionName: string; roleName?: string|null; groupName?: string|null; subjectId?: string|null }>>(`/scopes/${encodeURIComponent(scopeId)}/policies`, undefined, appId),
  createScopePolicy: (scopeId: string, payload: Record<string, unknown>, appId?: string) => request<{ id: string; name: string; effect: string }>(`/scopes/${encodeURIComponent(scopeId)}/policies`, { method: 'POST', body: json(payload) }, appId),
  deleteScopePolicy: (scopeId: string, policyId: string, appId?: string) => request<{ deleted: boolean }>(`/scopes/${encodeURIComponent(scopeId)}/policies/${encodeURIComponent(policyId)}`, { method: 'DELETE' }, appId),
  listProvisioningRules: () => request<ProvisioningRule[]>('/identity/provisioning-rules'),
  createProvisioningRule: (payload: Record<string, unknown>) => request<ProvisioningRule>('/identity/provisioning-rules', { method: 'POST', body: json(payload) }),
  updateProvisioningRule: (id: string, payload: Record<string, unknown>) => request<ProvisioningRule>(`/identity/provisioning-rules/${encodeURIComponent(id)}`, { method: 'PATCH', body: json(payload) }),
  deleteProvisioningRule: (id: string) => request<{ success: boolean }>(`/identity/provisioning-rules/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  revokeUserAccess: (userId: string, reason = 'Revoked by administrator') => request<{ revoked: boolean; status: string }>(`/users/${encodeURIComponent(userId)}/revoke-access`, { method: 'POST', body: json({ reason }) }),
  restoreUserAccess: (userId: string) => request<{ restored: boolean; status: string }>(`/users/${encodeURIComponent(userId)}/restore-access`, { method: 'POST' }),
  resourceScopeActions: (appId?: string) => request<{ scopes: { id: string; name: string; inheritPermissions: boolean }[]; resourceActions: { resourceActionId: string; resourceId: string; resource: string; actionId: string; action: string; allowedScopeIds: string[] }[] }>('/resource-scope-actions', undefined, appId),
  saveResourceScopeActions: (resourceActionId: string, scopeIds: string[], appId?: string) => request<{ updated: boolean }>('/resource-scope-actions', { method: 'PUT', body: json({ resourceActionId, scopeIds }) }, appId),
  roleScopeToggles: (appId?: string) => request<{ scopes: { id: string; name: string; type: string; isSystem: boolean }[]; roles: { id: string; name: string; description: string; type: string; status: string; isSystem: boolean; permissionCount: number; enabledScopeIds: string[] }[] }>('/roles/scope-toggles', undefined, appId),
  saveRoleScopes: (roleId: string, scopeIds: string[], appId?: string) => request<{ updated: boolean; roleId: string; enabledScopeIds: string[] }>(`/roles/${encodeURIComponent(roleId)}/scopes`, { method: 'PUT', body: json({ scopeIds }) }, appId),
  toggleScopeRole: (scopeId: string, roleId: string, enabled: boolean, appId?: string) => request<{ roleId: string; scopeId: string; enabled: boolean; enabledScopeIds: string[] }>(`/scopes/${encodeURIComponent(scopeId)}/roles/${encodeURIComponent(roleId)}/toggle`, { method: 'POST', body: json({ enabled }) }, appId),
  roleSettingsMatrix: (appId?: string) => request<{
    application: { id: string; name: string }
    delegatedCatalog: { key: string; label: string; category: string; description: string }[]
    scopes: { id: string; name: string; type: string; scopeTypeId?: string | null; inheritPermissions: boolean; isSystem: boolean; level: number }[]
    roles: {
      id: string; name: string; description: string; type: string; status: string
      applicationId: string; applicationName: string
      isSystem: boolean; isDefault: boolean
      scopeAccessMode: 'global'|'scoped'|'none'|'legacy'
      effectiveScopeMode: 'global'|'scoped'|'none'
      enabledScopeIds: string[]
      allowedScopes: { id: string; name: string; level: number }[]
      assignmentSettings: Record<string, unknown>
      permissions: string[]; permissionCount: number; readCount: number; writeCount: number
      assignedUserCount: number; assignedGroupCount: number
      delegatedCapabilities: string[]
      createdAt?: string | null; updatedAt?: string | null
    }[]
  }>('/roles/settings-matrix', undefined, appId),
  roleDetail: (roleId: string, appId?: string) => request<RoleDetailData>(`/roles/${encodeURIComponent(roleId)}/detail`, undefined, appId),
  previewRoleImpact: (roleId: string, payload: { scopeAccessMode?: string; scopeIds?: string[]; permissions?: string[] }, appId?: string) =>
    request<{
      roleId: string; roleName: string
      currentScopeAccessMode: string; proposedScopeAccessMode: string
      permissionsAdded: string[]; permissionsRemoved: string[]
      scopesAdded: string[]; scopesRemoved: string[]
      affectedUserCount: number; affectedGroupCount: number; affectedScopeInstanceCount: number
      mutated: boolean
    }>(`/roles/${encodeURIComponent(roleId)}/impact-preview`, { method: 'POST', body: json(payload) }, appId),
  saveRoleSettings: (roleId: string, payload: { description?: string; status?: string; scopeAccessMode?: string; scopeIds?: string[]; permissions?: string[]; assignmentSettings?: Record<string, unknown> }, appId?: string) =>
    request<{ updated: boolean; roleId: string }>(`/roles/${encodeURIComponent(roleId)}/settings`, { method: 'PUT', body: json(payload) }, appId),
  userDetail: (userId: string, scope = '', appId?: string) => request<UserDetailData>(`/users/${encodeURIComponent(userId)}/detail${scope ? `?scope=${encodeURIComponent(scope)}` : ''}`, undefined, appId),
  groupDetail: (groupId: string, scope = '', appId?: string) => request<GroupDetailData>(`/groups/${encodeURIComponent(groupId)}/detail${scope ? `?scope=${encodeURIComponent(scope)}` : ''}`, undefined, appId),
  effectiveAccess: (principalType: 'user'|'group', principalId: string, scope = '', appId?: string) =>
    request<{ principalType: string; principalId: string; principalName: string; scope: string; permissions: EffectivePermissionRow[] }>(`/effective-access?principalType=${principalType}&principalId=${encodeURIComponent(principalId)}${scope ? `&scope=${encodeURIComponent(scope)}` : ''}`, undefined, appId),
  toggleDelegatedPolicy: (roleId: string, capability: string, enabled: boolean, appId?: string) =>
    request<{ roleId: string; capability: string; enabled: boolean; policyId: string }>(`/roles/${encodeURIComponent(roleId)}/delegated-policies`, { method: 'POST', body: json({ capability, enabled }) }, appId),
  listAssignments: (opts: { search?: string; status?: string; kind?: string; page?: number; pageSize?: number } = {}, appId?: string) => {
    const params = new URLSearchParams()
    if (opts.search) params.set('search', opts.search)
    if (opts.status) params.set('status', opts.status)
    if (opts.kind) params.set('kind', opts.kind)
    if (opts.page) params.set('page', String(opts.page))
    if (opts.pageSize) params.set('page_size', String(opts.pageSize))
    const qs = params.toString()
    return request<{
      userAssignments: Array<Record<string, string | boolean | null>>
      groupAssignments: Array<Record<string, string | boolean | null>>
      total?: number; totalUsers?: number; totalGroups?: number; page?: number; pageSize?: number
    }>(`/assignments${qs ? `?${qs}` : ''}`, undefined, appId)
  },
  assignUserRole: (payload: { userId: string; roleId: string; scopeInstanceId?: string | null; expiresAt?: string | null }, appId?: string) => request<{ id: string; assigned: boolean }>('/assignments/users', { method: 'POST', body: json(payload) }, appId),
  assignGroupRole: (payload: { groupId: string; roleId: string; scopeInstanceId?: string | null; expiresAt?: string | null }, appId?: string) => request<{ id: string; mapped: boolean }>('/assignments/groups', { method: 'POST', body: json(payload) }, appId),
  revokeAssignment: (kind: string, id: string, appId?: string) => request<{ revoked: boolean; id: string }>(`/assignments/${encodeURIComponent(kind)}/${encodeURIComponent(id)}/revoke`, { method: 'POST' }, appId),
  deleteAssignment: (kind: string, id: string, appId?: string) => request<{ success: boolean }>(`/assignments/${encodeURIComponent(kind)}/${encodeURIComponent(id)}`, { method: 'DELETE' }, appId),
  listGroupMemberships: (appId?: string) => request<{ id: string; userId: string; userName: string; groupId: string; groupName: string; createdAt?: string }[]>('/group-memberships', undefined, appId),
  addGroupMember: (userId: string, groupId: string, appId?: string) => request<{ id: string; added: boolean }>('/group-memberships', { method: 'POST', body: json({ userId, groupId }) }, appId),
  removeGroupMember: (membershipId: string, appId?: string) => request<{ success: boolean }>(`/group-memberships/${encodeURIComponent(membershipId)}`, { method: 'DELETE' }, appId),

  // Catalog CRUD (single-app default)
  list: (kind: EntityKind, appId?: string) => request<RecordItem[]>(`/records/${kind}${appId && appId !== 'global' ? `?appId=${encodeURIComponent(appId)}` : ''}`),
  listPage: async (kind: EntityKind, opts: { page?: number; pageSize?: number; search?: string; status?: string; sort?: string; appId?: string } = {}) => {
    const params = new URLSearchParams()
    if (opts.appId && opts.appId !== 'global') params.set('appId', opts.appId)
    if (opts.page) params.set('page', String(opts.page))
    if (opts.pageSize) params.set('page_size', String(opts.pageSize))
    if (opts.search) params.set('search', opts.search)
    if (opts.status) params.set('status', opts.status)
    if (opts.sort) params.set('sort', opts.sort)
    const qs = params.toString()
    const response = await fetch(`${base}/records/${kind}${qs ? `?${qs}` : ''}`, {
      headers: {
        'Content-Type': 'application/json',
        ...(auth.token ? { Authorization: `Bearer ${auth.token}` } : {}),
      },
    })
    if (response.status === 401 && auth.live) {
      sessionStorage.removeItem('nexyom-access-token')
      location.reload()
      throw new Error('Session expired')
    }
    if (!response.ok) {
      const error = await response.json().catch(() => ({ message: 'Request failed' })) as { detail?: string; message?: string }
      throw new Error(error.detail || error.message || 'Request failed')
    }
    const items = await response.json() as RecordItem[]
    const totalHeader = response.headers.get('X-Total-Count')
    return { items, total: totalHeader ? Number(totalHeader) : items.length }
  },
  create: (kind: EntityKind, item: Partial<RecordItem>) => request<RecordItem>(`/records/${kind}`, { method: 'POST', body: json(item) }),
  update: (kind: EntityKind, id: string, item: Partial<RecordItem>, appId?: string) => request<RecordItem>(`/records/${kind}/${id}${auth.live && appId && appId !== 'global' ? `?appId=${encodeURIComponent(appId)}` : ''}`, { method: 'PATCH', body: json(item) }),
  remove: (kind: EntityKind, id: string, appId?: string) => request<{ success: boolean }>(`/records/${kind}/${id}${auth.live && appId && appId !== 'global' ? `?appId=${encodeURIComponent(appId)}` : ''}`, { method: 'DELETE' }),
  checkApplicationConnection: (appId: string) => request<{ success: boolean; message: string; statusCode: number | null }>(`/records/applications/${encodeURIComponent(appId)}/connection-check`, { method: 'POST' }),

  // Endpoints (paginated fetch retrieving all pages without duplicates up to safety cap)
  endpoints: async (appId?: string): Promise<Endpoint[]> => {
    const resolved = currentAppId(appId)
    if (!auth.live) {
      return request<Endpoint[]>(`/endpoints?appId=${encodeURIComponent(resolved)}`)
    }
    const pageSize = 500
    const all: Endpoint[] = []
    const seen = new Set<string>()
    let page = 1
    while (true) {
      if (page > 200) {
        throw new Error('Endpoint list exceeded maximum supported pagination depth (100,000 endpoints); use server-side search/filter.')
      }
      const response = await fetch(`${base}/endpoints?appId=${encodeURIComponent(resolved)}&page=${page}&page_size=${pageSize}`, {
        headers: {
          'Content-Type': 'application/json',
          ...(resolved && resolved !== 'global' ? { 'X-Nexyom-App-Id': resolved } : {}),
          ...(auth.token ? { Authorization: `Bearer ${auth.token}` } : {}),
        },
      })
      if (response.status === 401 && auth.live) {
        sessionStorage.removeItem('nexyom-access-token')
        location.reload()
        throw new Error('Session expired')
      }
      if (!response.ok) {
        const error = await response.json().catch(() => ({ message: 'Request failed' })) as { message?: string; detail?: string }
        throw new Error(error.detail || error.message || 'Request failed')
      }
      const batch = await response.json() as Endpoint[]
      for (const item of batch) {
        if (!seen.has(item.id)) {
          seen.add(item.id)
          all.push(item)
        }
      }
      const totalHeader = Number(response.headers.get('X-Total-Count') || 0)
      if (batch.length < pageSize || (totalHeader > 0 && all.length >= totalHeader)) break
      page += 1
    }
    return all
  },
  createEndpoint: (endpoint: Partial<Endpoint> & { appId?: string }) => request<Endpoint>('/endpoints', { method: 'POST', body: json({ ...endpoint, appId: currentAppId(endpoint.appId) }) }),
  updateEndpoint: (id: string, endpoint: Partial<Endpoint>, appId?: string) => request<Endpoint>(`/endpoints/${id}?appId=${encodeURIComponent(currentAppId(appId))}`, { method: 'PATCH', body: json(endpoint) }),
  bulkMapEndpoints: (input: { appId: string; ids: string[]; resource: string; action: string }) => request<{ mapped: number; ids: string[]; resource: string; action: string }>('/endpoints/bulk-map', { method: 'POST', body: json(input) }),
  bulkMapEndpointsMulti: (input: { appId: string; mappings: { id: string; resource: string; action: string }[] }) => request<{ mapped: number; ids: string[] }>('/endpoints/bulk-map-multi', { method: 'POST', body: json(input) }),
  importOpenAPI: (appId: string, document: object) => request<{ imported: number }>('/endpoints/import', { method: 'POST', body: json({ appId: currentAppId(appId), document }) }),
  importOpenAPIUrl: (appId: string, url: string, verifyTls = true) => request<{ imported: number; discovered?: number; created?: number; updated?: number; url?: string }>('/endpoints/import-url', { method: 'POST', body: json({ appId: currentAppId(appId), url, verifyTls }) }),

  // Operations, Audit, Metrics, Simulation & Settings
  audit: (params?: string | { appId?: string; search?: string; result?: string; category?: string; from_date?: string; to_date?: string }) => {
    if (typeof params === 'string' || !params) {
      return request<AuditEvent[]>(`/audit?appId=${encodeURIComponent(currentAppId(typeof params === 'string' ? params : undefined))}`)
    }
    const { appId: paramAppId, ...rest } = params
    const qs = new URLSearchParams({ appId: currentAppId(paramAppId) })
    Object.entries(rest).forEach(([k, v]) => { if (v) qs.set(k, v) })
    return request<AuditEvent[]>(`/audit?${qs.toString()}`)
  },
  metrics: (appId?: string) => request<MetricPoint[]>(`/metrics?appId=${encodeURIComponent(currentAppId(appId))}`),
  metricsSummary: () => request<MetricsSummary>('/metrics/summary'),
  syncHistory: () => request<SyncHistoryItem[]>('/sync-history'),
  simulate: (input: SimulatorInput & { appId?: string }) => request<SimulatorResult>('/simulate', { method: 'POST', body: json(auth.live ? { appId: currentAppId(input.appId), principal: input.principal, resource: input.resource, action: input.action, scope: input.scope, context: input.context ? JSON.parse(input.context) : {} } : input) }),
  simulateEndpoint: (input: { appId?: string; principal: string; method: string; path: string; scope: string; context: string }) => request<SimulatorResult>('/simulate/endpoint', { method: 'POST', body: json({ appId: currentAppId(input.appId), principal: input.principal, method: input.method, path: input.path, scope: input.scope, context: input.context ? JSON.parse(input.context) : {} }) }),
  settings: () => request<Record<string, unknown>>('/settings'),
  saveSettings: (settings: object) => request<Record<string, unknown>>('/settings', { method: 'PUT', body: json(settings) }),
  brokerIdentityProvider: (id: string) =>
    request<{ brokered: boolean; action: string; alias: string; protocol: string; callbackUrl: string }>(`/identity/providers/${encodeURIComponent(id)}/broker`, { method: 'POST' }),

  // Enterprise Governance (Service Accounts, Token Exchange, Role-Policy M2M, Webhooks)
  listServiceAccounts: () => request<ServiceAccountRecord[]>('/service-accounts'),
  createServiceAccount: (payload: Record<string, unknown>) => request<ServiceAccountRecord>('/service-accounts', { method: 'POST', body: json(payload) }),
  rotateServiceAccountSecret: (id: string) => request<{ clientId: string; clientSecret: string; secretPrefix: string }>(`/service-accounts/${encodeURIComponent(id)}/rotate-secret`, { method: 'POST' }),
  deleteServiceAccount: (id: string) => request<{ deleted: boolean }>(`/service-accounts/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  exchangeToken: (payload: { subjectToken?: string; audience: string; scope: string; ttlSeconds: number }) =>
    request<{ access_token: string; token_type: string; expires_in: number; scope: string; audience: string; jti: string }>('/oauth/token-exchange', { method: 'POST', body: json({ grantType: 'urn:ietf:params:oauth:grant-type:token-exchange', ...payload }) }),
  introspectToken: (token: string, audience?: string) =>
    request<Record<string, unknown>>('/oauth/introspect', { method: 'POST', body: json({ token, audience: audience || null }) }),
  revokeToken: (jti: string, subject = '', reason = 'Revoked by administrator') =>
    request<{ revoked: boolean; jti: string }>('/oauth/revoke', { method: 'POST', body: json({ jti, subject, reason }) }),
  listRevokedTokens: () => request<RevokedTokenRecord[]>('/oauth/revoked'),
  listRolePolicies: (roleId: string) => request<RolePolicyLinkRecord[]>(`/roles/${encodeURIComponent(roleId)}/policies`),
  attachRolePolicy: (roleId: string, policyId: string) => request<{ attached: boolean }>(`/roles/${encodeURIComponent(roleId)}/policies`, { method: 'POST', body: json({ policyId }) }),
  detachRolePolicy: (roleId: string, policyId: string) => request<{ detached: boolean }>(`/roles/${encodeURIComponent(roleId)}/policies/${encodeURIComponent(policyId)}`, { method: 'DELETE' }),
  listWebhooks: () => request<LifecycleWebhookRecord[]>('/lifecycle/webhooks'),
  createWebhook: (payload: { name: string; url: string; events: string[]; signingSecret: string; enabled: boolean }) =>
    request<LifecycleWebhookRecord>('/lifecycle/webhooks', { method: 'POST', body: json(payload) }),
  testWebhook: (id: string) => request<{ success: boolean; message: string; webhook: LifecycleWebhookRecord }>(`/lifecycle/webhooks/${encodeURIComponent(id)}/test`, { method: 'POST' }),
  deleteWebhook: (id: string) => request<{ deleted: boolean }>(`/lifecycle/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  auditPage: async (params: { appId?: string; page?: number; pageSize?: number; search?: string; result?: string; category?: string; from_date?: string; to_date?: string }) => {
    const qs = new URLSearchParams()
    qs.set('appId', params.appId || useUI.getState().appId || 'primary')
    if (params.page) qs.set('page', String(params.page))
    if (params.pageSize) qs.set('page_size', String(params.pageSize))
    if (params.search) qs.set('search', params.search)
    if (params.result) qs.set('result', params.result)
    if (params.category) qs.set('category', params.category)
    if (params.from_date) qs.set('from_date', params.from_date)
    if (params.to_date) qs.set('to_date', params.to_date)
    const response = await fetch(`${base}/audit?${qs.toString()}`, {
      headers: {
        'Content-Type': 'application/json',
        ...(auth.token ? { Authorization: `Bearer ${auth.token}` } : {}),
      },
    })
    if (response.status === 401 && auth.live) {
      sessionStorage.removeItem('nexyom-access-token')
      location.reload()
      throw new Error('Session expired')
    }
    if (!response.ok) {
      throw new Error('Failed to load audit events')
    }
    const items = await response.json() as AuditEvent[]
    const totalHeader = response.headers.get('X-Total-Count')
    return { items, total: totalHeader ? Number(totalHeader) : items.length }
  },
  exportAuditCsv: async (params: { appId?: string; search?: string; result?: string; category?: string }) => {
    const qs = new URLSearchParams({ appId: params.appId || useUI.getState().appId || 'primary' })
    if (params.search) qs.set('search', params.search)
    if (params.result) qs.set('result', params.result)
    if (params.category) qs.set('category', params.category)
    const response = await fetch(`${base}/audit/export?${qs.toString()}`, {
      headers: auth.token ? { Authorization: `Bearer ${auth.token}` } : {},
    })
    if (!response.ok) throw new Error('Audit CSV export failed')
    return { blob: await response.blob(), filename: 'nexyom-audit-export.csv' }
  },
  exportAccessReviewCsv: async (appId?: string) => {
    const qs = new URLSearchParams({ appId: appId || useUI.getState().appId || 'primary' })
    const response = await fetch(`${base}/audit/access-review/export?${qs.toString()}`, {
      headers: auth.token ? { Authorization: `Bearer ${auth.token}` } : {},
    })
    if (!response.ok) throw new Error('Access review export failed')
    return { blob: await response.blob(), filename: 'nexyom-access-review.csv' }
  },
  auditRetentionStatus: (appId?: string) =>
    request<{ retentionDays: number; minimumDays: number; lastRunAt?: string | null; lastSuccessAt?: string | null; lastStatus?: string | null; lastArchivedCount: number; lastError?: string | null }>(
      `/audit/retention/status?appId=${encodeURIComponent(appId || useUI.getState().appId || 'primary')}`,
    ),
  listAuditArchives: (appId?: string) =>
    request<Array<{ id: string; windowKey?: string | null; windowStart: string; windowEnd: string; recordCount: number; sha256Checksum: string; fileExists: boolean; integrityOk?: boolean | null; archivedBy: string; status: string; createdAt: string }>>(
      `/audit/archives?appId=${encodeURIComponent(appId || useUI.getState().appId || 'primary')}`,
    ),
  downloadAuditArchive: async (archiveId: string, appId?: string) => {
    const qs = new URLSearchParams({ appId: appId || useUI.getState().appId || 'primary' })
    const response = await fetch(`${base}/audit/archives/${encodeURIComponent(archiveId)}/download?${qs.toString()}`, {
      headers: auth.token ? { Authorization: `Bearer ${auth.token}` } : {},
    })
    if (!response.ok) {
      const err = await response.json().catch(() => ({ detail: 'Archive download failed' })) as { detail?: string }
      throw new Error(err.detail || 'Archive download failed')
    }
    const cd = response.headers.get('Content-Disposition') || ''
    const m = cd.match(/filename="([^"]+)"/)
    return { blob: await response.blob(), filename: m ? m[1] : `audit-${archiveId.slice(0, 8)}.jsonl.gz` }
  },
  runAuditRetention: (appId?: string, retentionDays = 365) =>
    request<{ archived: number; skippedWindows?: number; verified: boolean }>(`/audit/retention/run?appId=${encodeURIComponent(appId || useUI.getState().appId || 'primary')}&retentionDays=${retentionDays}`, { method: 'POST' }),
  listLifecycleOutbox: (appId?: string, status?: string) => {
    const qs = new URLSearchParams({ appId: appId || useUI.getState().appId || 'primary' })
    if (status) qs.set('status', status)
    return request<Array<Record<string, unknown>>>(`/lifecycle/outbox?${qs.toString()}`)
  },
  lifecycleOutboxSummary: (appId?: string) =>
    request<{ Pending: number; Processing: number; Completed: number; Failed: number; total: number }>(`/lifecycle/outbox/summary?appId=${encodeURIComponent(appId || useUI.getState().appId || 'primary')}`),
  processLifecycleOutbox: (appId?: string, includeFailed = false) =>
    request<{ processed: number; completed: number; failed: number; pending: number; recovered?: number }>(`/lifecycle/outbox/process?appId=${encodeURIComponent(appId || useUI.getState().appId || 'primary')}&includeFailed=${includeFailed}`, { method: 'POST' }),
  retryLifecycleOutboxEntry: (entryId: string, appId?: string) =>
    request<Record<string, unknown>>(`/lifecycle/outbox/${encodeURIComponent(entryId)}/retry?appId=${encodeURIComponent(appId || useUI.getState().appId || 'primary')}`, { method: 'POST' }),
  importAccessModel: (
    appId: string,
    payload: {
      resources?: Array<{ name: string; description?: string; actions: string[] }>
      roles?: Array<{ name: string; description?: string; permissions: string[] }>
      endpointMappings?: Array<{ method: string; path: string; operation?: string; resource: string; action: string }>
      groupRoleMappings?: Array<{ externalGroupId: string; roleName: string }>
    },
  ) =>
    request<{ resources: number; roles: number; endpoints: number; groups: number }>(
      `/apps/${encodeURIComponent(appId)}/access-model/import`,
      { method: 'POST', body: json(payload) },
    ),
}
