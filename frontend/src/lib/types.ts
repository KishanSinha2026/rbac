export type EntityKind = 'applications'|'identity-providers'|'users'|'groups'|'roles'|'permissions'|'resources'|'scopes'|'policies'|'integrations'
export type Status = 'Active'|'Draft'|'Paused'|'Error'|'Invited'
export interface RecordItem { id: string; name: string; description: string; status: Status; appId: string; updatedAt?: string|null; owner?: string; type?: string; detail?: string; count?: number|null; config?: Record<string,string>; tags?: string[] }
export interface AuditEvent { id: string; time: string; actor: string; action: string; target: string; application: string; result: 'Allowed'|'Denied'|'Changed'; source: string; category?: string; durationMs?: number|null; metadata?: Record<string,unknown> }
export interface Endpoint { id: string; appId?: string; method: string; path: string; operation: string; resource: string; action: string; source?: string; serviceName?: string; syncStatus?: string; status: 'Mapped'|'Unmapped'|'Excluded'; exclusionReason?: string }
export interface SimulatorInput { principal: string; application: string; resource: string; action: string; scope: string; context: string }
export interface SimulatorResult { decision: 'ALLOW'|'DENY'; reason: string; matchedPolicy: string; trace: string[] }
export interface MetricPoint { label: string; allow: number; deny: number }

export interface PrimaryApplication {
  id: string
  name: string
  slug: string
  description: string
  type: string
  status: 'Active'|'Draft'|'Paused'
  enforcementMode: 'Disabled'|'Shadow'|'Enforced'
  deploymentMode: 'local'|'on-premises'
  singleApplicationMode: boolean
  dynamicProvisioningEnabled: boolean
  lastValidatedAt?: string|null
  lastValidationStatus?: string|null
  lastValidationMessage?: string|null
  config: {
    url?: string
    clientId?: string
    environment: 'Production'|'Staging'|'Development'
    backendBaseUrl: string
    backendFramework: string
    integrationMethod: 'SDK'|'Middleware'|'Gateway'
    healthCheckEndpoint?: string
  }
  updatedAt?: string|null
}

export interface SetupStep {
  step: number
  key: string
  title: string
  description: string
  status: 'Complete'|'In Progress'|'Attention'|'Pending'
  detail: string
  route: string
}

export interface SetupStatus {
  deploymentMode: 'local'|'on-premises'
  enforcementMode: 'Disabled'|'Shadow'|'Enforced'
  completedSteps: number
  totalSteps: number
  progressPercent: number
  continuousAuditActive: boolean
  auditEventCount: number
  steps: SetupStep[]
}

export interface IdentityModeInfo {
  rbac: 'local'|'on-premises'
  isOnPremises: boolean
  adManagedPolicies: boolean
  description: string
  providerTemplates: Record<string, { protocol: 'OIDC'|'SAML'|'LDAP'; modes: string[]; fields: string[] }>
  envDefaults: Record<string, Record<string, unknown>>
}

export interface IdentityProviderRecord {
  id: string
  name: string
  alias: string
  type: string
  protocol: 'OIDC'|'SAML'|'LDAP'
  deploymentMode: string
  status: 'Active'|'Draft'|'Paused'
  isPrimary: boolean
  description: string
  hasSecret: boolean
  hasBindPassword: boolean
  hasApiToken: boolean
  lastTestedAt?: string|null
  lastTestStatus?: string|null
  lastTestMessage?: string|null
  config: Record<string, unknown>
  updatedAt?: string|null
}

export interface SecurityPolicyData {
  deploymentMode: 'local'|'on-premises'
  adManaged: boolean
  adManagedNotice?: string|null
  policy: {
    pkceEnabled: boolean
    pkceMethod: 'S256'
    clientCredentialsEnabled: boolean
    mfaRequired: boolean
    mfaMethods: string[]
    passwordPolicy: Record<string, unknown>
    tokenPolicy: Record<string, unknown>
    sessionPolicy: Record<string, unknown>
  }
  keycloakLive?: Record<string, unknown>|null
  lastSyncedAt?: string|null
  lastSyncStatus?: string|null
  lastSyncMessage?: string|null
}

export interface SyncHistoryItem {
  id: string
  kind?: string
  source?: string
  syncMode?: string
  status: string
  summary?: string
  imported?: number
  disabled?: number
  deleted?: number
  durationMs: number
  createdAt: string
}

export interface DiscoverySyncRun {
  id: string
  source: string
  status: string
  discovered: number
  created: number
  updated: number
  deprecated: number
  unchanged: number
  durationMs: number
  actor: string
  createdAt: string
}

export interface AuthzDiscoveryRun {
  id: string
  connector: string
  sourceRef: string
  status: string
  totalItems: number
  newCount: number
  conflictCount: number
  unsupportedCount: number
  importedCount: number
  actor: string
  appliedAt?: string|null
  createdAt: string
}

export interface AuthzDiscoveryItem {
  id: string
  kind: string
  externalId: string
  name: string
  status: 'New'|'Conflict'|'Unsupported'|'Imported'
  reviewAction: 'Approve'|'Skip'|'Pending'
  warning?: string|null
  payload: Record<string, unknown>
}

export interface ScopeTypeItem {
  id: string
  name: string
  description: string
  resolverKey: string
  parentId?: string|null
  inheritPermissions: boolean
  hierarchyOrder: number
  status: string
}

export interface ScopeInstanceItem {
  id: string
  scopeId: string
  value: string
  displayName: string
  parentId?: string|null
  inheritFromParent: boolean
  metadata: Record<string, unknown>
}

export interface MetricsSummary {
  enforcementMode: string
  totalDecisions: number
  allowCount: number
  denyCount: number
  allowRate: number
  avgLatencyMs: number
  usersActive: number
  rolesActive: number
  policiesActive: number
  endpointsTotal: number
  endpointsMapped: number
  endpointCoverage: number
  lastDirectorySync?: string|null
  lastDiscoverySync?: string|null
  cache: { available: boolean; hits: number; misses: number; hitRate: number; invalidations: number }
}
