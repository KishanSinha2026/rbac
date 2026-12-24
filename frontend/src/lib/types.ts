export type EntityKind = 'applications'|'identity-providers'|'users'|'groups'|'roles'|'permissions'|'resources'|'scopes'|'policies'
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
  credentials?: ApplicationCredentials
  updatedAt?: string|null
}

export interface ApplicationAuthentication {
  configured: boolean
  providerId: string
  issuerUrl: string
  realm: string
  clientId: string
  clientType: 'public'|'confidential'
  hasClientSecret: boolean
  redirectUri: string
  postLogoutUri: string
  pkceEnabled: boolean
  jwtIssuer: string
  jwtAudience: string
  jwksUrl: string
}

export interface ApplicationAuthorization {
  configured: boolean
  integrationMethod: 'Middleware'|'SDK'|'Gateway'
  rbacApiUrl: string
  trustedScopeSource: 'server-context'|'verified-token-claim'
  scopeClaim: string
  failClosed: boolean
  appId: string
  decisionEndpoint: string
}

export interface IntegrationValidation {
  ready: boolean
  configurationComplete: boolean
  deployed: boolean
  checks: { id: string; label: string; status: 'Passed'|'Failed'|'Pending'; checkedAt?: string|null; reason: string; correctiveAction: string }[]
}

export interface IntegrationKit {
  framework: string
  supportedMiddleware: boolean
  files: Record<string, string>
  warnings: string[]
  deploymentState: string
  applicationId: string
}

export interface ApplicationCredentials {
  authMethod: 'None'|'API Key'|'Bearer Token'|'Basic Auth'|'Client Credentials'|'Vault'
  headerName: string
  hasSecretKey: boolean
  hasBearerToken: boolean
  username: string
  hasPassword: boolean
  tokenUrl: string
  clientId: string
  hasClientSecret: boolean
  scopes: string
  vaultEnabled: boolean
  vaultUrl: string
  vaultMount: string
  vaultSecretPath: string
  vaultNamespace: string
  vaultAuthMethod: 'Token'|'AppRole'
  vaultVerifyTls: boolean
  vaultRoleId: string
  hasVaultToken: boolean
  hasVaultSecretId: boolean
  vaultSecretKeyField: string
  vaultHeaderName: string
  hasAccessKey: boolean
  accessKeyPrefix?: string|null
  accessKeyCreatedAt?: string|null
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
    clientCredentialsEnabled: boolean
    mfaRequired: boolean
    mfaMethods: string[]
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
  level?: number
  type?: string
  isSystem?: boolean
  status: string
}

export interface ScopeInstanceItem {
  id: string
  scopeId: string
  scopeName?: string
  value: string
  displayName: string
  parentId?: string|null
  inheritFromParent: boolean
  level?: number
  isSystem?: boolean
  metadata?: Record<string, unknown>
}

export interface ProvisioningRule {
  id: string
  name: string
  description: string
  priority: number
  isDefault: boolean
  status: 'Active'|'Paused'|'Draft'
  identityProviderAlias?: string|null
  directoryGroup?: string|null
  attributeKey?: string|null
  attributeOperator: 'eq'|'ne'|'contains'|'starts_with'|'in'
  attributeValue?: string|null
  roleId: string
  roleName: string
  scopeInstanceId?: string|null
  scopeValue: string
  updatedAt?: string|null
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

export type ExternalConnectionProvider = 'github'|'jira'|'confluence'|'aws'

export interface ExternalConnectionRecord {
  provider: ExternalConnectionProvider
  configured: boolean
  enabled: boolean
  baseUrl: string
  verifyTls: boolean
  config: Record<string, string>
  secrets: {
    hasAccessToken?: boolean
    hasWebhookSecret?: boolean
    hasApiToken?: boolean
    hasAccessKeyId?: boolean
    accessKeyIdHint?: string
    hasSecretAccessKey?: boolean
    hasSessionToken?: boolean
    hasExternalId?: boolean
  }
  lastTestedAt?: string|null
  lastTestStatus?: 'Success'|'Failed'|null
  lastTestMessage?: string|null
  lastTestDetails?: Record<string, unknown>
  updatedAt?: string|null
}

export interface ExternalConnectionTestResult {
  success: boolean
  message: string
  testedAt: string
  status: 'Success'|'Failed'
  details: Record<string, unknown>
  connection: ExternalConnectionRecord
}

export interface ConnectorScopeRecord {
  id: string
  connector: string
  scopeKey: string
  displayName: string
  description: string
  actionType: 'read'|'write'|'admin'|'delegate'
  status: string
}

export interface ExternalGrantRecord {
  id: string
  tenantKey?: string|null
  connector: string
  principalType: 'user'|'group'|'role'|'service_account'
  principalId: string
  scopeKey: string
  resourceBoundary: string
  oauthScopes: string[]
  effect: 'Allow'|'Deny'
  maxTtlSeconds: number
  expiresAt?: string|null
  status: string
  grantedBy: string
  revokedAt?: string|null
  revokedBy?: string|null
  revokedReason?: string|null
  createdAt?: string|null
}

export interface ServiceAccountRecord {
  id: string
  name: string
  description: string
  clientId: string
  hasSecret: boolean
  secretPrefix?: string|null
  tenantKey?: string|null
  workloadIssuer?: string|null
  workloadSubject?: string|null
  allowedAudiences: string[]
  oauthScopes: string[]
  status: string
  lastUsedAt?: string|null
  createdBy: string
  createdAt?: string|null
  clientSecret?: string
}

export interface BreakGlassRecord {
  id: string
  tenantKey?: string|null
  kind: 'break_glass'|'impersonation'
  requesterSubject: string
  targetSubject: string
  reason: string
  scopeValue: string
  requestedRoleId?: string|null
  requestedScopes: string[]
  durationMinutes: number
  status: string
  approverSubject?: string|null
  approvedAt?: string|null
  expiresAt?: string|null
  revokedAt?: string|null
  revokedBy?: string|null
  decisionNote?: string|null
  createdAt?: string|null
}

export interface RevokedTokenRecord {
  id: string
  jti: string
  subject: string
  reason: string
  revokedBy: string
  createdAt: string
}

export interface RolePolicyLinkRecord {
  id: string
  name: string
  effect: string
  priority: number
  status: string
  oauthScopes: string[]
  externalCapabilities: string[]
  attachmentType: 'm2m'|'direct'
}

export interface LifecycleWebhookRecord {
  id: string
  name: string
  url: string
  events: string[]
  hasSecret: boolean
  enabled: boolean
  lastStatus?: string|null
  lastSentAt?: string|null
  lastMessage?: string|null
  createdAt?: string|null
}
