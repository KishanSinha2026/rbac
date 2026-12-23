export type EntityKind = 'applications'|'identity-providers'|'users'|'groups'|'roles'|'permissions'|'resources'|'scopes'|'policies'|'integrations'
export type Status = 'Active'|'Draft'|'Paused'|'Error'|'Invited'
export interface RecordItem { id: string; name: string; description: string; status: Status; appId: string; updatedAt?: string|null; owner?: string; type?: string; detail?: string; count?: number|null; config?: Record<string,string>; tags?: string[] }
export interface AuditEvent { id: string; time: string; actor: string; action: string; target: string; application: string; result: 'Allowed'|'Denied'|'Changed'; source: string }
export interface Endpoint { id: string; appId?: string; method: string; path: string; operation: string; resource: string; action: string; status: 'Mapped'|'Unmapped'|'Excluded'; exclusionReason?: string }
export interface SimulatorInput { principal: string; application: string; resource: string; action: string; scope: string; context: string }
export interface SimulatorResult { decision: 'ALLOW'|'DENY'; reason: string; matchedPolicy: string; trace: string[] }
export interface MetricPoint { label: string; allow: number; deny: number }
