import type { AuditEvent, Endpoint, EntityKind, RecordItem } from '../lib/types'

// The local mock API starts empty. Records created in the UI live for this browser session.
export const initialRecords: Record<EntityKind, RecordItem[]> = {
  applications: [],
  'identity-providers': [],
  users: [],
  groups: [],
  roles: [],
  permissions: [],
  resources: [],
  scopes: [],
  policies: [],
  integrations: [],
}

export const initialEndpoints: Endpoint[] = []
export const initialEvents: AuditEvent[] = []
