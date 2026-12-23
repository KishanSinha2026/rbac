import type { AuditEvent, Endpoint, EntityKind, MetricPoint, RecordItem, SimulatorInput, SimulatorResult } from './types'
import { auth } from './auth'

const base=auth.live?(import.meta.env.VITE_API_BASE_URL||'http://localhost:8000/api/v1'):'/api'

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${base}${path}`, { ...init, headers:{ 'Content-Type':'application/json', ...(auth.token?{Authorization:`Bearer ${auth.token}`}:{ }), ...init?.headers } })
  if(response.status===401&&auth.live){sessionStorage.removeItem('nexyom-access-token');location.reload();throw new Error('Session expired')}
  if (!response.ok) { const error = await response.json().catch(() => ({ message:'Request failed' })) as {message?:string;detail?:string|Array<{msg:string}>}; throw new Error(typeof error.detail==='string'?error.detail:Array.isArray(error.detail)?error.detail.map(item=>item.msg).join('; '):error.message||'Request failed') }
  return response.json() as Promise<T>
}
const json = (value: unknown) => JSON.stringify(value)
export const api = {
  list: (kind: EntityKind, appId?: string) => request<RecordItem[]>(`/records/${kind}${appId ? `?appId=${encodeURIComponent(appId)}` : ''}`),
  create: (kind: EntityKind, item: Partial<RecordItem>) => request<RecordItem>(`/records/${kind}`, { method:'POST', body:json(item) }),
  update: (kind: EntityKind, id: string, item: Partial<RecordItem>, appId?:string) => request<RecordItem>(`/records/${kind}/${id}${auth.live&&appId?`?appId=${encodeURIComponent(appId)}`:''}`, { method:'PATCH', body:json(item) }),
  remove: (kind: EntityKind, id: string, appId?:string) => request<{success:boolean}>(`/records/${kind}/${id}${auth.live&&appId?`?appId=${encodeURIComponent(appId)}`:''}`, { method:'DELETE' }),
  checkApplicationConnection: (appId:string) => request<{success:boolean;message:string;statusCode:number|null}>(`/records/applications/${encodeURIComponent(appId)}/connection-check`, { method:'POST' }),
  endpoints: (appId?:string) => request<Endpoint[]>(`/endpoints${appId?`?appId=${encodeURIComponent(appId)}`:''}`),
  createEndpoint: (endpoint: Partial<Endpoint> & {appId?:string}) => request<Endpoint>('/endpoints', { method:'POST', body:json(endpoint) }),
  updateEndpoint: (id: string, endpoint: Partial<Endpoint>, appId?:string) => request<Endpoint>(`/endpoints/${id}${appId?`?appId=${encodeURIComponent(appId)}`:''}`, { method:'PATCH', body:json(endpoint) }),
  bulkMapEndpoints: (input:{appId:string;ids:string[];resource:string;action:string}) => request<{mapped:number;ids:string[];resource:string;action:string}>('/endpoints/bulk-map',{method:'POST',body:json(input)}),
  audit: (appId?:string) => request<AuditEvent[]>(`/audit${auth.live?`?appId=${encodeURIComponent(appId||'global')}`:''}`),
  metrics: (appId?:string) => request<MetricPoint[]>(`/metrics${auth.live?`?appId=${encodeURIComponent(appId||'global')}`:''}`),
  simulate: (input: SimulatorInput & {appId?:string}) => request<SimulatorResult>('/simulate', { method:'POST', body:json(auth.live?{appId:input.appId,principal:input.principal,resource:input.resource,action:input.action,scope:input.scope,context:input.context?JSON.parse(input.context):{}}:input) }),
  syncDirectory: (appId:string) => request<{status:string;imported:number}>(`/apps/${appId}/directory/sync`,{method:'POST'}),
  availableKeycloakGroups: (appId:string) => request<{id:string;name:string;selected:boolean}[]>(`/apps/${encodeURIComponent(appId)}/directory/available-groups`),
  importKeycloakGroups: (appId:string,groupIds:string[],roleId?:string) => request<{status:string;groups:number;users:number}>(`/apps/${encodeURIComponent(appId)}/directory/import-groups`,{method:'POST',body:json({groupIds,roleId:roleId||null})}),
  importOpenAPI: (appId:string,document:object) => request<{imported:number}>('/endpoints/import',{method:'POST',body:json({appId,document})}),
  settings: () => request<Record<string,unknown>>('/settings'),
  saveSettings: (settings:object) => request<Record<string,unknown>>('/settings',{method:'PUT',body:json(settings)}),
  resetPlatform: () => request<{applicationsRemoved:number;tenantDatabasesRemoved:number}>('/platform/reset',{method:'POST',body:json({confirmation:'FORMAT ALL DATA'})}),
}
