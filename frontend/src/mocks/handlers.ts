import { http, HttpResponse, delay } from 'msw'
import { initialEndpoints, initialEvents, initialRecords } from './data'
import type { Endpoint, EntityKind, ExternalConnectionProvider, ExternalConnectionRecord, RecordItem, SimulatorInput, SimulatorResult } from '../lib/types'

const records = structuredClone(initialRecords)
const endpoints = structuredClone(initialEndpoints)
const events = structuredClone(initialEvents)
const validKinds = Object.keys(records) as EntityKind[]
const wait = () => delay(180)
const isAuthenticationEndpoint = (path:string) => /\/(?:auth|authentication)(?:\/|$)/i.test(path)

const connectionDefaults: Record<ExternalConnectionProvider, ExternalConnectionRecord> = {
  github: { provider:'github', configured:false, enabled:false, baseUrl:'https://api.github.com', verifyTls:true, config:{ organization:'', repository:'' }, secrets:{ hasAccessToken:false, hasWebhookSecret:false }, lastTestedAt:null, lastTestStatus:null, lastTestMessage:null, lastTestDetails:{} },
  jira: { provider:'jira', configured:false, enabled:false, baseUrl:'', verifyTls:true, config:{ deploymentType:'cloud', email:'', projectKey:'' }, secrets:{ hasApiToken:false }, lastTestedAt:null, lastTestStatus:null, lastTestMessage:null, lastTestDetails:{} },
  confluence: { provider:'confluence', configured:false, enabled:false, baseUrl:'', verifyTls:true, config:{ deploymentType:'cloud', email:'', spaceKey:'' }, secrets:{ hasApiToken:false }, lastTestedAt:null, lastTestStatus:null, lastTestMessage:null, lastTestDetails:{} },
  aws: { provider:'aws', configured:false, enabled:false, baseUrl:'', verifyTls:true, config:{ authMethod:'access_key', region:'us-east-1', roleArn:'', accountId:'' }, secrets:{ hasAccessKeyId:false, accessKeyIdHint:'', hasSecretAccessKey:false, hasSessionToken:false, hasExternalId:false }, lastTestedAt:null, lastTestStatus:null, lastTestMessage:null, lastTestDetails:{} },
}
const connections = structuredClone(connectionDefaults)

export const handlers = [
  http.get('/api/records/:kind', async ({ params, request }) => {
    await wait()
    const kind = params.kind as EntityKind
    if (!validKinds.includes(kind)) return HttpResponse.json({ message:'Unknown collection' }, { status:404 })
    const appId = new URL(request.url).searchParams.get('appId')
    return HttpResponse.json(records[kind].filter(item => !appId || appId === 'global' || item.appId === appId || item.appId === 'global'))
  }),
  http.post('/api/records/:kind', async ({ params, request }) => {
    await wait()
    const kind = params.kind as EntityKind
    if (!validKinds.includes(kind)) return HttpResponse.json({ message:'Unknown collection' }, { status:404 })
    const body = await request.json() as Partial<RecordItem>
    if (!body.name?.trim()) return HttpResponse.json({ message:'Name is required' }, { status:400 })
    const item: RecordItem = { id:crypto.randomUUID(), name:body.name.trim(), description:body.description || '', status:body.status || 'Draft', appId:body.appId || 'global', updatedAt:new Date().toISOString(), type:body.type || 'Custom', detail:body.detail, owner:body.owner, config:body.config, tags:body.tags, count:0 }
    records[kind].unshift(item)
    return HttpResponse.json(item, { status:201 })
  }),
  http.patch('/api/records/:kind/:id', async ({ params, request }) => {
    await wait()
    const kind = params.kind as EntityKind
    if (!validKinds.includes(kind)) return HttpResponse.json({ message:'Unknown collection' }, { status:404 })
    const item = records[kind].find(record => record.id === params.id)
    if (!item) return HttpResponse.json({ message:'Record not found' }, { status:404 })
    Object.assign(item, await request.json(), { updatedAt:new Date().toISOString() })
    return HttpResponse.json(item)
  }),
  http.delete('/api/records/:kind/:id', async ({ params }) => {
    await wait()
    const kind = params.kind as EntityKind
    if (!validKinds.includes(kind)) return HttpResponse.json({ message:'Unknown collection' }, { status:404 })
    const index = records[kind].findIndex(item => item.id === params.id)
    if (index < 0) return HttpResponse.json({ message:'Record not found' }, { status:404 })
    records[kind].splice(index, 1)
    return HttpResponse.json({ success:true })
  }),
  http.get('/api/endpoints', async ({ request }) => { await wait(); const appId=new URL(request.url).searchParams.get('appId'); return HttpResponse.json(endpoints.filter(item=>!appId||item.appId===appId).map(item=>isAuthenticationEndpoint(item.path)?{...item,resource:'',action:'',status:'Excluded',exclusionReason:'Authentication endpoints are not mapped to RBAC permissions'}:item)) }),
  http.post('/api/endpoints', async ({ request }) => {
    await wait()
    const body = await request.json() as Partial<Endpoint>
    if (!body.appId || body.appId === 'global') return HttpResponse.json({ message:'Select an application workspace' }, { status:400 })
    if (!body.path?.startsWith('/')) return HttpResponse.json({ message:'Path must start with /' }, { status:400 })
    const excluded=isAuthenticationEndpoint(body.path)
    const endpoint: Endpoint = { id:crypto.randomUUID(), appId:body.appId, method:body.method || 'GET', path:body.path, operation:body.operation || 'Untitled operation', resource:excluded?'':body.resource || '', action:excluded?'':body.action || '', status:excluded?'Excluded':body.resource && body.action ? 'Mapped' : 'Unmapped' }
    endpoints.push(endpoint)
    return HttpResponse.json(endpoint, { status:201 })
  }),
  http.patch('/api/endpoints/:id', async ({ params, request }) => {
    await wait()
    const endpoint = endpoints.find(item => item.id === params.id)
    if (!endpoint) return HttpResponse.json({ message:'Endpoint not found' }, { status:404 })
    if (isAuthenticationEndpoint(endpoint.path)) return HttpResponse.json({message:'Authentication endpoints cannot be mapped to RBAC permissions'}, {status:422})
    const appId=new URL(request.url).searchParams.get('appId')
    if (appId && endpoint.appId !== appId) return HttpResponse.json({ message:'Endpoint not found in this application' }, { status:404 })
    Object.assign(endpoint, await request.json())
    endpoint.status = endpoint.resource && endpoint.action ? 'Mapped' : 'Unmapped'
    return HttpResponse.json(endpoint)
  }),
  http.post('/api/endpoints/bulk-map', async ({ request }) => {
    await wait()
    const body=await request.json() as {appId:string;ids:string[];resource:string;action:string}
    if (!body.appId || !body.ids?.length || body.ids.length>100 || new Set(body.ids).size!==body.ids.length) return HttpResponse.json({message:'Select 1–100 unique endpoints'}, {status:422})
    const selected=body.ids.map(id=>endpoints.find(item=>item.id===id&&item.appId===body.appId))
    if (selected.some(item=>!item)) return HttpResponse.json({message:'One or more endpoints do not belong to this application'}, {status:404})
    if (selected.some(item=>isAuthenticationEndpoint(item!.path))) return HttpResponse.json({message:'Remove authentication endpoints from the bulk selection'}, {status:422})
    const resource=records.resources.find(item=>item.appId===body.appId&&item.name===body.resource)
    if (!resource?.tags?.includes(body.action)) return HttpResponse.json({message:'Action is not available on this resource'}, {status:422})
    for (const endpoint of selected) { endpoint!.resource=body.resource;endpoint!.action=body.action;endpoint!.status='Mapped' }
    return HttpResponse.json({mapped:selected.length,ids:body.ids,resource:body.resource,action:body.action})
  }),
  http.get('/api/audit', async () => { await wait(); return HttpResponse.json(events) }),
  http.get('/api/metrics', async () => {
    await wait()
    const decisions = events.filter(event => event.result === 'Allowed' || event.result === 'Denied')
    const buckets = new Map<string, { label:string; allow:number; deny:number }>()
    for (const event of decisions) {
      const label = new Date(event.time).toISOString().slice(0, 13) + ':00'
      const bucket = buckets.get(label) || { label, allow:0, deny:0 }
      if (event.result === 'Allowed') bucket.allow += 1
      else bucket.deny += 1
      buckets.set(label, bucket)
    }
    return HttpResponse.json([...buckets.values()].sort((a,b) => a.label.localeCompare(b.label)))
  }),
  http.post('/api/simulate', async ({ request }) => {
    await delay(380)
    const input = await request.json() as SimulatorInput
    const app = records.applications.find(item => item.name === input.application)
    const user = records.users.find(item => item.appId === app?.id && (item.name === input.principal || item.description === input.principal))
    const resource = records.resources.find(item => item.appId === app?.id && item.name === input.resource)
    const role = records.roles.find(item => item.appId === app?.id && item.name === user?.owner && item.status === 'Active')
    const permission = `${input.resource.toLowerCase()}:${input.action}`
    const allowed = !!app && user?.status === 'Active' && resource?.status === 'Active' && resource.tags?.includes(input.action) && role?.tags?.includes(permission)
    const reason = !app ? 'Application is not registered.' : !user ? 'Principal is not assigned to this application.' : user.status !== 'Active' ? 'Principal is not active.' : !resource || !resource.tags?.includes(input.action) ? 'Resource action is not configured.' : !role?.tags?.includes(permission) ? 'No assigned role grants this permission.' : 'An active role grants the selected resource action.'
    const result: SimulatorResult = { decision:allowed ? 'ALLOW' : 'DENY', reason, matchedPolicy:allowed ? 'Role permission grant' : 'Default deny', trace:[`Application: ${app?.name || 'not found'}`, `Principal: ${user?.name || 'not found'}`, `Role: ${role?.name || 'none'}`, `Permission: ${permission}`, `Decision: ${allowed ? 'allow' : 'deny'}`] }
    events.unshift({ id:crypto.randomUUID(), time:new Date().toISOString(), actor:user?.name || input.principal, action:permission, target:input.scope, application:input.application, result:allowed ? 'Allowed' : 'Denied', source:'Policy simulator' })
    return HttpResponse.json(result)
  }),
  http.get('/api/settings/connections', async () => { await wait(); return HttpResponse.json(Object.values(connections)) }),
  http.get('/api/settings/connections/:provider', async ({ params }) => {
    await wait()
    const provider = params.provider as ExternalConnectionProvider
    if (!(provider in connections)) return HttpResponse.json({ detail:'Unsupported provider' }, { status:404 })
    return HttpResponse.json(connections[provider])
  }),
  http.put('/api/settings/connections/:provider', async ({ params, request }) => {
    await wait()
    const provider = params.provider as ExternalConnectionProvider
    if (!(provider in connections)) return HttpResponse.json({ detail:'Unsupported provider' }, { status:404 })
    const body = await request.json() as { enabled:boolean; baseUrl:string; verifyTls:boolean; config:Record<string,string>; secrets:Record<string,string> }
    const current = connections[provider]
    const updatedSecrets = { ...current.secrets }
    if (provider === 'github') {
      if (body.secrets?.accessToken) updatedSecrets.hasAccessToken = true
      if (body.secrets?.webhookSecret) updatedSecrets.hasWebhookSecret = true
    } else if (provider === 'jira' || provider === 'confluence') {
      if (body.secrets?.apiToken) updatedSecrets.hasApiToken = true
    } else if (provider === 'aws') {
      if (body.secrets?.accessKeyId) {
        updatedSecrets.hasAccessKeyId = true
        updatedSecrets.accessKeyIdHint = body.secrets.accessKeyId.length > 4 ? `****${body.secrets.accessKeyId.slice(-4)}` : '****'
      }
      if (body.secrets?.secretAccessKey) updatedSecrets.hasSecretAccessKey = true
      if (body.secrets?.sessionToken) updatedSecrets.hasSessionToken = true
      if (body.secrets?.externalId) updatedSecrets.hasExternalId = true
    }
    connections[provider] = {
      ...current,
      configured: true,
      enabled: body.enabled,
      baseUrl: body.baseUrl || connectionDefaults[provider].baseUrl,
      verifyTls: body.verifyTls,
      config: { ...current.config, ...body.config },
      secrets: updatedSecrets,
      updatedAt: new Date().toISOString(),
    }
    return HttpResponse.json(connections[provider])
  }),
  http.post('/api/settings/connections/:provider/test', async ({ params }) => {
    await delay(280)
    const provider = params.provider as ExternalConnectionProvider
    if (!(provider in connections)) return HttpResponse.json({ detail:'Unsupported provider' }, { status:404 })
    const item = connections[provider]
    if (!item.configured) return HttpResponse.json({ detail:`${provider} connection is not configured yet.` }, { status:404 })
    const hasCreds = provider === 'github' ? !!item.secrets.hasAccessToken : provider === 'aws' ? !!(item.secrets.hasAccessKeyId && item.secrets.hasSecretAccessKey) : !!item.secrets.hasApiToken
    const success = hasCreds && (provider === 'github' || provider === 'aws' || !!item.baseUrl)
    const message = success ? `Mock verification succeeded for ${provider}` : `Missing required ${provider} credentials or URL`
    const testedAt = new Date().toISOString()
    const details = success ? (provider === 'aws' ? { accountId:'123456789012', region:item.config.region || 'us-east-1', arn:'arn:aws:iam::123456789012:user/mock-admin', assumedRole:item.config.authMethod === 'assume_role' } : provider === 'github' ? { login:'mock-admin', organization:item.config.organization || '' } : { displayName:'Mock Admin', deploymentType:item.config.deploymentType || 'cloud' }) : {}
    item.lastTestedAt = testedAt
    item.lastTestStatus = success ? 'Success' : 'Failed'
    item.lastTestMessage = message
    item.lastTestDetails = details
    return HttpResponse.json({ success, message, testedAt, status:item.lastTestStatus, details, connection:item })
  }),
  http.delete('/api/settings/connections/:provider', async ({ params }) => {
    await wait()
    const provider = params.provider as ExternalConnectionProvider
    if (!(provider in connections)) return HttpResponse.json({ detail:'Unsupported provider' }, { status:404 })
    connections[provider] = structuredClone(connectionDefaults[provider])
    return HttpResponse.json({ disconnected:true, provider, connection:connections[provider] })
  }),
]
