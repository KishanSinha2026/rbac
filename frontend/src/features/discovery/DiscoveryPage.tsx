import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Code2, Copy, FileJson, Globe, History, Link2, Plus, RefreshCw, Search, Server, ShieldCheck, Trash2, UploadCloud } from 'lucide-react'
import { api } from '../../lib/api'
import type { Endpoint } from '../../lib/types'
import { Badge, Button, Dialog, EmptyState, ErrorState, Field, Loading, PageHeading, statusTone } from '../../components/ui'
import { HelpTip } from '../../components/HelpTip'
import { useUI } from '../../app/store'

type Modal = 'import'|'manual'|'map'|'bulk'|'bulkJson'|'directGuide'|null
type Tab = 'endpoints'|'apisix'|'history'
type ImportSourceMode = 'url'|'json'

const DB_SCHEMA_SNIPPET = `# 1. Load RBAC tables directly into your existing PostgreSQL DB (zero collisions):
psql "$DATABASE_URL" -f rbac_schema.sql

# Creates isolated rbac.* schema with 24 tables:
#   rbac.users, rbac.groups, rbac.roles, rbac.permissions, rbac.role_permissions,
#   rbac.role_scopes, rbac.scope_types, rbac.scopes, rbac.scope_instances,
#   rbac.policies, rbac.resource_endpoints, rbac.audit_events, ...
# Seeds canonical actions: read (GET) and write (POST, PUT, PATCH, DELETE)`

const MIDDLEWARE_PUSH_SNIPPET = `# 2. Minimal auth + RBAC middleware in your backend (no gateway needed):
# - Validate Bearer JWT (issuer, audience, exp, sub, application_id)
# - Check role & permission (read = GET, write = POST / PUT / PATCH / DELETE)
# - Enforce fail-closed responses:
#     401 = invalid/missing token
#     403 = denied or unmapped endpoint
#     503 = RBAC / DB lookup error
# Download the complete bundle (rbac_schema.sql + middleware + env template)
# from Application Configuration -> Integration Kit -> Download ZIP.`

export function DiscoveryPage() {
  const { appId: storeAppId, showToast } = useUI()
  const qc = useQueryClient()
  const appId = storeAppId && storeAppId !== 'global' && storeAppId !== 'primary' ? storeAppId : ''
  const [tab, setTab] = useState<Tab>('endpoints')
  const query = useQuery({ queryKey: ['endpoints', appId], queryFn: () => api.endpoints(appId), enabled: Boolean(appId) })
  const resources = useQuery({ queryKey: ['records', 'resources', appId], queryFn: () => api.list('resources', appId), enabled: Boolean(appId) })
  const apisixQ = useQuery({ queryKey: ['apisix-config', appId], queryFn: api.apisixConfig, enabled: Boolean(appId) })
  const historyQ = useQuery({ queryKey: ['discovery-history', appId], queryFn: api.discoveryHistory, enabled: Boolean(appId) })

  const [search, setSearch] = useState('')
  const [filter, setFilter] = useState('Mappable endpoints')
  const [open, setOpen] = useState<Modal>(null)
  const [selected, setSelected] = useState<Endpoint | null>(null)
  const [selectedIds, setSelectedIds] = useState<string[]>([])
  const [method, setMethod] = useState('GET')
  const [path, setPath] = useState('')
  const [operation, setOperation] = useState('')
  const [resource, setResource] = useState('')
  const [action, setAction] = useState('')
  const [bulkResource, setBulkResource] = useState('')
  const [bulkAction, setBulkAction] = useState('')
  const [bulkMode, setBulkMode] = useState<'per-endpoint'|'same'>('per-endpoint')
  const [bulkPerEndpoint, setBulkPerEndpoint] = useState<Record<string, string>>({})
  const [spec, setSpec] = useState('')
  const [specUrl, setSpecUrl] = useState('')
  const [specVerifyTls, setSpecVerifyTls] = useState(true)
  const [importMode, setImportMode] = useState<ImportSourceMode>('url')
  const [bulkJson, setBulkJson] = useState('')

  // APISIX state
  const [apisixEnabled, setApisixEnabled] = useState(false)
  const [apisixUrl, setApisixUrl] = useState('')
  const [apisixKey, setApisixKey] = useState('')
  const [apisixVerifyTls, setApisixVerifyTls] = useState(true)
  const [apisixTestResult, setApisixTestResult] = useState<{ success: boolean; message: string } | null>(null)

  useEffect(() => {
    if (apisixQ.data) {
      setApisixEnabled(apisixQ.data.enabled)
      setApisixUrl(apisixQ.data.baseUrl || '')
      setApisixVerifyTls(apisixQ.data.verifyTls)
    }
  }, [apisixQ.data])

  useEffect(() => {
    if (query.data) setSelectedIds(ids => ids.filter(id => query.data!.some(item => item.id === id && item.status !== 'Excluded')))
  }, [query.data])

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ['endpoints', appId] })
    qc.invalidateQueries({ queryKey: ['discovery-history'] })
    qc.invalidateQueries({ queryKey: ['setup-status'] })
  }

  const create = useMutation({ mutationFn: api.createEndpoint, onSuccess: () => { invalidate(); setOpen(null); setPath(''); setOperation(''); showToast('Endpoint registered') }, onError: (error: Error) => showToast(error.message) })
  const map = useMutation({ mutationFn: () => api.updateEndpoint(selected!.id, { resource, action }, appId), onSuccess: () => { invalidate(); setOpen(null); showToast('Endpoint mapping saved') }, onError: (error: Error) => showToast(error.message) })
  const bulk = useMutation({ mutationFn: () => api.bulkMapEndpoints({ appId, ids: selectedIds, resource: bulkResource, action: bulkAction }), onSuccess: result => { invalidate(); setOpen(null); setSelectedIds([]); showToast(`${result.mapped} endpoints mapped`) }, onError: (error: Error) => showToast(error.message) })
  const bulkMulti = useMutation({
    mutationFn: () => api.bulkMapEndpointsMulti({
      appId,
      mappings: selectedRows.map(row => ({ id: row.id, resource: bulkResource, action: bulkPerEndpoint[row.id] || '' })),
    }),
    onSuccess: result => { invalidate(); setOpen(null); setSelectedIds([]); setBulkPerEndpoint({}); showToast(`${result.mapped} endpoints mapped`) },
    onError: (error: Error) => showToast(error.message),
  })
  const importSpec = useMutation({
    mutationFn: async () => {
      const parsed = JSON.parse(spec) as { paths?: Record<string, unknown> }
      if (!parsed.paths) throw Error('OpenAPI document must contain paths')
      const result = await api.importOpenAPI(appId, parsed)
      return result.imported
    },
    onSuccess: count => { invalidate(); setOpen(null); setSpec(''); showToast(`Imported ${count} new endpoints`) },
    onError: (error: Error) => showToast(error.message),
  })
  const importSpecUrl = useMutation({
    mutationFn: async () => api.importOpenAPIUrl(appId, specUrl.trim(), specVerifyTls),
    onSuccess: res => { invalidate(); setOpen(null); setSpecUrl(''); showToast(`Imported ${res.imported} new endpoints from backend URL`) },
    onError: (error: Error) => showToast(error.message),
  })
  const copySnippet = async (text: string, label: string) => {
    try { await navigator.clipboard.writeText(text); showToast(`${label} copied`) } catch { showToast('Copy failed — select and copy manually') }
  }
  const importBulkJson = useMutation({
    mutationFn: async () => {
      const list = JSON.parse(bulkJson) as { method: string; path: string; operation?: string; serviceName?: string }[]
      if (!Array.isArray(list)) throw Error('Expected a JSON array of endpoints')
      return api.bulkImportEndpoints({ endpoints: list, source: 'bulk-import' })
    },
    onSuccess: res => { invalidate(); setOpen(null); setBulkJson(''); showToast(`Bulk import complete: ${res.created ?? 0} created, ${res.updated ?? 0} updated`) },
    onError: (error: Error) => showToast(error.message),
  })
  const saveApisix = useMutation({ mutationFn: () => api.saveApisixConfig({ enabled: apisixEnabled, baseUrl: apisixUrl, apiKey: apisixKey || undefined, verifyTls: apisixVerifyTls }), onSuccess: () => { qc.invalidateQueries({ queryKey: ['apisix-config'] }); setApisixKey(''); showToast('APISIX configuration saved') }, onError: (err: Error) => showToast(err.message) })
  const testApisix = useMutation({ mutationFn: api.testApisix, onSuccess: res => { setApisixTestResult(res); showToast(res.message) }, onError: (err: Error) => showToast(err.message) })
  const syncApisix = useMutation({ mutationFn: api.syncApisix, onSuccess: res => { invalidate(); showToast(`APISIX sync: ${res.created ?? 0} created, ${res.updated ?? 0} updated, ${res.deprecated ?? 0} deprecated`) }, onError: (err: Error) => showToast(err.message) })
  const reconcile = useMutation({ mutationFn: (action: 'prune_deprecated'|'restore_deprecated') => api.reconcileEndpoints(action), onSuccess: res => { invalidate(); showToast(`Reconciled ${res.affected} deprecated endpoint(s)`) }, onError: (err: Error) => showToast(err.message) })

  const visible = useMemo(() => query.data?.filter(item => (filter === 'All endpoints' || (filter === 'Mappable endpoints' ? item.status !== 'Excluded' : filter === 'Deprecated' ? item.syncStatus === 'Deprecated' : item.status === filter)) && `${item.method} ${item.path} ${item.operation} ${item.resource} ${item.source || ''}`.toLowerCase().includes(search.toLowerCase())) || [], [query.data, search, filter])
  const selectableVisible = visible.filter(item => item.status !== 'Excluded')
  const unmapped = query.data?.filter(item => item.status === 'Unmapped').length || 0
  const deprecated = query.data?.filter(item => item.syncStatus === 'Deprecated').length || 0
  const selectedRows = query.data?.filter(item => selectedIds.includes(item.id)) || []
  const allVisibleSelected = selectableVisible.length > 0 && selectableVisible.every(item => selectedIds.includes(item.id))
  const bulkActions = resources.data?.find(item => item.name === bulkResource)?.tags || []
  const mappingActions = resources.data?.find(item => item.name === resource)?.tags || []
  const suggestActionForMethod = (verb: string, available: string[]) => {
    const map: Record<string, string[]> = { GET: ['read'], POST: ['write'], PUT: ['write'], PATCH: ['write'], DELETE: ['write'] }
    return (map[verb.toUpperCase()] || []).find(candidate => available.includes(candidate)) || available[0] || ''
  }
  const handleBulkResourceChange = (nextResource: string) => {
    setBulkResource(nextResource)
    const available = resources.data?.find(item => item.name === nextResource)?.tags || []
    setBulkAction(bulkMode === 'same' ? (available.includes('read') ? 'read' : available[0] || '') : '')
    const suggested: Record<string, string> = {}
    selectedRows.forEach(row => { suggested[row.id] = suggestActionForMethod(row.method, available) })
    setBulkPerEndpoint(suggested)
  }
  const perEndpointReady = !!bulkResource && selectedRows.length > 0 && selectedRows.every(row => !!bulkPerEndpoint[row.id])

  function toggleOne(id: string) { setSelectedIds(ids => ids.includes(id) ? ids.filter(item => item !== id) : [...ids, id]) }
  function toggleVisible() { setSelectedIds(ids => allVisibleSelected ? ids.filter(id => !selectableVisible.some(item => item.id === id)) : [...new Set([...ids, ...selectableVisible.map(item => item.id)])]) }

  return (
    <>
      <PageHeading
        eyebrow="Hybrid resource discovery"
        title="API Discovery"
        description="Discover routes via optional Apache APISIX Admin API, OpenAPI/Swagger, manual entry, or bulk import. Normalize, deduplicate, reconcile, and map to resource actions."
        action={
          <div className="flex flex-wrap items-center gap-2">
            <HelpTip
              title="Discover & map APIs"
              text="Register your backend HTTP endpoints, then map each endpoint to a canonical resource and action."
              steps={[
                'Click Import OpenAPI (URL or JSON), Bulk import routes, or Add endpoint.',
                'Select unmapped rows and click Map selected.',
                'Pick a singular snake_case Resource and Action (GET → read, POST/PUT/PATCH/DELETE → write).',
              ]}
              example={'GET    /api/dashboards/{id}  → dashboard : read\nPOST   /api/dashboards       → dashboard : write\nDELETE /api/dashboards/{id}  → dashboard : write'}
              tip="Login/health routes (/auth/*, /health/*) are automatically excluded from authorization mapping."
            />
            <Button onClick={() => setOpen('manual')}><Plus size={15} />Add endpoint</Button>
            <Button onClick={() => setOpen('bulkJson')}><FileJson size={15} />Bulk import</Button>
            <Button variant="primary" onClick={() => setOpen('import')}><UploadCloud size={15} />Import OpenAPI</Button>
          </div>
        }
      />

      <div className="mb-5 flex gap-2 border-b border-slate-200 dark:border-slate-700">
        {([['endpoints', 'Endpoints & Mapping'], ['apisix', 'Apache APISIX (Optional)'], ['history', 'Sync History']] as [Tab, string][]).map(([id, label]) => (
          <button key={id} onClick={() => setTab(id)} className={`border-b-2 px-4 py-2.5 text-xs font-semibold transition ${tab === id ? 'border-blue-600 text-blue-600' : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'}`}>{label}</button>
        ))}
      </div>

      {tab === 'endpoints' && (
        <>
          <div className="mb-5 grid gap-4 md:grid-cols-2">
            <div className="surface rounded-lg border border-emerald-200/80 p-4 dark:border-emerald-500/25">
              <div className="mb-2 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-bold"><Server size={16} className="text-emerald-600" />Option 1: With Gateway</div>
                <Badge tone="success">No app code changes</Badge>
              </div>
              <p className="mb-3 text-xs muted">Sync routes automatically from an API gateway (e.g., Apache APISIX Admin API) or bulk-import gateway routes. Enforcement runs at the gateway edge.</p>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="primary" onClick={() => setTab('apisix')}><Server size={13} />Configure / Sync Gateway</Button>
                <Button size="sm" onClick={() => setOpen('bulkJson')}><FileJson size={13} />Bulk Import Routes</Button>
              </div>
            </div>

            <div className="surface rounded-lg border border-blue-200/80 p-4 dark:border-blue-500/25">
              <div className="mb-2 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-bold"><Code2 size={16} className="text-blue-600" />Option 2: Without Gateway</div>
                <Badge tone="info">Backend setup required</Badge>
              </div>
              <p className="mb-3 text-xs muted">Import directly from your external application backend via OpenAPI URL/JSON, then apply <span className="font-mono">rbac_schema.sql</span> into your app DB and attach minimal auth/RBAC middleware.</p>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="primary" onClick={() => { setImportMode('url'); setOpen('import') }}><Globe size={13} />Import from Backend URL</Button>
                <Button size="sm" onClick={() => { setImportMode('json'); setOpen('import') }}><UploadCloud size={13} />Paste OpenAPI JSON</Button>
                <Button size="sm" onClick={() => setOpen('directGuide')}><ShieldCheck size={13} />Backend Code Guide</Button>
              </div>
            </div>
          </div>

          <div className="mb-5 flex flex-wrap items-center gap-3 rounded-lg border border-blue-100 bg-blue-50/60 px-5 py-4 dark:border-blue-500/20 dark:bg-blue-500/10">
            <FileJson size={20} className="text-blue-600" />
            <div>
              <p className="text-sm font-semibold">API coverage</p>
              <p className="text-xs muted">{query.data?.length || 0} discovered · {unmapped} unmapped · {deprecated} deprecated</p>
            </div>
            <div className="ml-auto flex gap-2">
              {deprecated > 0 && <Button size="sm" variant="danger" onClick={() => reconcile.mutate('prune_deprecated')}><Trash2 size={13} />Prune {deprecated} deprecated</Button>}
              <Badge tone={unmapped ? 'warning' : 'success'}>{unmapped ? 'Mapping required' : 'Fully mapped'}</Badge>
            </div>
          </div>

          <div className="surface overflow-hidden rounded-lg">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3 dark:border-slate-700">
              <div className="flex flex-wrap gap-2">
                <div className="relative"><Search size={15} className="absolute left-3 top-2.5 text-slate-400" /><input className="field w-64 pl-9" placeholder="Search paths, source, service" value={search} onChange={e => setSearch(e.target.value)} /></div>
                <select className="field w-48" value={filter} onChange={e => setFilter(e.target.value)}>
                  <option>Mappable endpoints</option><option>All endpoints</option><option>Mapped</option><option>Unmapped</option><option>Deprecated</option><option>Excluded</option>
                </select>
              </div>
              <div className="flex items-center gap-2">
                {selectedIds.length > 0 && <span className="text-xs muted">{selectedIds.length} selected</span>}
                <Button size="sm" variant="primary" disabled={!selectedIds.length} onClick={() => { setBulkResource(''); setBulkAction(''); setBulkPerEndpoint({}); setBulkMode('per-endpoint'); setOpen('bulk') }}><Link2 size={14} />Map selected</Button>
              </div>
            </div>
            {query.isLoading ? <div className="p-5"><Loading /></div> : query.isError ? <ErrorState message={query.error.message} retry={() => query.refetch()} /> : visible.length === 0 ? <EmptyState icon={Search} title="No endpoints found" description="Import an OpenAPI contract, sync APISIX routes, or register endpoints manually." /> : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[820px]">
                  <thead className="bg-slate-50 dark:bg-[#14233a]">
                    <tr>
                      <th className="px-4 py-3 text-left"><input type="checkbox" className="accent-blue-600" checked={allVisibleSelected} disabled={!selectableVisible.length} onChange={toggleVisible} /></th>
                      {['Method', 'Endpoint', 'Source', 'Resource → Action', 'Status', ''].map(label => <th key={label} className="table-head px-4 py-3">{label}</th>)}
                    </tr>
                  </thead>
                  <tbody>
                    {visible.map(item => (
                      <tr key={item.id} className="border-t border-slate-100 dark:border-slate-700">
                        <td className="px-4 py-3">{item.status === 'Excluded' ? '—' : <input type="checkbox" className="accent-blue-600" checked={selectedIds.includes(item.id)} onChange={() => toggleOne(item.id)} />}</td>
                        <td className="px-4 py-3"><span className={`rounded px-2 py-1 font-mono text-[11px] font-bold ${item.method === 'GET' ? 'bg-blue-50 text-blue-700' : item.method === 'DELETE' ? 'bg-red-50 text-red-700' : 'bg-cyan-50 text-cyan-700'}`}>{item.method}</span></td>
                        <td className="px-4 py-3"><span className="block font-mono text-xs">{item.path}</span><span className="block text-[11px] muted">{item.operation}</span></td>
                        <td className="px-4 py-3 text-xs"><Badge tone="info">{item.source || 'manual'}</Badge></td>
                        <td className="px-4 py-3 text-xs">{item.resource ? `${item.resource} → ${item.action}` : '—'}</td>
                        <td className="px-4 py-3"><div className="flex gap-1"><Badge tone={statusTone(item.status)}>{item.status}</Badge>{item.syncStatus === 'Deprecated' && <Badge tone="danger">Deprecated</Badge>}</div></td>
                        <td className="px-4 py-3 text-right">{item.status === 'Excluded' ? <span className="text-xs muted">Excluded</span> : <Button size="sm" onClick={() => { setSelected(item); setResource(item.resource); setAction(item.action); setOpen('map') }}><Link2 size={14} />{item.status === 'Mapped' ? 'Edit' : 'Map'}</Button>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}

      {tab === 'apisix' && (
        <div className="surface max-w-2xl space-y-5 rounded-lg p-6">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-bold"><Server size={17} className="text-blue-600" />Apache APISIX Admin API (Optional)</div>
            <Badge tone={apisixEnabled ? 'success' : 'neutral'}>{apisixEnabled ? 'Enabled' : 'Disabled'}</Badge>
          </div>
          <p className="text-xs muted">Connect APISIX to discover routes, services, and HTTP methods automatically. This integration is optional; OpenAPI and manual registration work independently.</p>
          <label className="flex items-center gap-2 text-xs font-medium"><input type="checkbox" className="accent-blue-600" checked={apisixEnabled} onChange={e => setApisixEnabled(e.target.checked)} />Enable APISIX Route Discovery</label>
          <Field label="APISIX Admin URL"><input className="field" placeholder="http://apisix:9180" value={apisixUrl} onChange={e => setApisixUrl(e.target.value)} /></Field>
          <Field label="Admin API Key (encrypted at rest)"><input type="password" autoComplete="new-password" className="field" placeholder={apisixQ.data?.hasApiKey ? 'Leave blank to keep existing key' : 'X-API-KEY'} value={apisixKey} onChange={e => setApisixKey(e.target.value)} /></Field>
          <label className="flex items-center gap-2 text-xs font-medium"><input type="checkbox" className="accent-blue-600" checked={apisixVerifyTls} onChange={e => setApisixVerifyTls(e.target.checked)} />Verify TLS certificates</label>
          {apisixTestResult && <p className={`text-xs font-medium ${apisixTestResult.success ? 'text-emerald-700' : 'text-red-700'}`}>{apisixTestResult.message}</p>}
          <div className="flex flex-wrap gap-2 border-t border-slate-100 pt-4 dark:border-slate-700">
            <Button variant="primary" onClick={() => saveApisix.mutate()} disabled={saveApisix.isPending}>Save Config</Button>
            <Button onClick={() => testApisix.mutate()} disabled={testApisix.isPending}>Test Connection</Button>
            <Button onClick={() => syncApisix.mutate()} disabled={syncApisix.isPending}><RefreshCw size={14} className={syncApisix.isPending ? 'animate-spin' : ''} />Sync Routes Now</Button>
          </div>
        </div>
      )}

      {tab === 'history' && (
        <div className="surface overflow-hidden rounded-lg">
          <div className="flex items-center gap-2 border-b border-slate-100 px-5 py-4 text-sm font-bold dark:border-slate-700"><History size={16} className="text-blue-600" />Discovery Synchronization History</div>
          {!historyQ.data?.length ? <p className="p-6 text-center text-xs muted">No discovery runs recorded yet.</p> : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[680px]">
                <thead className="bg-slate-50 dark:bg-[#14233a]">
                  <tr>{['Time', 'Source', 'Status', 'Discovered', 'Created', 'Updated', 'Deprecated', 'Duration'].map(h => <th key={h} className="table-head px-4 py-3">{h}</th>)}</tr>
                </thead>
                <tbody>
                  {historyQ.data.map(r => (
                    <tr key={r.id} className="border-t border-slate-100 text-xs dark:border-slate-700">
                      <td className="px-4 py-3 muted">{new Date(r.createdAt).toLocaleString()}</td>
                      <td className="px-4 py-3 font-semibold uppercase">{r.source}</td>
                      <td className="px-4 py-3"><Badge tone={r.status === 'Success' ? 'success' : 'danger'}>{r.status}</Badge></td>
                      <td className="px-4 py-3 tabular-nums">{r.discovered}</td>
                      <td className="px-4 py-3 tabular-nums text-emerald-700">{r.created}</td>
                      <td className="px-4 py-3 tabular-nums text-blue-700">{r.updated}</td>
                      <td className="px-4 py-3 tabular-nums text-amber-700">{r.deprecated}</td>
                      <td className="px-4 py-3 muted">{r.durationMs} ms</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      <Dialog open={open === 'manual'} onOpenChange={() => setOpen(null)} title="Register endpoint" description="Add an operation manually.">
        <form className="space-y-4" onSubmit={e => { e.preventDefault(); create.mutate({ appId, method, path, operation }) }}>
          <div className="grid grid-cols-[110px_1fr] gap-3">
            <Field label="Method"><select className="field" value={method} onChange={e => setMethod(e.target.value)}>{['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map(m => <option key={m}>{m}</option>)}</select></Field>
            <Field label="Path"><input required pattern="/.*" className="field" placeholder="/v1/invoices/{id}" value={path} onChange={e => setPath(e.target.value)} /></Field>
          </div>
          <Field label="Operation name"><input required className="field" placeholder="View invoice" value={operation} onChange={e => setOperation(e.target.value)} /></Field>
          <div className="flex justify-end gap-2"><Button type="button" onClick={() => setOpen(null)}>Cancel</Button><Button type="submit" variant="primary" disabled={create.isPending}>Register</Button></div>
        </form>
      </Dialog>

      <Dialog open={open === 'import'} onOpenChange={() => setOpen(null)} title="Import without Gateway (Direct Backend)" description="Fetch OpenAPI directly from your external backend URL or paste an OpenAPI/Swagger JSON contract. HTTP verbs auto-map (GET=read, POST/PUT/PATCH/DELETE=write).">
        <div className="space-y-4">
          <div className="flex gap-2">
            <Button size="sm" variant={importMode === 'url' ? 'primary' : 'secondary'} onClick={() => setImportMode('url')}><Globe size={13} />Fetch from Backend URL</Button>
            <Button size="sm" variant={importMode === 'json' ? 'primary' : 'secondary'} onClick={() => setImportMode('json')}><UploadCloud size={13} />Paste OpenAPI JSON</Button>
          </div>
          {importMode === 'url' ? (
            <>
              <Field label="Backend OpenAPI URL" hint="Must return valid OpenAPI/Swagger JSON (e.g. https://api.example.com/openapi.json).">
                <input className="field font-mono text-xs" placeholder="https://api.example.com/openapi.json" value={specUrl} onChange={e => setSpecUrl(e.target.value)} />
              </Field>
              <label className="flex items-center gap-2 text-xs font-medium"><input type="checkbox" className="accent-blue-600" checked={specVerifyTls} onChange={e => setSpecVerifyTls(e.target.checked)} />Verify TLS certificates</label>
              <div className="flex justify-end gap-2">
                <Button onClick={() => setOpen(null)}>Cancel</Button>
                <Button variant="primary" disabled={!specUrl.trim() || importSpecUrl.isPending} onClick={() => importSpecUrl.mutate()}>{importSpecUrl.isPending ? 'Fetching...' : 'Fetch & Import'}</Button>
              </div>
            </>
          ) : (
            <>
              <Field label="OpenAPI JSON"><textarea className="textarea min-h-48 font-mono text-xs" placeholder='{"openapi":"3.0.0","paths":{"/v1/items":{"get":{"summary":"List items"}}}}' value={spec} onChange={e => setSpec(e.target.value)} /></Field>
              <div className="flex justify-end gap-2"><Button onClick={() => setOpen(null)}>Cancel</Button><Button variant="primary" disabled={!spec.trim() || importSpec.isPending} onClick={() => importSpec.mutate()}>{importSpec.isPending ? 'Importing...' : 'Import endpoints'}</Button></div>
            </>
          )}
        </div>
      </Dialog>

      <Dialog open={open === 'directGuide'} onOpenChange={() => setOpen(null)} title="Direct Backend Integration (Without Gateway)" description="Minimal setup to integrate the RBAC schema directly inside your external application DB with auth, roles, and permissions." wide>
        <div className="space-y-5 text-xs">
          <div className="rounded-lg border border-blue-200 bg-blue-50/50 p-3 dark:border-blue-500/20 dark:bg-blue-500/10">
            <p className="font-semibold text-blue-900 dark:text-blue-200">Step 1: Load RBAC Schema into Your Existing App Database</p>
            <p className="mt-1 muted">Works with any backend language on PostgreSQL. Creates an isolated <span className="font-mono">rbac.*</span> schema so tables never collide with your application tables.</p>
            <div className="relative mt-2">
              <pre className="overflow-x-auto rounded-md bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-slate-100">{DB_SCHEMA_SNIPPET}</pre>
              <Button size="sm" className="absolute right-2 top-2" onClick={() => copySnippet(DB_SCHEMA_SNIPPET, 'DB schema snippet')}><Copy size={12} />Copy</Button>
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-700">
            <p className="font-semibold">Step 2: Add Minimal Auth + Role &amp; Permission Middleware</p>
            <p className="mt-1 muted">Validate the Bearer JWT, enforce <span className="font-mono">read</span> / <span className="font-mono">write</span> permissions, and fail closed (<span className="font-mono">401/403/503</span>).</p>
            <div className="relative mt-2">
              <pre className="overflow-x-auto rounded-md bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-slate-100">{MIDDLEWARE_PUSH_SNIPPET}</pre>
              <Button size="sm" className="absolute right-2 top-2" onClick={() => copySnippet(MIDDLEWARE_PUSH_SNIPPET, 'Middleware snippet')}><Copy size={12} />Copy</Button>
            </div>
          </div>

          <div className="flex justify-end">
            <Button variant="primary" onClick={() => setOpen(null)}>Done</Button>
          </div>
        </div>
      </Dialog>

      <Dialog open={open === 'bulkJson'} onOpenChange={() => setOpen(null)} title="Bulk Endpoint Import" description="Paste a JSON array of endpoints to normalize, deduplicate, and import.">
        <div className="space-y-4">
          <Field label="Endpoints JSON"><textarea className="textarea min-h-44 font-mono text-xs" placeholder='[{"method":"GET","path":"/v1/orders","operation":"List orders","serviceName":"orders"}]' value={bulkJson} onChange={e => setBulkJson(e.target.value)} /></Field>
          <div className="flex justify-end gap-2"><Button onClick={() => setOpen(null)}>Cancel</Button><Button variant="primary" disabled={!bulkJson.trim() || importBulkJson.isPending} onClick={() => importBulkJson.mutate()}>Bulk Import</Button></div>
        </div>
      </Dialog>

      <Dialog open={open === 'map'} onOpenChange={() => setOpen(null)} title="Map endpoint" description={selected ? `${selected.method} ${selected.path}` : undefined}>
        <div className="space-y-4">
          <Field label="Resource"><select className="field" value={resource} onChange={e => { setResource(e.target.value); setAction('') }}><option value="">Choose a resource</option>{resources.data?.map(item => <option key={item.id}>{item.name}</option>)}</select></Field>
          <Field label="Action"><select className="field" value={action} onChange={e => setAction(e.target.value)} disabled={!resource}><option value="">Choose an action</option>{mappingActions.map(item => <option key={item}>{item}</option>)}</select></Field>
          <div className="flex justify-end gap-2"><Button onClick={() => setOpen(null)}>Cancel</Button><Button variant="primary" disabled={!resource || !action || map.isPending} onClick={() => map.mutate()}><Check size={15} />Save mapping</Button></div>
        </div>
      </Dialog>

      <Dialog open={open === 'bulk'} onOpenChange={() => setOpen(null)} title={`Map ${selectedIds.length} endpoints`} description="Choose one resource and assign either per-endpoint actions (auto-matched by HTTP method) or the same action for all." wide>
        <div className="space-y-4">
          <div className="flex gap-2">
            <Button size="sm" variant={bulkMode === 'per-endpoint' ? 'primary' : 'secondary'} onClick={() => setBulkMode('per-endpoint')}>Per-endpoint actions (recommended)</Button>
            <Button size="sm" variant={bulkMode === 'same' ? 'primary' : 'secondary'} onClick={() => {
              setBulkMode('same')
              if (bulkResource && !bulkAction && bulkActions.length > 0) {
                setBulkAction(bulkActions.includes('read') ? 'read' : bulkActions[0])
              }
            }}>Same action for all</Button>
          </div>

          <Field label="Resource">
            <select className="field" value={bulkResource} onChange={e => handleBulkResourceChange(e.target.value)}>
              <option value="">Choose a resource</option>
              {resources.data?.map(item => <option key={item.id}>{item.name}</option>)}
            </select>
          </Field>

          {bulkMode === 'per-endpoint' ? (
            <div className="max-h-60 divide-y divide-slate-100 overflow-y-auto rounded-md border border-slate-200 dark:divide-slate-700 dark:border-slate-700">
              {selectedRows.map(item => (
                <div key={item.id} className="flex items-center justify-between gap-3 px-3 py-2 text-xs">
                  <div className="flex min-w-0 items-center gap-2">
                    <span className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px] font-bold ${item.method === 'GET' ? 'bg-blue-50 text-blue-700' : item.method === 'DELETE' ? 'bg-red-50 text-red-700' : 'bg-cyan-50 text-cyan-700'}`}>{item.method}</span>
                    <span className="truncate font-mono">{item.path}</span>
                  </div>
                  <select
                    className="field h-8 w-36 shrink-0 text-xs"
                    disabled={!bulkResource}
                    value={bulkPerEndpoint[item.id] || ''}
                    onChange={e => setBulkPerEndpoint(cur => ({ ...cur, [item.id]: e.target.value }))}
                  >
                    <option value="">Choose action</option>
                    {bulkActions.map(act => <option key={act} value={act}>{act}</option>)}
                  </select>
                </div>
              ))}
            </div>
          ) : (
            <>
              <div className="max-h-32 overflow-y-auto rounded-md border border-slate-200 p-3 text-xs dark:border-slate-700">
                {selectedRows.map(item => <div key={item.id} className="py-1 font-mono">{item.method} {item.path}</div>)}
              </div>
              <Field label="Action" hint={bulkResource && !bulkActions.length ? 'This resource has no actions defined yet.' : !bulkAction ? 'Choose an action to enable bulk mapping.' : undefined}>
                <select className="field" value={bulkAction} onChange={e => setBulkAction(e.target.value)} disabled={!bulkResource || !bulkActions.length}>
                  <option value="">Choose an action</option>
                  {bulkActions.map(item => <option key={item} value={item}>{item}</option>)}
                </select>
              </Field>
            </>
          )}

          <div className="flex justify-end gap-2">
            <Button onClick={() => setOpen(null)}>Cancel</Button>
            {bulkMode === 'per-endpoint' ? (
              <Button variant="primary" disabled={!perEndpointReady || bulkMulti.isPending} onClick={() => bulkMulti.mutate()}><Check size={15} />{bulkMulti.isPending ? 'Mapping...' : `Map ${selectedIds.length} endpoints`}</Button>
            ) : (
              <Button variant="primary" disabled={!bulkResource || !bulkAction || bulk.isPending} onClick={() => bulk.mutate()}><Check size={15} />{bulk.isPending ? 'Mapping...' : `Map ${selectedIds.length} endpoints`}</Button>
            )}
          </div>
        </div>
      </Dialog>
    </>
  )
}
