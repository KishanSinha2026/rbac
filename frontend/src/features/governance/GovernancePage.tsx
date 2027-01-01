import { useCallback, useEffect, useState } from 'react'
import { KeyRound, Link2, Plus, RefreshCw, Trash2, Webhook, Zap } from 'lucide-react'
import { Badge, Button, Dialog, Field, PageHeading } from '../../components/ui'
import { useUI } from '../../app/store'
import { api } from '../../lib/api'
import type {
  LifecycleOutboxRecord,
  LifecycleOutboxSummary,
  LifecycleWebhookRecord,
  RecordItem,
  RevokedTokenRecord,
  RolePolicyLinkRecord,
  ServiceAccountRecord,
} from '../../lib/types'

type Tab = 'service-accounts'|'tokens'|'role-policies'|'webhooks'

export function GovernancePage() {
  const { showToast, appId } = useUI()
  const activeAppId = appId && appId !== 'global' ? appId : 'primary'
  const [tab, setTab] = useState<Tab>('service-accounts')

  const [serviceAccounts, setServiceAccounts] = useState<ServiceAccountRecord[]>([])
  const [revokedTokens, setRevokedTokens] = useState<RevokedTokenRecord[]>([])
  const [webhooks, setWebhooks] = useState<LifecycleWebhookRecord[]>([])
  const [outboxItems, setOutboxItems] = useState<LifecycleOutboxRecord[]>([])
  const [outboxSummary, setOutboxSummary] = useState<LifecycleOutboxSummary>({ Pending: 0, Processing: 0, Completed: 0, Failed: 0, total: 0 })
  const [outboxFilter, setOutboxFilter] = useState<string>('')
  const [outboxBusy, setOutboxBusy] = useState(false)
  const [roles, setRoles] = useState<RecordItem[]>([])
  const [policies, setPolicies] = useState<RecordItem[]>([])
  const [selectedRoleId, setSelectedRoleId] = useState('')
  const [roleLinks, setRoleLinks] = useState<RolePolicyLinkRecord[]>([])
  const [attachPolicyId, setAttachPolicyId] = useState('')

  // Dialogs & secret reveal
  const [saOpen, setSaOpen] = useState(false)
  const [saName, setSaName] = useState('')
  const [saDesc, setSaDesc] = useState('')
  const [saAud, setSaAud] = useState('')
  const [saScopes, setSaScopes] = useState('')
  const [saWorkloadIss, setSaWorkloadIss] = useState('')
  const [saWorkloadSub, setSaWorkloadSub] = useState('')
  const [revealedSecret, setRevealedSecret] = useState<{ clientId: string; secret: string } | null>(null)

  const [exAud, setExAud] = useState('api:service')
  const [exScope, setExScope] = useState('')
  const [exTtl, setExTtl] = useState('300')
  const [exResult, setExResult] = useState<Record<string, unknown> | null>(null)
  const [introspectInput, setIntrospectInput] = useState('')
  const [introspectResult, setIntrospectResult] = useState<Record<string, unknown> | null>(null)
  const [revokeJti, setRevokeJti] = useState('')

  const [whOpen, setWhOpen] = useState(false)
  const [whName, setWhName] = useState('')
  const [whUrl, setWhUrl] = useState('')
  const [whEvents, setWhEvents] = useState('user.revoked,grant.revoked,policy.updated,token.revoked')
  const [whSecret, setWhSecret] = useState('')

  const loadAll = useCallback(async () => {
    try {
      const [sas, toks, whs, rList, pList, obList, obSum] = await Promise.all([
        api.listServiceAccounts(),
        api.listRevokedTokens(),
        api.listWebhooks(),
        api.list('roles', activeAppId),
        api.list('policies', activeAppId),
        api.listLifecycleOutbox(activeAppId, outboxFilter || undefined).catch(() => []),
        api.lifecycleOutboxSummary(activeAppId).catch(() => ({ Pending: 0, Processing: 0, Completed: 0, Failed: 0, total: 0 })),
      ])
      setServiceAccounts(sas)
      setRevokedTokens(toks)
      setWebhooks(whs)
      setRoles(rList)
      setPolicies(pList)
      setOutboxItems(obList as unknown as LifecycleOutboxRecord[])
      setOutboxSummary(obSum)
      if (!selectedRoleId && rList.length > 0) setSelectedRoleId(rList[0].id)
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Unable to load governance data')
    }
  }, [activeAppId, outboxFilter, selectedRoleId, showToast])

  useEffect(() => {
    void loadAll()
  }, [loadAll])

  useEffect(() => {
    if (!selectedRoleId) return
    api.listRolePolicies(selectedRoleId).then(setRoleLinks).catch(() => setRoleLinks([]))
  }, [selectedRoleId])

  async function createSA() {
    try {
      const created = await api.createServiceAccount({
        name: saName,
        description: saDesc,
        allowedAudiences: saAud.split(/[,\s]+/).filter(Boolean),
        oauthScopes: saScopes.split(/[,\s]+/).filter(Boolean),
        workloadIssuer: saWorkloadIss || null,
        workloadSubject: saWorkloadSub || null,
      })
      setSaOpen(false)
      setSaName(''); setSaDesc(''); setSaAud(''); setSaScopes(''); setSaWorkloadIss(''); setSaWorkloadSub('')
      if (created.clientSecret) setRevealedSecret({ clientId: created.clientId, secret: created.clientSecret })
      showToast('Service account created')
      await loadAll()
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Unable to create service account')
    }
  }

  async function rotateSA(id: string) {
    try {
      const res = await api.rotateServiceAccountSecret(id)
      setRevealedSecret({ clientId: res.clientId, secret: res.clientSecret })
      showToast('Client secret rotated')
      await loadAll()
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Unable to rotate secret')
    }
  }

  async function runExchange() {
    try {
      const res = await api.exchangeToken({ audience: exAud, scope: exScope, ttlSeconds: Number(exTtl) || 300 })
      setExResult(res)
      setIntrospectInput(res.access_token)
      setRevokeJti(res.jti)
      showToast('Exchanged scoped token issued')
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Token exchange failed')
    }
  }

  async function runIntrospect() {
    try {
      setIntrospectResult(await api.introspectToken(introspectInput))
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Introspection failed')
    }
  }

  async function runRevokeToken() {
    try {
      await api.revokeToken(revokeJti)
      setRevokeJti('')
      showToast('Token JTI revoked immediately')
      await loadAll()
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Revocation failed')
    }
  }

  async function attachPolicy() {
    if (!selectedRoleId || !attachPolicyId) return
    try {
      await api.attachRolePolicy(selectedRoleId, attachPolicyId)
      setAttachPolicyId('')
      setRoleLinks(await api.listRolePolicies(selectedRoleId))
      showToast('Policy attached to role')
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Unable to attach policy')
    }
  }

  async function detachPolicy(policyId: string) {
    try {
      await api.detachRolePolicy(selectedRoleId, policyId)
      setRoleLinks(await api.listRolePolicies(selectedRoleId))
      showToast('Policy detached from role')
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Unable to detach policy')
    }
  }

  async function createHook() {
    try {
      await api.createWebhook({
        name: whName,
        url: whUrl,
        events: whEvents.split(',').map(s => s.trim()).filter(Boolean),
        signingSecret: whSecret,
        enabled: true,
      })
      setWhOpen(false); setWhName(''); setWhUrl(''); setWhSecret('')
      showToast('Lifecycle webhook registered')
      await loadAll()
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Unable to create webhook')
    }
  }

  return (
    <>
      <PageHeading
        eyebrow="Access Control"
        title="Enterprise Governance"
        description="Manage service accounts, RFC 8693 token exchange, role-policy attachments, and lifecycle webhooks."
      />

      <div className="mb-5 flex flex-wrap gap-2 border-b border-slate-200 dark:border-slate-700">
        {([
          ['service-accounts', 'Service Accounts'],
          ['tokens', 'Token Exchange & Revocation'],
          ['role-policies', 'Role ↔ Policy Links'],
          ['webhooks', 'Lifecycle Webhooks'],
        ] as [Tab, string][]).map(([key, label]) => (
          <button
            key={key}
            onClick={() => setTab(key)}
            className={`border-b-2 px-4 py-2.5 text-xs font-semibold transition-colors ${tab === key ? 'border-blue-600 text-blue-600' : 'border-transparent text-slate-500 hover:text-slate-800 dark:text-slate-400'}`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'service-accounts' && (
        <div className="space-y-4">
          <div className="flex justify-end"><Button variant="primary" onClick={() => setSaOpen(true)}><Plus size={14} /> New service account</Button></div>
          <div className="surface overflow-x-auto rounded-lg">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-100 text-[11px] uppercase tracking-wider muted dark:border-slate-800">
                <tr>
                  <th className="px-4 py-3">Name</th>
                  <th className="px-4 py-3">Client ID</th>
                  <th className="px-4 py-3">Audiences</th>
                  <th className="px-4 py-3">OAuth Scopes</th>
                  <th className="px-4 py-3">Workload Identity</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {serviceAccounts.length === 0 ? <tr><td colSpan={6} className="px-4 py-10 text-center muted">No service accounts yet.</td></tr> : serviceAccounts.map(sa => (
                  <tr key={sa.id}>
                    <td className="px-4 py-3 font-semibold">{sa.name}</td>
                    <td className="px-4 py-3 font-mono">{sa.clientId}</td>
                    <td className="px-4 py-3">{sa.allowedAudiences.join(', ') || 'Any'}</td>
                    <td className="px-4 py-3 font-mono text-[11px]">{sa.oauthScopes.join(' ') || '—'}</td>
                    <td className="px-4 py-3 text-[11px] muted">{sa.workloadIssuer ? `${sa.workloadIssuer} (${sa.workloadSubject || '*'})` : 'Client Secret'}</td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex gap-1">
                        <Button size="sm" variant="secondary" onClick={() => void rotateSA(sa.id)}><RefreshCw size={13} /> Rotate</Button>
                        <Button size="icon" variant="ghost" onClick={() => void api.deleteServiceAccount(sa.id).then(loadAll)}><Trash2 size={14} className="text-red-500" /></Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'tokens' && (
        <div className="grid gap-5 lg:grid-cols-2">
          <div className="surface rounded-lg p-5 space-y-4">
            <h2 className="flex items-center gap-2 text-sm font-bold"><KeyRound size={16} className="text-blue-600" /> RFC 8693 Token Exchange</h2>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Target audience"><input className="field" value={exAud} onChange={e => setExAud(e.target.value)} /></Field>
              <Field label="TTL (seconds, max 900)"><input type="number" min={60} max={900} className="field" value={exTtl} onChange={e => setExTtl(e.target.value)} /></Field>
              <div className="sm:col-span-2"><Field label="Narrowed scopes (space-separated)"><input className="field" value={exScope} onChange={e => setExScope(e.target.value)} placeholder="e.g. openid repo:read" /></Field></div>
            </div>
            <Button variant="primary" size="sm" onClick={() => void runExchange()}><Zap size={14} /> Exchange current token</Button>
            {exResult && <pre className="overflow-x-auto rounded-md bg-slate-950 p-3 text-[11px] text-emerald-300">{JSON.stringify(exResult, null, 2)}</pre>}
          </div>

          <div className="surface rounded-lg p-5 space-y-4">
            <h2 className="text-sm font-bold">Introspect & Revoke Token (JTI)</h2>
            <div className="flex gap-2">
              <input className="field" value={introspectInput} onChange={e => setIntrospectInput(e.target.value)} placeholder="Paste exchanged/delegated JWT" />
              <Button size="sm" onClick={() => void runIntrospect()} disabled={!introspectInput}>Introspect</Button>
            </div>
            {introspectResult && <pre className="overflow-x-auto rounded-md bg-slate-950 p-3 text-[11px] text-cyan-300">{JSON.stringify(introspectResult, null, 2)}</pre>}
            <div className="flex gap-2 border-t border-slate-100 pt-4 dark:border-slate-800">
              <input className="field" value={revokeJti} onChange={e => setRevokeJti(e.target.value)} placeholder="Token JTI to revoke" />
              <Button variant="danger" size="sm" onClick={() => void runRevokeToken()} disabled={!revokeJti}>Revoke JTI</Button>
            </div>
            <div className="space-y-1 text-xs">
              {revokedTokens.slice(0, 6).map(t => (
                <div key={t.id} className="flex items-center justify-between rounded bg-slate-50 px-3 py-1.5 dark:bg-slate-800/60">
                  <span className="font-mono">{t.jti}</span>
                  <span className="muted">by {t.revokedBy}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {tab === 'role-policies' && (
        <div className="surface rounded-lg p-6 space-y-4">
          <div className="flex flex-wrap items-end gap-3">
            <Field label="Select role">
              <select className="field min-w-[220px]" value={selectedRoleId} onChange={e => setSelectedRoleId(e.target.value)}>
                {roles.map(r => <option key={r.id} value={r.id}>{r.name}</option>)}
              </select>
            </Field>
            <Field label="Attach existing policy">
              <select className="field min-w-[220px]" value={attachPolicyId} onChange={e => setAttachPolicyId(e.target.value)}>
                <option value="">Choose policy...</option>
                {policies.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
              </select>
            </Field>
            <Button variant="primary" size="sm" onClick={() => void attachPolicy()} disabled={!attachPolicyId}><Link2 size={14} /> Attach</Button>
          </div>
          <div className="divide-y divide-slate-100 dark:divide-slate-800">
            {roleLinks.length === 0 ? <p className="py-6 text-xs muted">No policies attached to this role yet.</p> : roleLinks.map(link => (
              <div key={link.id} className="flex items-center justify-between py-3 text-xs">
                <div>
                  <span className="font-semibold">{link.name}</span>
                  <Badge tone={link.effect === 'Deny' ? 'danger' : 'success'} >{link.effect}</Badge>
                  <span className="ml-2 muted">({link.attachmentType === 'm2m' ? 'shared M2M link' : 'direct role_id'})</span>
                </div>
                {link.attachmentType === 'm2m' && (
                  <Button size="sm" variant="ghost" onClick={() => void detachPolicy(link.id)}><Trash2 size={13} className="text-red-500" /> Detach</Button>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'webhooks' && (
        <div className="space-y-6">
          <div className="flex justify-end"><Button variant="primary" onClick={() => setWhOpen(true)}><Webhook size={14} /> Add webhook</Button></div>
          <div className="surface overflow-x-auto rounded-lg">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-100 text-[11px] uppercase tracking-wider muted dark:border-slate-800">
                <tr><th className="px-4 py-3">Name</th><th className="px-4 py-3">URL</th><th className="px-4 py-3">Events</th><th className="px-4 py-3">Last delivery</th><th className="px-4 py-3 text-right">Actions</th></tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {webhooks.length === 0 ? <tr><td colSpan={5} className="px-4 py-10 text-center muted">No lifecycle webhooks configured.</td></tr> : webhooks.map(w => (
                  <tr key={w.id}>
                    <td className="px-4 py-3 font-semibold">{w.name}</td>
                    <td className="px-4 py-3 font-mono text-[11px]">{w.url}</td>
                    <td className="px-4 py-3">{w.events.join(', ')}</td>
                    <td className="px-4 py-3">{w.lastStatus ? <Badge tone={w.lastStatus === 'Success' ? 'success' : 'danger'}>{w.lastStatus}: {w.lastMessage}</Badge> : '—'}</td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex gap-1">
                        <Button size="sm" variant="secondary" onClick={() => void api.testWebhook(w.id).then(res => { showToast(res.success ? 'Webhook test succeeded' : res.message); return loadAll() })}>Test</Button>
                        <Button size="icon" variant="ghost" onClick={() => void api.deleteWebhook(w.id).then(loadAll)}><Trash2 size={14} className="text-red-500" /></Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold">Lifecycle Delivery Outbox</h3>
                <p className="text-xs muted">Durable retries for upstream IdP logouts, broker cleanups, and webhook deliveries.</p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone="warning">Pending: {outboxSummary.Pending}</Badge>
                <Badge tone="info">Processing: {outboxSummary.Processing}</Badge>
                <Badge tone="success">Completed: {outboxSummary.Completed}</Badge>
                <Badge tone="danger">Failed: {outboxSummary.Failed}</Badge>
                <select className="field py-1 text-xs" value={outboxFilter} onChange={e => setOutboxFilter(e.target.value)} aria-label="Filter outbox status">
                  <option value="">All statuses</option>
                  <option value="Pending">Pending</option>
                  <option value="Processing">Processing</option>
                  <option value="Completed">Completed</option>
                  <option value="Failed">Failed</option>
                </select>
                <Button size="sm" variant="secondary" disabled={outboxBusy} onClick={() => {
                  setOutboxBusy(true)
                  void api.processLifecycleOutbox(activeAppId, false)
                    .then(res => { showToast(`Processed ${res.processed} (${res.completed} completed, ${res.failed} failed)`); return loadAll() })
                    .catch(err => showToast(err instanceof Error ? err.message : 'Outbox processing failed'))
                    .finally(() => setOutboxBusy(false))
                }}><RefreshCw size={13} /> Process pending</Button>
              </div>
            </div>
            <div className="surface overflow-x-auto rounded-lg">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-100 text-[11px] uppercase tracking-wider muted dark:border-slate-800">
                  <tr><th className="px-4 py-3">Event</th><th className="px-4 py-3">Target</th><th className="px-4 py-3">Status</th><th className="px-4 py-3">Attempts</th><th className="px-4 py-3">Last error</th><th className="px-4 py-3 text-right">Actions</th></tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {outboxItems.length === 0 ? <tr><td colSpan={6} className="px-4 py-8 text-center muted">No lifecycle outbox operations recorded.</td></tr> : outboxItems.map(item => (
                    <tr key={item.id}>
                      <td className="px-4 py-3 font-mono text-[11px]">{item.eventType}</td>
                      <td className="px-4 py-3 font-mono text-[11px]">{item.targetSystem}:{item.targetRef}</td>
                      <td className="px-4 py-3">
                        <Badge tone={item.status === 'Completed' ? 'success' : item.status === 'Failed' ? 'danger' : item.status === 'Processing' ? 'info' : 'warning'}>{item.status}</Badge>
                      </td>
                      <td className="px-4 py-3">{item.attempts}/{item.maxAttempts}</td>
                      <td className="px-4 py-3 max-w-xs truncate muted">{item.lastError || '—'}</td>
                      <td className="px-4 py-3 text-right">
                        {(item.status === 'Failed' || item.status === 'Pending') && (
                          <Button size="sm" variant="secondary" disabled={outboxBusy} onClick={() => {
                            setOutboxBusy(true)
                            void api.retryLifecycleOutboxEntry(item.id, activeAppId)
                              .then(() => { showToast('Manual retry executed'); return loadAll() })
                              .catch(err => showToast(err instanceof Error ? err.message : 'Retry failed'))
                              .finally(() => setOutboxBusy(false))
                          }}><RefreshCw size={12} /> Retry</Button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      <Dialog open={saOpen} onOpenChange={setSaOpen} title="Create Service Account" footer={<><Button onClick={() => setSaOpen(false)}>Cancel</Button><Button variant="primary" onClick={() => void createSA()} disabled={!saName.trim()}>Create</Button></>}>
        <div className="grid gap-3">
          <Field label="Name"><input className="field" value={saName} onChange={e => setSaName(e.target.value)} /></Field>
          <Field label="Description"><input className="field" value={saDesc} onChange={e => setSaDesc(e.target.value)} /></Field>
          <Field label="Allowed audiences (comma-separated)"><input className="field" value={saAud} onChange={e => setSaAud(e.target.value)} placeholder="primary, billing-api" /></Field>
          <Field label="OAuth scopes (comma-separated)"><input className="field" value={saScopes} onChange={e => setSaScopes(e.target.value)} placeholder="orders:read, sync:run" /></Field>
          <Field label="Workload issuer (optional)"><input className="field" value={saWorkloadIss} onChange={e => setSaWorkloadIss(e.target.value)} placeholder="https://token.actions.githubusercontent.com" /></Field>
          <Field label="Workload subject (optional)"><input className="field" value={saWorkloadSub} onChange={e => setSaWorkloadSub(e.target.value)} placeholder="repo:org/repo:ref:refs/heads/main" /></Field>
        </div>
      </Dialog>

      <Dialog open={!!revealedSecret} onOpenChange={() => setRevealedSecret(null)} title="Copy Service Account Secret (Shown Once)" description="Store this secret securely now — it is stored only as a SHA-256 hash.">
        {revealedSecret && (
          <div className="space-y-3 text-xs">
            <div><span className="muted block">Client ID</span><code className="font-mono font-bold">{revealedSecret.clientId}</code></div>
            <div><span className="muted block">Client Secret</span><code className="block break-all rounded bg-slate-950 p-3 font-mono text-emerald-300">{revealedSecret.secret}</code></div>
          </div>
        )}
      </Dialog>

      <Dialog open={whOpen} onOpenChange={setWhOpen} title="Register Lifecycle Webhook" footer={<><Button onClick={() => setWhOpen(false)}>Cancel</Button><Button variant="primary" onClick={() => void createHook()} disabled={!whName.trim() || !whUrl.trim()}>Create webhook</Button></>}>
        <div className="grid gap-3">
          <Field label="Name"><input className="field" value={whName} onChange={e => setWhName(e.target.value)} /></Field>
          <Field label="Webhook URL"><input className="field" value={whUrl} onChange={e => setWhUrl(e.target.value)} placeholder="https://example.com/webhooks/nexyom" /></Field>
          <Field label="Events (comma-separated or *)"><input className="field" value={whEvents} onChange={e => setWhEvents(e.target.value)} /></Field>
          <Field label="HMAC signing secret (optional, encrypted)"><input type="password" className="field" value={whSecret} onChange={e => setWhSecret(e.target.value)} /></Field>
        </div>
      </Dialog>
    </>
  )
}
