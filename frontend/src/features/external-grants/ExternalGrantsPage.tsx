import { useCallback, useEffect, useState } from 'react'
import { CheckCircle2, KeyRound, Plus, ShieldBan, Trash2, XCircle, Zap } from 'lucide-react'
import { Badge, Button, Dialog, Field, PageHeading } from '../../components/ui'
import { useUI } from '../../app/store'
import { api } from '../../lib/api'
import type { ConnectorScopeRecord, ExternalGrantRecord } from '../../lib/types'

type Tab = 'grants'|'scopes'|'evaluator'

export function ExternalGrantsPage() {
  const { showToast } = useUI()
  const [tab, setTab] = useState<Tab>('grants')
  const [grants, setGrants] = useState<ExternalGrantRecord[]>([])
  const [scopes, setScopes] = useState<ConnectorScopeRecord[]>([])
  const [loading, setLoading] = useState(true)
  const [grantOpen, setGrantOpen] = useState(false)
  const [scopeOpen, setScopeOpen] = useState(false)

  // Grant form
  const [connector, setConnector] = useState('aws')
  const [principalType, setPrincipalType] = useState<'user'|'group'|'role'|'service_account'>('role')
  const [principalId, setPrincipalId] = useState('')
  const [scopeKey, setScopeKey] = useState('sts:assume_role')
  const [resourceBoundary, setResourceBoundary] = useState('*')
  const [oauthScopesText, setOauthScopesText] = useState('')
  const [effect, setEffect] = useState<'Allow'|'Deny'>('Allow')
  const [maxTtlSeconds, setMaxTtlSeconds] = useState('900')
  const [expiresInHours, setExpiresInHours] = useState('')
  const [tenantKey, setTenantKey] = useState('')

  // Scope form
  const [newScopeConnector, setNewScopeConnector] = useState('')
  const [newScopeKey, setNewScopeKey] = useState('')
  const [newScopeName, setNewScopeName] = useState('')
  const [newScopeDesc, setNewScopeDesc] = useState('')
  const [newScopeType, setNewScopeType] = useState<'read'|'write'|'admin'|'delegate'>('read')

  // Evaluator state
  const [evalSubject, setEvalSubject] = useState('')
  const [evalConnector, setEvalConnector] = useState('github')
  const [evalScope, setEvalScope] = useState('repo:read')
  const [evalResource, setEvalResource] = useState('nexyom/rbac')
  const [evalResult, setEvalResult] = useState<{ decision: 'ALLOW'|'DENY'; reason: string; trace: string[] } | null>(null)
  const [issuedResult, setIssuedResult] = useState<Record<string, unknown> | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [g, s] = await Promise.all([api.listExternalGrants(), api.listConnectorScopes()])
      setGrants(g)
      setScopes(s)
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Unable to load external grants')
    } finally {
      setLoading(false)
    }
  }, [showToast])

  useEffect(() => {
    void load()
  }, [load])

  const connectorOptions = [...new Set(['aws', 'github', 'jira', 'confluence', ...scopes.map(s => s.connector)])]
  const matchingScopes = scopes.filter(s => s.connector === connector)

  async function submitGrant() {
    try {
      await api.createExternalGrant({
        connector,
        principalType,
        principalId,
        scopeKey,
        resourceBoundary: resourceBoundary || '*',
        oauthScopes: oauthScopesText.split(/[,\s]+/).map(s => s.trim()).filter(Boolean),
        effect,
        maxTtlSeconds: Number(maxTtlSeconds) || 900,
        expiresInHours: expiresInHours ? Number(expiresInHours) : null,
        tenantKey: tenantKey || null,
      })
      setGrantOpen(false)
      setPrincipalId('')
      setOauthScopesText('')
      showToast('Delegated external access grant created')
      await load()
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Unable to create grant')
    }
  }

  async function submitScope() {
    try {
      await api.registerConnectorScope({
        connector: newScopeConnector,
        scopeKey: newScopeKey,
        displayName: newScopeName,
        description: newScopeDesc,
        actionType: newScopeType,
      })
      setScopeOpen(false)
      setNewScopeConnector('')
      setNewScopeKey('')
      setNewScopeName('')
      setNewScopeDesc('')
      showToast('Connector scope registered')
      await load()
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Unable to register scope')
    }
  }

  async function handleRevoke(id: string) {
    try {
      await api.revokeExternalGrant(id, 'Revoked via External Grants console')
      showToast('External grant revoked immediately')
      await load()
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Unable to revoke grant')
    }
  }

  async function handleDelete(id: string) {
    try {
      await api.deleteExternalGrant(id)
      showToast('External grant deleted')
      await load()
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Unable to delete grant')
    }
  }

  async function runEvaluate() {
    setIssuedResult(null)
    try {
      const res = await api.evaluateExternalGrant({
        subject: evalSubject || undefined,
        connector: evalConnector,
        scopeKey: evalScope,
        resource: evalResource || '*',
      })
      setEvalResult(res)
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Evaluation failed')
    }
  }

  async function runIssue() {
    try {
      const res = await api.issueExternalCredentials({
        connector: evalConnector,
        scopeKey: evalScope,
        resource: evalResource || '*',
        ttlSeconds: 900,
      })
      setIssuedResult(res)
      showToast('Issued short-lived delegated credential/token')
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Credential issuance denied')
    }
  }

  return (
    <>
      <PageHeading
        eyebrow="Access Control"
        title="Delegated External Access"
        description="Manage least-privilege scopes and time-bounded delegated grants for AWS, GitHub, Jira, Confluence, and custom connectors."
        action={
          tab === 'scopes' ? (
            <Button variant="primary" onClick={() => setScopeOpen(true)}>
              <Plus size={15} /> Register scope
            </Button>
          ) : (
            <Button variant="primary" onClick={() => setGrantOpen(true)}>
              <Plus size={15} /> New grant
            </Button>
          )
        }
      />

      <div className="mb-5 flex gap-2 border-b border-slate-200 dark:border-slate-700">
        {([['grants', 'Delegated Grants'], ['scopes', 'Connector Scopes'], ['evaluator', 'Access Evaluator']] as [Tab, string][]).map(([key, label]) => (
          <button
            key={key}
            onClick={() => setTab(key)}
            className={`border-b-2 px-4 py-2.5 text-xs font-semibold transition-colors ${tab === key ? 'border-blue-600 text-blue-600' : 'border-transparent text-slate-500 hover:text-slate-800 dark:text-slate-400'}`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'grants' && (
        <div className="surface overflow-x-auto rounded-lg">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-100 text-[11px] uppercase tracking-wider muted dark:border-slate-800">
              <tr>
                <th className="px-4 py-3">Connector</th>
                <th className="px-4 py-3">Principal</th>
                <th className="px-4 py-3">Scope</th>
                <th className="px-4 py-3">Resource boundary</th>
                <th className="px-4 py-3">Effect</th>
                <th className="px-4 py-3">TTL / Expiry</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {loading ? (
                <tr><td colSpan={8} className="px-4 py-8 text-center muted">Loading grants...</td></tr>
              ) : grants.length === 0 ? (
                <tr><td colSpan={8} className="px-4 py-10 text-center muted">No delegated external grants yet. Create a grant to authorize AWS, GitHub, Jira, or Confluence actions.</td></tr>
              ) : grants.map(g => (
                <tr key={g.id}>
                  <td className="px-4 py-3 font-semibold uppercase">{g.connector}</td>
                  <td className="px-4 py-3">
                    <span className="font-medium">{g.principalId}</span>
                    <span className="ml-1.5 text-[10px] muted">({g.principalType})</span>
                  </td>
                  <td className="px-4 py-3 font-mono">{g.scopeKey}</td>
                  <td className="px-4 py-3 font-mono text-[11px]">{g.resourceBoundary}</td>
                  <td className="px-4 py-3"><Badge tone={g.effect === 'Allow' ? 'success' : 'danger'}>{g.effect}</Badge></td>
                  <td className="px-4 py-3 muted">{g.maxTtlSeconds}s{g.expiresAt ? ` · exp ${new Date(g.expiresAt).toLocaleDateString()}` : ''}</td>
                  <td className="px-4 py-3"><Badge tone={g.status === 'Active' ? 'success' : g.status === 'Revoked' ? 'danger' : 'warning'}>{g.status}</Badge></td>
                  <td className="px-4 py-3 text-right">
                    <div className="inline-flex gap-1">
                      {g.status === 'Active' && (
                        <Button size="sm" variant="secondary" onClick={() => void handleRevoke(g.id)} title="Revoke grant">
                          <ShieldBan size={13} /> Revoke
                        </Button>
                      )}
                      <Button size="icon" variant="ghost" onClick={() => void handleDelete(g.id)} aria-label="Delete grant">
                        <Trash2 size={14} className="text-red-500" />
                      </Button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'scopes' && (
        <div className="surface overflow-x-auto rounded-lg">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-100 text-[11px] uppercase tracking-wider muted dark:border-slate-800">
              <tr>
                <th className="px-4 py-3">Connector</th>
                <th className="px-4 py-3">Scope key</th>
                <th className="px-4 py-3">Display name</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {scopes.map(s => (
                <tr key={s.id}>
                  <td className="px-4 py-3 font-semibold uppercase">{s.connector}</td>
                  <td className="px-4 py-3 font-mono">{s.scopeKey}</td>
                  <td className="px-4 py-3 font-medium">{s.displayName}</td>
                  <td className="px-4 py-3"><Badge tone="info">{s.actionType}</Badge></td>
                  <td className="px-4 py-3 muted">{s.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'evaluator' && (
        <div className="surface rounded-lg p-6">
          <h2 className="mb-4 text-sm font-bold">Evaluate Delegated External Access & Issue Credentials</h2>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Field label="Subject (optional)" hint="Leave blank to evaluate current admin">
              <input className="field" value={evalSubject} onChange={e => setEvalSubject(e.target.value)} placeholder="user subject or client ID" />
            </Field>
            <Field label="Connector">
              <select className="field" value={evalConnector} onChange={e => setEvalConnector(e.target.value)}>
                {connectorOptions.map(c => <option key={c} value={c}>{c.toUpperCase()}</option>)}
              </select>
            </Field>
            <Field label="Scope key">
              <input className="field" value={evalScope} onChange={e => setEvalScope(e.target.value)} placeholder="e.g. repo:read or sts:assume_role" />
            </Field>
            <Field label="Resource boundary">
              <input className="field" value={evalResource} onChange={e => setEvalResource(e.target.value)} placeholder="e.g. nexyom/rbac or arn:aws:iam::..." />
            </Field>
          </div>
          <div className="mt-4 flex flex-wrap gap-2">
            <Button variant="primary" onClick={() => void runEvaluate()}><Zap size={14} /> Evaluate access</Button>
            <Button variant="secondary" onClick={() => void runIssue()}><KeyRound size={14} /> Issue short-lived credential (for me)</Button>
          </div>
          {evalResult && (
            <div className={`mt-4 rounded-md border p-4 text-xs ${evalResult.decision === 'ALLOW' ? 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-300' : 'border-red-200 bg-red-50 text-red-700 dark:border-red-900 dark:bg-red-950/40 dark:text-red-300'}`}>
              <p className="flex items-center gap-2 font-bold">
                {evalResult.decision === 'ALLOW' ? <CheckCircle2 size={16} /> : <XCircle size={16} />}
                {evalResult.decision}: {evalResult.reason}
              </p>
              <ul className="mt-2 list-disc pl-5 opacity-85">
                {evalResult.trace.map((line, idx) => <li key={idx}>{line}</li>)}
              </ul>
            </div>
          )}
          {issuedResult && (
            <pre className="mt-4 overflow-x-auto rounded-md bg-slate-950 p-4 text-[11px] text-emerald-300">
              {JSON.stringify(issuedResult, null, 2)}
            </pre>
          )}
        </div>
      )}

      <Dialog open={grantOpen} onOpenChange={setGrantOpen} title="Create Delegated External Grant" description="Assign least-privilege external access scoped to a resource boundary." footer={<><Button onClick={() => setGrantOpen(false)}>Cancel</Button><Button variant="primary" onClick={() => void submitGrant()} disabled={!principalId.trim() || !scopeKey.trim()}>Create grant</Button></>}>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Connector">
            <select className="field" value={connector} onChange={e => setConnector(e.target.value)}>
              {connectorOptions.map(c => <option key={c} value={c}>{c.toUpperCase()}</option>)}
            </select>
          </Field>
          <Field label="Effect">
            <select className="field" value={effect} onChange={e => setEffect(e.target.value as 'Allow'|'Deny')}>
              <option value="Allow">Allow</option>
              <option value="Deny">Deny (overrides Allow)</option>
            </select>
          </Field>
          <Field label="Principal type">
            <select className="field" value={principalType} onChange={e => setPrincipalType(e.target.value as 'user'|'group'|'role'|'service_account')}>
              <option value="user">User</option>
              <option value="group">Group</option>
              <option value="role">Role</option>
              <option value="service_account">Service Account</option>
            </select>
          </Field>
          <Field label="Principal ID / subject">
            <input className="field" value={principalId} onChange={e => setPrincipalId(e.target.value)} placeholder="ID, subject, or client_id" />
          </Field>
          <Field label="Scope key">
            <input className="field" list="scope-suggestions" value={scopeKey} onChange={e => setScopeKey(e.target.value)} />
            <datalist id="scope-suggestions">
              {matchingScopes.map(s => <option key={s.id} value={s.scopeKey}>{s.displayName}</option>)}
            </datalist>
          </Field>
          <Field label="Resource boundary" hint="Exact value or wildcard (e.g. nexyom/*)">
            <input className="field" value={resourceBoundary} onChange={e => setResourceBoundary(e.target.value)} placeholder="*" />
          </Field>
          <Field label="OAuth scopes (comma-separated)">
            <input className="field" value={oauthScopesText} onChange={e => setOauthScopesText(e.target.value)} placeholder="read:repo, read:org" />
          </Field>
          <Field label="Max credential TTL (seconds)">
            <input type="number" min={60} max={3600} className="field" value={maxTtlSeconds} onChange={e => setMaxTtlSeconds(e.target.value)} />
          </Field>
          <Field label="Expires in (hours, optional)">
            <input type="number" min={1} className="field" value={expiresInHours} onChange={e => setExpiresInHours(e.target.value)} placeholder="Never" />
          </Field>
          <Field label="Tenant / org key (optional)">
            <input className="field" value={tenantKey} onChange={e => setTenantKey(e.target.value)} placeholder="Optional boundary" />
          </Field>
        </div>
      </Dialog>

      <Dialog open={scopeOpen} onOpenChange={setScopeOpen} title="Register Connector Scope" description="Extensibly register permissions for existing or new connectors." footer={<><Button onClick={() => setScopeOpen(false)}>Cancel</Button><Button variant="primary" onClick={() => void submitScope()} disabled={!newScopeConnector || !newScopeKey || !newScopeName}>Register</Button></>}>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Connector key"><input className="field" value={newScopeConnector} onChange={e => setNewScopeConnector(e.target.value)} placeholder="e.g. gitlab or datadog" /></Field>
          <Field label="Action type">
            <select className="field" value={newScopeType} onChange={e => setNewScopeType(e.target.value as 'read'|'write'|'admin'|'delegate')}>
              <option value="read">Read</option><option value="write">Write</option><option value="admin">Admin</option><option value="delegate">Delegate</option>
            </select>
          </Field>
          <Field label="Scope key"><input className="field" value={newScopeKey} onChange={e => setNewScopeKey(e.target.value)} placeholder="e.g. pipeline:run" /></Field>
          <Field label="Display name"><input className="field" value={newScopeName} onChange={e => setNewScopeName(e.target.value)} placeholder="Trigger pipeline" /></Field>
          <div className="sm:col-span-2"><Field label="Description"><input className="field" value={newScopeDesc} onChange={e => setNewScopeDesc(e.target.value)} /></Field></div>
        </div>
      </Dialog>
    </>
  )
}
