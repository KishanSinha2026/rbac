import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, Plus, RefreshCw, Trash2, XCircle, Zap } from 'lucide-react'
import { api } from '../../lib/api'
import type { IdentityProviderRecord } from '../../lib/types'
import { Badge, Button, Dialog, EmptyState, ErrorState, Field, Loading, PageHeading } from '../../components/ui'
import { useUI } from '../../app/store'
import { ProvisioningRulesTab } from './ProvisioningRulesTab'

const PROVIDER_TYPES = ['Keycloak', 'AD / LDAP / LDAPS', 'Microsoft Entra ID', 'Okta', 'Google Workspace', 'Other OIDC', 'SAML 2.0'] as const

type Tab = 'providers' | 'provisioning' | 'sync'

export function IdentityPage() {
  const { showToast } = useUI()
  const qc = useQueryClient()
  const [tab, setTab] = useState<Tab>('providers')
  const modeQ = useQuery({ queryKey: ['identity-mode'], queryFn: api.identityMode })
  const providersQ = useQuery({ queryKey: ['identity-providers-v2'], queryFn: api.listIdentityProviders })
  const syncHistoryQ = useQuery({ queryKey: ['directory-sync-history'], queryFn: api.directorySyncHistory })

  const [open, setOpen] = useState(false)
  const [editing, setEditing] = useState<IdentityProviderRecord | null>(null)
  const [name, setName] = useState('')
  const [providerType, setProviderType] = useState<string>('Keycloak')
  const [protocol, setProtocol] = useState<'OIDC'|'SAML'|'LDAP'>('OIDC')
  const [status, setStatus] = useState<'Active'|'Draft'|'Paused'>('Active')
  const [isPrimary, setIsPrimary] = useState(false)
  const [description, setDescription] = useState('')
  const [cfg, setCfg] = useState<Record<string, string>>({})
  const [groupDnsText, setGroupDnsText] = useState('')
  const selectedGroupDns = [...new Set(groupDnsText.split(/\r?\n/).map(dn => dn.trim()).filter(Boolean))]
  const [availableAdGroups, setAvailableAdGroups] = useState<{ dn: string; name: string }[]>([])
  const [groupSearch, setGroupSearch] = useState('')
  const [testResults, setTestResults] = useState<Record<string, { success: boolean; message: string }>>({})
  const [syncSource, setSyncSource] = useState<'auto'|'ldap'|'keycloak'>('auto')
  const [incremental, setIncremental] = useState(false)
  const [reconcileDeleted, setReconcileDeleted] = useState(true)

  function openNew(defaultType?: string) {
    const t = defaultType || (modeQ.data?.isOnPremises ? 'AD / LDAP / LDAPS' : 'Keycloak')
    setEditing(null)
    setName('')
    setProviderType(t)
    setProtocol(t.includes('LDAP') ? 'LDAP' : t.includes('SAML') ? 'SAML' : 'OIDC')
    setStatus('Active')
    setIsPrimary(providersQ.data?.length === 0)
    setDescription('')
    setCfg({ useSsl: 'true', startTls: 'false', tlsVerify: 'true', authMethod: 'Simple', groupScope: 'all', pageSize: '500' })
    setGroupDnsText('')
    setAvailableAdGroups([])
    setOpen(true)
  }

  function openEdit(item: IdentityProviderRecord) {
    setEditing(item)
    setName(item.name)
    setProviderType(item.type)
    setProtocol(item.protocol)
    setStatus(item.status)
    setIsPrimary(item.isPrimary)
    setDescription(item.description)
    const strCfg: Record<string, string> = {}
    Object.entries(item.config || {}).forEach(([k, v]) => { if (k !== 'selectedGroupDns') strCfg[k] = String(v ?? '') })
    setCfg(strCfg)
    setGroupDnsText(Array.isArray(item.config?.selectedGroupDns) ? (item.config.selectedGroupDns as string[]).join('\n') : '')
    setAvailableAdGroups([])
    setOpen(true)
  }

  const saveProvider = useMutation({
    mutationFn: () => {
      if (protocol === 'LDAP' && cfg.groupScope === 'selected' && selectedGroupDns.length === 0) {
        throw new Error('Choose at least one AD group distinguished name')
      }
      const config = protocol === 'LDAP' ? { ...cfg, selectedGroupDns } : cfg
      const payload = { name, type: providerType, protocol, status, isPrimary, description, config }
      return editing ? api.updateIdentityProvider(editing.id, payload) : api.createIdentityProvider(payload)
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['identity-providers-v2'] })
      qc.invalidateQueries({ queryKey: ['setup-status'] })
      setOpen(false)
      showToast(editing ? 'Identity provider updated' : 'Identity provider added')
    },
    onError: (err: Error) => showToast(err.message),
  })

  const removeProvider = useMutation({
    mutationFn: api.deleteIdentityProvider,
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['identity-providers-v2'] }); showToast('Identity provider deleted') },
    onError: (err: Error) => showToast(err.message),
  })

  const testProvider = useMutation({
    mutationFn: api.testIdentityProvider,
    onSuccess: (res, id) => {
      setTestResults(cur => ({ ...cur, [id]: res }))
      qc.invalidateQueries({ queryKey: ['identity-providers-v2'] })
      qc.invalidateQueries({ queryKey: ['setup-status'] })
      showToast(res.success ? 'Connection succeeded' : res.message)
    },
    onError: (err: Error) => showToast(err.message),
  })

  const discoverAdGroups = useMutation({
    mutationFn: () => api.listLdapProviderGroups(editing!.id),
    onSuccess: groups => setAvailableAdGroups(groups),
    onError: (err: Error) => showToast(err.message),
  })

  const runSync = useMutation({
    mutationFn: () => api.syncDirectory('primary', { source: syncSource, incremental, reconcileDeleted }),
    onSuccess: res => {
      qc.invalidateQueries({ queryKey: ['directory-sync-history'] })
      qc.invalidateQueries({ queryKey: ['setup-status'] })
      qc.invalidateQueries({ queryKey: ['records', 'users'] })
      qc.invalidateQueries({ queryKey: ['records', 'groups'] })
      showToast(`Sync completed: ${res.users ?? 0} users, ${res.groups ?? 0} groups, ${res.disabled ?? 0} disabled`)
    },
    onError: (err: Error) => showToast(err.message),
  })

  if (modeQ.isLoading || providersQ.isLoading) return <Loading />
  if (modeQ.isError) return <ErrorState message={modeQ.error.message} retry={() => modeQ.refetch()} />

  const mode = modeQ.data!
  const setField = (key: string, value: string) => setCfg(cur => ({ ...cur, [key]: value }))
  const ldapTransport = cfg.startTls === 'true' ? 'starttls' : (cfg.useSsl === 'true' || cfg.url?.startsWith('ldaps://')) ? 'ldaps' : 'ldap'
  const matchingAdGroups = availableAdGroups.filter(group => `${group.name} ${group.dn}`.toLowerCase().includes(groupSearch.toLowerCase()))

  function setLdapTransport(value: string) {
    setCfg(cur => ({
      ...cur,
      url: cur.url?.replace(/^ldaps?:/i, value === 'ldaps' ? 'ldaps:' : 'ldap:') || '',
      useSsl: value === 'ldaps' ? 'true' : 'false',
      startTls: value === 'starttls' ? 'true' : 'false',
    }))
  }

  function handleSaveProvider(e: FormEvent) {
    e.preventDefault()
    saveProvider.mutate()
  }

  return (
    <>
      <PageHeading
        eyebrow="Authentication & identity management"
        title="Identity & Authentication"
        description={mode.description}
        action={
          <div className="flex items-center gap-2">
            <Badge tone={mode.isOnPremises ? 'warning' : 'info'}>RBAC={mode.rbac}</Badge>
            <Button variant="primary" onClick={() => openNew()}><Plus size={15} />Add provider</Button>
          </div>
        }
      />

      <div className="mb-5 flex gap-2 border-b border-slate-200 dark:border-slate-700">
        {([['providers', 'Identity Providers'], ['provisioning', 'Provisioning Rules'], ['sync', 'Directory Sync & History']] as [Tab, string][]).map(([id, label]) => (
          <button key={id} onClick={() => setTab(id)} className={`border-b-2 px-4 py-2.5 text-xs font-semibold transition ${tab === id ? 'border-blue-600 text-blue-600' : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'}`}>
            {label}
          </button>
        ))}
      </div>

      {tab === 'provisioning' && <ProvisioningRulesTab />}

      {tab === 'providers' && (
        <div className="space-y-4">
          <div className="rounded-lg border border-blue-100 bg-blue-50/60 p-4 text-xs text-blue-900 dark:border-blue-500/20 dark:bg-blue-500/10 dark:text-blue-200">
            <strong>One-line mode switch:</strong> Set <code className="rounded bg-white/70 px-1.5 py-0.5 font-mono dark:bg-slate-800">RBAC=local</code> in <code className="font-mono">.env</code> for local Keycloak (SaaS), or <code className="rounded bg-white/70 px-1.5 py-0.5 font-mono dark:bg-slate-800">RBAC=on-premises</code> for enterprise AD/LDAP/LDAPS, Entra ID, Okta, Google Workspace, OIDC, and SAML 2.0.
          </div>

          {!providersQ.data?.length ? (
            <div className="surface rounded-lg">
              <EmptyState icon={Plus} title="No identity providers configured" description="Configure Keycloak, AD/LDAP/LDAPS, Microsoft Entra ID, Okta, Google Workspace, OIDC, or SAML 2.0." action={<Button variant="primary" onClick={() => openNew()}><Plus size={15} />Add identity provider</Button>} />
            </div>
          ) : (
            <div className="grid gap-4 md:grid-cols-2">
              {providersQ.data.map(p => {
                const tr = testResults[p.id] || (p.lastTestStatus ? { success: p.lastTestStatus === 'Success', message: p.lastTestMessage || '' } : null)
                return (
                  <div key={p.id} className="surface flex flex-col justify-between rounded-lg p-5">
                    <div>
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <div className="flex items-center gap-2">
                            <h3 className="text-sm font-bold text-slate-900 dark:text-white">{p.name}</h3>
                            {p.isPrimary && <Badge tone="info">Primary</Badge>}
                          </div>
                          <p className="mt-1 text-xs muted">{p.type} · {p.protocol}</p>
                        </div>
                        <Badge tone={p.status === 'Active' ? 'success' : 'neutral'}>{p.status}</Badge>
                      </div>
                      {tr && (
                        <div className={`mt-3 flex items-center gap-2 rounded-md px-3 py-2 text-xs ${tr.success ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-300' : 'bg-red-50 text-red-700 dark:bg-red-500/10 dark:text-red-300'}`}>
                          {tr.success ? <CheckCircle2 size={14} /> : <XCircle size={14} />}
                          <span className="truncate">{tr.message}</span>
                        </div>
                      )}
                    </div>
                    <div className="mt-4 flex flex-wrap gap-2 border-t border-slate-100 pt-3 dark:border-slate-700">
                      <Button size="sm" onClick={() => testProvider.mutate(p.id)} disabled={testProvider.isPending}><Zap size={13} />Test</Button>
                      <Button size="sm" onClick={() => openEdit(p)}>Configure</Button>
                      <Button size="sm" variant="ghost" onClick={() => removeProvider.mutate(p.id)} aria-label={`Delete ${p.name}`}><Trash2 size={14} /></Button>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      )}

      {tab === 'sync' && (
        <div className="space-y-5">
          <div className="surface flex flex-wrap items-center justify-between gap-4 rounded-lg p-5">
            <div className="space-y-2">
              <h3 className="text-sm font-bold">Synchronize Users, Groups & Memberships</h3>
              <div className="flex flex-wrap gap-4 text-xs">
                <label className="flex items-center gap-2">Source
                  <select className="field py-1" value={syncSource} onChange={e => setSyncSource(e.target.value as 'auto'|'ldap'|'keycloak')}>
                    <option value="auto">Automatic (deployment mode)</option>
                    <option value="ldap">AD / LDAP / LDAPS</option>
                    <option value="keycloak">Keycloak</option>
                  </select>
                </label>
                <label className="flex items-center gap-2"><input type="checkbox" className="accent-blue-600" checked={incremental} onChange={e => setIncremental(e.target.checked)} />Incremental sync (where supported)</label>
                <label className="flex items-center gap-2"><input type="checkbox" className="accent-blue-600" checked={reconcileDeleted} onChange={e => setReconcileDeleted(e.target.checked)} />Reconcile deleted users (disable stale identities)</label>
              </div>
            </div>
            <Button variant="primary" onClick={() => runSync.mutate()} disabled={runSync.isPending}><RefreshCw size={15} className={runSync.isPending ? 'animate-spin' : ''} />{runSync.isPending ? 'Synchronizing...' : 'Run Directory Sync'}</Button>
          </div>

          <div className="surface overflow-hidden rounded-lg">
            <div className="border-b border-slate-100 px-5 py-4 text-sm font-bold dark:border-slate-700">Synchronization History</div>
            {!syncHistoryQ.data?.length ? (
              <p className="p-6 text-center text-xs muted">No directory synchronization runs recorded yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[680px]">
                  <thead className="bg-slate-50 dark:bg-[#14233a]">
                    <tr>{['Time', 'Mode', 'Status', 'Imported', 'Disabled', 'Deleted', 'Duration'].map(h => <th key={h} className="table-head px-4 py-3">{h}</th>)}</tr>
                  </thead>
                  <tbody>
                    {syncHistoryQ.data.map(run => (
                      <tr key={run.id} className="border-t border-slate-100 text-xs dark:border-slate-700">
                        <td className="px-4 py-3 muted">{new Date(run.createdAt).toLocaleString()}</td>
                        <td className="px-4 py-3 font-medium">{run.syncMode || 'full'}</td>
                        <td className="px-4 py-3"><Badge tone={run.status === 'Success' ? 'success' : 'danger'}>{run.status}</Badge></td>
                        <td className="px-4 py-3 tabular-nums">{run.imported ?? 0}</td>
                        <td className="px-4 py-3 tabular-nums">{run.disabled ?? 0}</td>
                        <td className="px-4 py-3 tabular-nums">{run.deleted ?? 0}</td>
                        <td className="px-4 py-3 muted">{run.durationMs} ms</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      <Dialog open={open} onOpenChange={setOpen} title={editing ? `Configure ${editing.name}` : 'Add Identity Provider'} description="Credentials are Fernet-encrypted at rest and never exposed in API responses." wide>
        <form onSubmit={handleSaveProvider} className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Provider Name"><input className="field" required value={name} onChange={e => setName(e.target.value)} placeholder="Corporate Active Directory" /></Field>
            <Field label="Provider Type">
              <select className="field" value={providerType} onChange={e => { const v = e.target.value; setProviderType(v); setProtocol(v.includes('LDAP') ? 'LDAP' : v.includes('SAML') ? 'SAML' : 'OIDC') }}>
                {PROVIDER_TYPES.map(t => <option key={t}>{t}</option>)}
              </select>
            </Field>
          </div>
          <div className="grid gap-4 sm:grid-cols-3">
            <Field label="Protocol"><select className="field" value={protocol} onChange={e => setProtocol(e.target.value as 'OIDC'|'SAML'|'LDAP')}><option>OIDC</option><option>LDAP</option><option>SAML</option></select></Field>
            <Field label="Status"><select className="field" value={status} onChange={e => setStatus(e.target.value as 'Active'|'Draft'|'Paused')}><option>Active</option><option>Draft</option><option>Paused</option></select></Field>
            <label className="mt-6 flex items-center gap-2 text-xs font-medium"><input type="checkbox" className="accent-blue-600" checked={isPrimary} onChange={e => setIsPrimary(e.target.checked)} />Set as primary IdP</label>
          </div>

          {protocol === 'LDAP' && (
            <div className="space-y-4 rounded-md border border-slate-200 p-4 dark:border-slate-700">
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="Connection security">
                  <select className="field" value={ldapTransport} onChange={e => setLdapTransport(e.target.value)}>
                    <option value="ldaps">LDAPS (TLS from connection)</option>
                    <option value="starttls">LDAP with StartTLS</option>
                    <option value="ldap">LDAP (no TLS)</option>
                  </select>
                </Field>
                <Field label="LDAP server URL"><input className="field" placeholder={ldapTransport === 'ldaps' ? 'ldaps://dc.company.local:636' : 'ldap://dc.company.local:389'} value={cfg.url || ''} onChange={e => setCfg(cur => ({ ...cur, url: e.target.value, useSsl: e.target.value.startsWith('ldaps://') ? 'true' : e.target.value.startsWith('ldap://') ? 'false' : cur.useSsl, startTls: e.target.value.startsWith('ldaps://') ? 'false' : cur.startTls }))} /></Field>
                <Field label="Bind method">
                  <select className="field" value={cfg.authMethod || 'Simple'} onChange={e => setField('authMethod', e.target.value)}>
                    <option value="Simple">Simple bind (DN and password)</option>
                    <option value="NTLM">NTLM (DOMAIN\\username and password)</option>
                    <option value="Anonymous">Anonymous bind</option>
                  </select>
                </Field>
                <label className="mt-6 flex items-center gap-2 text-xs"><input type="checkbox" checked={cfg.tlsVerify !== 'false'} onChange={e => setField('tlsVerify', String(e.target.checked))} />Verify TLS certificate</label>
                {cfg.authMethod !== 'Anonymous' && <>
                  <Field label={cfg.authMethod === 'NTLM' ? 'Bind account (DOMAIN\\username)' : 'Bind DN'}><input className="field" placeholder={cfg.authMethod === 'NTLM' ? 'COMPANY\\svc-rbac' : 'CN=svc-rbac,OU=ServiceAccounts,DC=company,DC=local'} value={cfg.bindDn || ''} onChange={e => setField('bindDn', e.target.value)} /></Field>
                  <Field label="Bind password (encrypted)"><input type="password" autoComplete="new-password" className="field" placeholder={editing?.hasBindPassword ? 'Leave blank to keep' : 'Bind password'} value={cfg.bindPassword || ''} onChange={e => setField('bindPassword', e.target.value)} /></Field>
                </>}
                <Field label="CA certificate path (server-side, optional)"><input className="field" value={cfg.caCertPath || ''} onChange={e => setField('caCertPath', e.target.value)} /></Field>
                <Field label="Base DN"><input className="field" placeholder="DC=company,DC=local" value={cfg.baseDn || ''} onChange={e => setField('baseDn', e.target.value)} /></Field>
                <Field label="User search base DN (optional)"><input className="field" value={cfg.userBaseDn || ''} onChange={e => setField('userBaseDn', e.target.value)} /></Field>
                <Field label="Group search base DN (optional)"><input className="field" value={cfg.groupBaseDn || ''} onChange={e => setField('groupBaseDn', e.target.value)} /></Field>
                <Field label="User filter"><input className="field font-mono text-xs" placeholder="(objectClass=person)" value={cfg.userFilter || ''} onChange={e => setField('userFilter', e.target.value)} /></Field>
                <Field label="Group filter"><input className="field font-mono text-xs" placeholder="(objectClass=group)" value={cfg.groupFilter || ''} onChange={e => setField('groupFilter', e.target.value)} /></Field>
              </div>
              <details className="text-xs">
                <summary className="cursor-pointer font-semibold">Advanced attributes and pagination</summary>
                <div className="mt-3 grid gap-3 sm:grid-cols-2">
                  {([['userIdAttr', 'User/group ID attribute', 'objectGUID'], ['emailAttr', 'Email attribute', 'mail'], ['nameAttr', 'Display name attribute', 'displayName'], ['groupNameAttr', 'Group name attribute', 'cn'], ['groupMemberAttr', 'Group member attribute', 'member'], ['pageSize', 'Page size (1–1000)', '500']] as const).map(([key, label, placeholder]) => (
                    <Field key={key} label={label}><input className="field" type={key === 'pageSize' ? 'number' : 'text'} min={key === 'pageSize' ? 1 : undefined} max={key === 'pageSize' ? 1000 : undefined} value={cfg[key] || ''} placeholder={placeholder} onChange={e => setField(key, e.target.value)} /></Field>
                  ))}
                </div>
              </details>
              <div className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-700">
                <Field label="Groups to synchronize">
                  <select className="field" value={cfg.groupScope || 'all'} onChange={e => setField('groupScope', e.target.value)}>
                    <option value="all">All groups matching the group filter</option>
                    <option value="selected">Only selected group DNs</option>
                  </select>
                </Field>
                {cfg.groupScope === 'selected' && <>
                  <Field label="Selected group distinguished names (one per line)">
                    <textarea className="textarea font-mono text-xs" rows={3} placeholder="CN=Finance,OU=Groups,DC=company,DC=local" value={groupDnsText} onChange={e => setGroupDnsText(e.target.value)} />
                  </Field>
                  {editing && <>
                    <Button type="button" size="sm" onClick={() => discoverAdGroups.mutate()} disabled={discoverAdGroups.isPending}>{discoverAdGroups.isPending ? 'Loading groups...' : 'Discover AD groups (saved connection)'}</Button>
                    {availableAdGroups.length > 0 && <>
                      <input className="field" placeholder="Search discovered groups" value={groupSearch} onChange={e => setGroupSearch(e.target.value)} />
                      <div className="max-h-44 space-y-1 overflow-y-auto rounded-md border border-slate-200 p-2 dark:border-slate-700">
                        {matchingAdGroups.slice(0, 100).map(group => <label key={group.dn} className="flex items-start gap-2 text-xs">
                          <input type="checkbox" checked={selectedGroupDns.some(dn => dn.toLowerCase() === group.dn.toLowerCase())} onChange={e => setGroupDnsText((e.target.checked ? [...selectedGroupDns, group.dn] : selectedGroupDns.filter(dn => dn.toLowerCase() !== group.dn.toLowerCase())).join('\n'))} />
                          <span><strong>{group.name}</strong><br /><span className="muted font-mono">{group.dn}</span></span>
                        </label>)}
                      </div>
                      <p className="muted">Showing {Math.min(matchingAdGroups.length, 100)} of {matchingAdGroups.length} matching groups.</p>
                    </>}
                  </>}
                </>}
              </div>
            </div>
          )}

          {protocol === 'OIDC' && (
            <div className="grid gap-3 rounded-md border border-slate-200 p-4 sm:grid-cols-2 dark:border-slate-700">
              <div className="sm:col-span-2"><Field label="Issuer URL"><input className="field" placeholder={providerType === 'Microsoft Entra ID' ? 'https://login.microsoftonline.com/<tenant>/v2.0' : providerType === 'Okta' ? 'https://company.okta.com/oauth2/default' : providerType === 'Google Workspace' ? 'https://accounts.google.com' : 'http://localhost:8080/realms/nexyom'} value={cfg.url || ''} onChange={e => setField('url', e.target.value)} /></Field></div>
              <Field label="Client ID"><input className="field" value={cfg.clientId || ''} onChange={e => setField('clientId', e.target.value)} /></Field>
              <Field label="Client Secret (encrypted)"><input type="password" autoComplete="new-password" className="field" placeholder={editing?.hasSecret ? 'Leave blank to keep' : 'Client secret'} value={cfg.clientSecret || ''} onChange={e => setField('clientSecret', e.target.value)} /></Field>
              {providerType === 'Keycloak' && <>
                <Field label="Realm"><input className="field" placeholder="nexyom" value={cfg.realm || ''} onChange={e => setField('realm', e.target.value)} /></Field>
                <Field label="Admin Client ID"><input className="field" placeholder="nexyom-access-admin" value={cfg.adminClientId || ''} onChange={e => setField('adminClientId', e.target.value)} /></Field>
              </>}
              {providerType === 'Microsoft Entra ID' && <Field label="Tenant ID"><input className="field" value={cfg.tenantId || ''} onChange={e => setField('tenantId', e.target.value)} /></Field>}
              {providerType === 'Okta' && <Field label="API Token (encrypted)"><input type="password" autoComplete="new-password" className="field" value={cfg.apiToken || ''} onChange={e => setField('apiToken', e.target.value)} /></Field>}
              {providerType === 'Google Workspace' && <Field label="Workspace Domain"><input className="field" placeholder="company.com" value={cfg.domain || ''} onChange={e => setField('domain', e.target.value)} /></Field>}
            </div>
          )}

          {protocol === 'SAML' && (
            <div className="grid gap-3 rounded-md border border-slate-200 p-4 sm:grid-cols-2 dark:border-slate-700">
              <div className="sm:col-span-2"><Field label="Metadata URL"><input className="field" placeholder="https://idp.company.com/metadata.xml" value={cfg.metadataUrl || ''} onChange={e => setField('metadataUrl', e.target.value)} /></Field></div>
              <Field label="Entity ID"><input className="field" value={cfg.entityId || ''} onChange={e => setField('entityId', e.target.value)} /></Field>
              <Field label="SSO URL"><input className="field" placeholder="https://idp.company.com/sso" value={cfg.ssoUrl || ''} onChange={e => setField('ssoUrl', e.target.value)} /></Field>
              <div className="sm:col-span-2"><Field label="IdP X.509 Certificate (PEM)"><textarea className="textarea font-mono text-xs" value={cfg.idpCert || ''} onChange={e => setField('idpCert', e.target.value)} /></Field></div>
            </div>
          )}

          <div className="flex justify-end gap-2 border-t border-slate-100 pt-4 dark:border-slate-700">
            <Button type="button" onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={saveProvider.isPending}>{saveProvider.isPending ? 'Saving...' : 'Save provider'}</Button>
          </div>
        </form>
      </Dialog>
    </>
  )
}
