import { useState, type ChangeEvent, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, Download, HelpCircle, Plus, RefreshCw, Trash2, Upload, XCircle, Zap } from 'lucide-react'
import { api } from '../../lib/api'
import type { IdentityProviderRecord } from '../../lib/types'
import { Badge, Button, Dialog, EmptyState, ErrorState, Field, Loading, PageHeading } from '../../components/ui'
import { useUI } from '../../app/store'
import { ProvisioningRulesTab } from './ProvisioningRulesTab'

const PROVIDER_TYPES = [
  'Keycloak',
  'Active Directory',
  'LDAP / LDAPS',
  'Microsoft Entra ID',
  'Okta',
  'Google Workspace',
  'JumpCloud',
  'OneLogin',
  'Ping Identity',
  'Other OIDC',
  'SAML 2.0',
  'CSV',
  'SCIM 2.0',
  'Kerberos',
] as const

const AD_DEFAULTS: Record<string, string> = {
  directoryFlavor: 'active_directory',
  userFilter: '(objectClass=user)',
  groupFilter: '(objectClass=group)',
  userIdAttr: 'objectGUID',
  usernameAttr: 'sAMAccountName',
  groupIdAttr: 'objectGUID',
  groupNameAttr: 'cn',
  groupMemberAttr: 'member',
  emailAttr: 'mail',
  nameAttr: 'displayName',
  adManagedPolicies: 'true',
}

const LDAP_DEFAULTS: Record<string, string> = {
  directoryFlavor: 'ldap',
  userFilter: '(objectClass=inetOrgPerson)',
  groupFilter: '(objectClass=groupOfNames)',
  userIdAttr: 'entryUUID',
  usernameAttr: 'uid',
  groupIdAttr: 'entryUUID',
  groupNameAttr: 'cn',
  groupMemberAttr: 'member',
  emailAttr: 'mail',
  nameAttr: 'cn',
  adManagedPolicies: 'false',
}

const SOURCE_MATRIX: { source: string; auth: string; sync: string; status: string; type: string }[] = [
  { source: 'Keycloak', auth: 'OIDC', sync: 'Admin REST API', status: 'Available', type: 'Keycloak' },
  { source: 'Active Directory', auth: 'LDAP / LDAPS', sync: 'AD schema (objectClass=user/group, objectGUID, sAMAccountName)', status: 'Available', type: 'Active Directory' },
  { source: 'LDAP / LDAPS', auth: 'LDAP / LDAPS', sync: 'POSIX/OpenLDAP schema (inetOrgPerson/groupOfNames, entryUUID, uid)', status: 'Available', type: 'LDAP / LDAPS' },
  { source: 'Microsoft Entra ID', auth: 'OIDC / SAML', sync: 'Microsoft Graph API', status: 'Available', type: 'Microsoft Entra ID' },
  { source: 'Okta', auth: 'OIDC / SAML', sync: 'Okta Directory API', status: 'Available', type: 'Okta' },
  { source: 'Google Workspace', auth: 'OIDC / SAML', sync: 'Google Admin SDK', status: 'Available', type: 'Google Workspace' },
  { source: 'Generic OIDC', auth: 'OIDC', sync: 'Claims Mapping / REST API', status: 'Available', type: 'Other OIDC' },
  { source: 'Generic SAML', auth: 'SAML 2.0', sync: 'Attribute Mapping / REST API', status: 'Available', type: 'SAML 2.0' },
  { source: 'JumpCloud', auth: 'OIDC / SAML', sync: 'JumpCloud Directory API', status: 'Available', type: 'JumpCloud' },
  { source: 'OneLogin', auth: 'OIDC / SAML', sync: 'OneLogin API v2', status: 'Available', type: 'OneLogin' },
  { source: 'Ping Identity', auth: 'OIDC / SAML', sync: 'PingOne Directory API', status: 'Available', type: 'Ping Identity' },
  { source: 'CSV', auth: 'Not applicable', sync: 'Bulk CSV Import (template + dry-run)', status: 'Available', type: 'CSV' },
  { source: 'SCIM 2.0', auth: 'Bearer API Auth', sync: 'Automated Provisioning (/api/v1/scim/v2)', status: 'Available', type: 'SCIM 2.0' },
  { source: 'Kerberos', auth: 'Kerberos / SPNEGO', sync: 'Requires AD/LDAP for directory sync', status: 'Config Ready', type: 'Kerberos' },
]

const CSV_FORMAT_EXAMPLE = `external_id,username,email,full_name,status,groups,role,ad_object_guid
u-1001,jdoe,jdoe@company.com,Jane Doe,Active,engineering;finance,viewer,
u-1002,asmith,asmith@company.com,Alex Smith,Active,operations,editor,
u-1003,bpatel,bpatel@company.com,Bina Patel,Paused,engineering,,`

type ProviderProtocol = 'OIDC' | 'SAML' | 'LDAP' | 'CSV' | 'SCIM' | 'KERBEROS'
type Tab = 'providers' | 'provisioning' | 'sync'

function inferProtocol(typeName: string): ProviderProtocol {
  if (typeName === 'Active Directory' || typeName.includes('LDAP')) return 'LDAP'
  if (typeName.includes('SAML')) return 'SAML'
  if (typeName === 'CSV') return 'CSV'
  if (typeName.startsWith('SCIM')) return 'SCIM'
  if (typeName === 'Kerberos') return 'KERBEROS'
  return 'OIDC'
}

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
  const [protocol, setProtocol] = useState<ProviderProtocol>('OIDC')
  const [status, setStatus] = useState<'Active'|'Draft'|'Paused'>('Active')
  const [isPrimary, setIsPrimary] = useState(false)
  const [description, setDescription] = useState('')
  const [cfg, setCfg] = useState<Record<string, string>>({})
  const [groupDnsText, setGroupDnsText] = useState('')
  const selectedGroupDns = [...new Set(groupDnsText.split(/\r?\n/).map(dn => dn.trim()).filter(Boolean))]
  const [availableAdGroups, setAvailableAdGroups] = useState<{ dn: string; name: string }[]>([])
  const [groupSearch, setGroupSearch] = useState('')
  const [testResults, setTestResults] = useState<Record<string, { success: boolean; message: string }>>({})
  const [syncSource, setSyncSource] = useState<string>('auto')
  const [incremental, setIncremental] = useState(false)
  const [reconcileDeleted, setReconcileDeleted] = useState(true)
  const [csvText, setCsvText] = useState('')
  const [csvHelpOpen, setCsvHelpOpen] = useState(false)
  const [csvReconcile, setCsvReconcile] = useState(false)
  const [csvPreview, setCsvPreview] = useState<{ validRows?: number; errorCount?: number; errors?: { line: number; message: string }[]; usersToCreate?: number; usersToUpdate?: number; groupsToCreate?: string[] } | null>(null)

  function openNew(defaultType?: string) {
    const t = defaultType || (modeQ.data?.isOnPremises ? 'Active Directory' : 'Keycloak')
    setEditing(null)
    setName('')
    setProviderType(t)
    setProtocol(inferProtocol(t))
    setStatus('Active')
    setIsPrimary(providersQ.data?.length === 0)
    setDescription('')
    const schemaDefaults = t === 'LDAP / LDAPS' ? LDAP_DEFAULTS : t === 'Active Directory' ? AD_DEFAULTS : {}
    setCfg({
      useSsl: 'true',
      startTls: 'false',
      tlsVerify: 'true',
      tlsMinVersion: 'TLSv1.2',
      authMethod: 'Simple',
      groupScope: 'all',
      nestedGroups: 'true',
      referralHandling: 'follow',
      connectTimeout: '8',
      receiveTimeout: '10',
      pageSize: '500',
      region: t === 'OneLogin' ? 'us' : 'com',
      csvDelimiter: ',',
      ...schemaDefaults,
    })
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

  const dryRunCsv = useMutation({
    mutationFn: () => api.importCsvDirectory({ csvText, dryRun: true, reconcileDeleted: csvReconcile }),
    onSuccess: res => {
      setCsvPreview(res)
      showToast(`CSV validated: ${res.validRows ?? 0} valid, ${res.errorCount ?? 0} error(s)`)
    },
    onError: (err: Error) => showToast(err.message),
  })

  const commitCsv = useMutation({
    mutationFn: () => api.importCsvDirectory({ csvText, dryRun: false, reconcileDeleted: csvReconcile }),
    onSuccess: res => {
      setCsvPreview(null)
      qc.invalidateQueries({ queryKey: ['directory-sync-history'] })
      qc.invalidateQueries({ queryKey: ['records', 'users'] })
      qc.invalidateQueries({ queryKey: ['records', 'groups'] })
      showToast(`CSV imported: ${res.createdUsers ?? 0} created, ${res.updatedUsers ?? 0} updated, ${res.createdGroups ?? 0} new groups`)
    },
    onError: (err: Error) => showToast(err.message),
  })

  function handleCsvFile(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => {
      setCsvText(String(reader.result || ''))
      setCsvPreview(null)
    }
    reader.readAsText(file)
  }

  function downloadCsvTemplate() {
    const blob = new Blob([CSV_FORMAT_EXAMPLE + '\n'], { type: 'text/csv;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'nexyom_directory_import_template.csv'
    a.click()
    URL.revokeObjectURL(url)
  }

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
              <EmptyState icon={Plus} title="No identity providers configured" description="Configure Keycloak, AD/LDAP/LDAPS, Entra ID, Okta, Google Workspace, JumpCloud, OneLogin, Ping Identity, OIDC, SAML 2.0, CSV, SCIM 2.0, or Kerberos." action={<Button variant="primary" onClick={() => openNew()}><Plus size={15} />Add identity provider</Button>} />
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

          <div className="surface overflow-hidden rounded-lg">
            <div className="border-b border-slate-100 px-5 py-3 text-sm font-bold dark:border-slate-700">Supported Identity &amp; Directory Sources</div>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[680px]">
                <thead className="bg-slate-50 dark:bg-[#14233a]">
                  <tr>{['Source', 'Authentication method', 'User & group sync method', 'Status', 'Action'].map(h => <th key={h} className="table-head px-4 py-2.5 text-left">{h}</th>)}</tr>
                </thead>
                <tbody>
                  {SOURCE_MATRIX.map(row => (
                    <tr key={row.source} className="border-t border-slate-100 text-xs dark:border-slate-700">
                      <td className="px-4 py-2.5 font-semibold text-slate-900 dark:text-white">{row.source}</td>
                      <td className="px-4 py-2.5 muted">{row.auth}</td>
                      <td className="px-4 py-2.5 muted">{row.sync}</td>
                      <td className="px-4 py-2.5"><Badge tone={row.status === 'Available' ? 'success' : 'info'}>{row.status}</Badge></td>
                      <td className="px-4 py-2.5">
                        <Button size="sm" variant="ghost" onClick={() => row.type === 'CSV' ? setTab('sync') : openNew(row.type)}>
                          {row.type === 'CSV' ? 'Import CSV' : 'Configure'}
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {tab === 'sync' && (
        <div className="space-y-5">
          <div className="surface flex flex-wrap items-center justify-between gap-4 rounded-lg p-5">
            <div className="space-y-2">
              <h3 className="text-sm font-bold">Synchronize Users, Groups & Memberships</h3>
              <div className="flex flex-wrap gap-4 text-xs">
                <label className="flex items-center gap-2">Source
                  <select className="field py-1" value={syncSource} onChange={e => setSyncSource(e.target.value)}>
                    <option value="auto">Automatic (deployment mode)</option>
                    <option value="keycloak">Keycloak (Admin REST API)</option>
                    <option value="active_directory">Active Directory (objectGUID / sAMAccountName)</option>
                    <option value="ldap">LDAP / LDAPS (entryUUID / uid)</option>
                    <option value="entra_id">Microsoft Entra ID (Graph API)</option>
                    <option value="okta">Okta (Directory API)</option>
                    <option value="google_workspace">Google Workspace (Admin SDK)</option>
                    <option value="jumpcloud">JumpCloud (Directory API)</option>
                    <option value="onelogin">OneLogin (API v2)</option>
                    <option value="ping_identity">Ping Identity (PingOne API)</option>
                    <option value="oidc">Generic OIDC (Directory API)</option>
                    <option value="saml">Generic SAML 2.0 (Directory API)</option>
                    <option value="kerberos">Kerberos (via AD/LDAP sync)</option>
                  </select>
                </label>
                <label className="flex items-center gap-2"><input type="checkbox" className="accent-blue-600" checked={incremental} onChange={e => setIncremental(e.target.checked)} />Incremental sync (where supported)</label>
                <label className="flex items-center gap-2"><input type="checkbox" className="accent-blue-600" checked={reconcileDeleted} onChange={e => setReconcileDeleted(e.target.checked)} />Reconcile deleted users (disable stale identities)</label>
              </div>
            </div>
            <Button variant="primary" onClick={() => runSync.mutate()} disabled={runSync.isPending}><RefreshCw size={15} className={runSync.isPending ? 'animate-spin' : ''} />{runSync.isPending ? 'Synchronizing...' : 'Run Directory Sync'}</Button>
          </div>

          <div className="surface space-y-4 rounded-lg p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <h3 className="text-sm font-bold">Bulk CSV Import</h3>
                <button
                  type="button"
                  onClick={() => setCsvHelpOpen(v => !v)}
                  title="CSV file format help"
                  aria-label="CSV file format help"
                  className="inline-flex h-6 w-6 items-center justify-center rounded-full border border-slate-300 text-slate-600 hover:bg-slate-100 hover:text-blue-600 dark:border-slate-600 dark:text-slate-300 dark:hover:bg-slate-800"
                >
                  <HelpCircle size={14} />
                </button>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" onClick={downloadCsvTemplate}><Download size={13} />Download Template (.csv)</Button>
                <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200">
                  <Upload size={13} />Choose CSV File
                  <input type="file" accept=".csv,text/csv" className="hidden" onChange={handleCsvFile} />
                </label>
              </div>
            </div>

            {csvHelpOpen && (
              <div className="rounded-md border border-blue-200 bg-blue-50/70 p-4 text-xs text-slate-800 dark:border-blue-500/30 dark:bg-blue-500/10 dark:text-slate-200">
                <p className="font-bold text-blue-900 dark:text-blue-200">Required CSV Format (RFC 4180, UTF-8, max 5,000 rows)</p>
                <ul className="mt-2 list-disc space-y-1 pl-5">
                  <li><strong>Header row required:</strong> <code>external_id,username,email,full_name,status,groups,role,ad_object_guid</code></li>
                  <li><strong>Required per row:</strong> At least one of <code>external_id</code>, <code>username</code>, or <code>email</code>.</li>
                  <li><strong>status (optional):</strong> <code>Active</code> (default) or <code>Paused</code>.</li>
                  <li><strong>groups (optional):</strong> Multiple groups separated by <code>;</code> or <code>|</code> (e.g. <code>engineering;finance</code>).</li>
                  <li><strong>role (optional):</strong> Existing active custom role name (system roles are never assigned via CSV).</li>
                  <li><strong>ad_object_guid (optional):</strong> AD UUID for cross-source identity correlation.</li>
                </ul>
                <pre className="mt-3 overflow-x-auto rounded bg-slate-900 p-3 font-mono text-[11px] text-slate-100">{CSV_FORMAT_EXAMPLE}</pre>
              </div>
            )}

            <textarea
              className="textarea font-mono text-xs"
              rows={5}
              placeholder={CSV_FORMAT_EXAMPLE}
              value={csvText}
              onChange={e => { setCsvText(e.target.value); setCsvPreview(null) }}
            />
            <div className="flex flex-wrap items-center justify-between gap-3">
              <label className="flex items-center gap-2 text-xs">
                <input type="checkbox" className="accent-blue-600" checked={csvReconcile} onChange={e => setCsvReconcile(e.target.checked)} />
                Pause existing CSV-sourced users missing from this file
              </label>
              <div className="flex gap-2">
                <Button size="sm" onClick={() => dryRunCsv.mutate()} disabled={!csvText.trim() || dryRunCsv.isPending}>
                  {dryRunCsv.isPending ? 'Validating...' : 'Validate (Dry Run)'}
                </Button>
                <Button size="sm" variant="primary" onClick={() => commitCsv.mutate()} disabled={!csvText.trim() || commitCsv.isPending}>
                  {commitCsv.isPending ? 'Importing...' : 'Import CSV'}
                </Button>
              </div>
            </div>
            {csvPreview && (
              <div className={`rounded-md border p-3 text-xs ${csvPreview.errorCount ? 'border-red-200 bg-red-50 text-red-800 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-200' : 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-200'}`}>
                <strong>Dry-run preview:</strong> {csvPreview.validRows ?? 0} valid row(s), {csvPreview.errorCount ?? 0} error(s) · Create: {csvPreview.usersToCreate ?? 0} user(s) · Update: {csvPreview.usersToUpdate ?? 0} user(s) · New groups: {(csvPreview.groupsToCreate || []).length ? (csvPreview.groupsToCreate || []).join(', ') : 'none'}
                {(csvPreview.errors || []).length > 0 && (
                  <ul className="mt-2 list-disc pl-5">
                    {(csvPreview.errors || []).slice(0, 10).map((err, i) => <li key={i}>Line {err.line}: {err.message}</li>)}
                  </ul>
                )}
              </div>
            )}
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
              <select
                className="field"
                value={providerType}
                onChange={e => {
                  const v = e.target.value
                  setProviderType(v)
                  setProtocol(inferProtocol(v))
                  if (v === 'Active Directory') setCfg(cur => ({ ...cur, ...AD_DEFAULTS }))
                  else if (v === 'LDAP / LDAPS') setCfg(cur => ({ ...cur, ...LDAP_DEFAULTS }))
                }}
              >
                {PROVIDER_TYPES.map(t => <option key={t}>{t}</option>)}
              </select>
            </Field>
          </div>
          <div className="grid gap-4 sm:grid-cols-3">
            <Field label="Protocol"><select className="field" value={protocol} onChange={e => setProtocol(e.target.value as ProviderProtocol)}><option>OIDC</option><option>LDAP</option><option>SAML</option><option>CSV</option><option>SCIM</option><option>KERBEROS</option></select></Field>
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
                <Field label="User filter"><input className="field font-mono text-xs" placeholder={providerType === 'LDAP / LDAPS' ? '(objectClass=inetOrgPerson)' : '(objectClass=user)'} value={cfg.userFilter || ''} onChange={e => setField('userFilter', e.target.value)} /></Field>
                <Field label="Group filter"><input className="field font-mono text-xs" placeholder={providerType === 'LDAP / LDAPS' ? '(objectClass=groupOfNames)' : '(objectClass=group)'} value={cfg.groupFilter || ''} onChange={e => setField('groupFilter', e.target.value)} /></Field>
              </div>
              <details open className="text-xs">
                <summary className="cursor-pointer font-semibold">
                  {providerType === 'LDAP / LDAPS'
                    ? 'LDAP / LDAPS schema attributes, TLS, referrals & timeouts'
                    : 'Active Directory schema attributes, TLS, referrals, timeouts & Kerberos'}
                </summary>
                <div className="mt-3 grid gap-3 sm:grid-cols-2">
                  {([
                    ['userIdAttr', 'User ID attribute', providerType === 'LDAP / LDAPS' ? 'entryUUID' : 'objectGUID'],
                    ['usernameAttr', 'Username attribute', providerType === 'LDAP / LDAPS' ? 'uid' : 'sAMAccountName'],
                    ['groupIdAttr', 'Group ID attribute', providerType === 'LDAP / LDAPS' ? 'entryUUID' : 'objectGUID'],
                    ['groupNameAttr', 'Group name attribute', 'cn'],
                    ['emailAttr', 'Email attribute', 'mail'],
                    ['nameAttr', 'Display name attribute', providerType === 'LDAP / LDAPS' ? 'cn' : 'displayName'],
                    ['pageSize', 'Page size (1–1000)', '500'],
                    ['connectTimeout', 'Connect timeout (sec)', '8'],
                    ['receiveTimeout', 'Receive timeout (sec)', '10'],
                  ] as const).map(([key, label, placeholder]) => (
                    <Field key={key} label={label}><input className="field" type={['pageSize', 'connectTimeout', 'receiveTimeout'].includes(key) ? 'number' : 'text'} min={key === 'pageSize' ? 1 : undefined} max={key === 'pageSize' ? 1000 : undefined} value={cfg[key] || ''} placeholder={placeholder} onChange={e => setField(key, e.target.value)} /></Field>
                  ))}
                  {providerType === 'LDAP / LDAPS' ? (
                    <Field label="Group member attribute">
                      <select className="field" value={cfg.groupMemberAttr || 'member'} onChange={e => setField('groupMemberAttr', e.target.value)}>
                        <option value="member">member</option>
                        <option value="uniqueMember">uniqueMember</option>
                      </select>
                    </Field>
                  ) : (
                    <>
                      <Field label="Group member attribute"><input className="field" value={cfg.groupMemberAttr || ''} placeholder="member" onChange={e => setField('groupMemberAttr', e.target.value)} /></Field>
                      <Field label="Kerberos Realm (optional)"><input className="field" value={cfg.kerberosRealm || ''} placeholder="COMPANY.LOCAL" onChange={e => setField('kerberosRealm', e.target.value)} /></Field>
                    </>
                  )}
                  <Field label="Minimum TLS version">
                    <select className="field" value={cfg.tlsMinVersion || 'TLSv1.2'} onChange={e => setField('tlsMinVersion', e.target.value)}>
                      <option value="TLSv1.2">TLS 1.2 (recommended)</option>
                      <option value="TLSv1.3">TLS 1.3</option>
                    </select>
                  </Field>
                  <Field label="LDAP referrals">
                    <select className="field" value={cfg.referralHandling || 'follow'} onChange={e => setField('referralHandling', e.target.value)}>
                      <option value="follow">Follow referrals</option>
                      <option value="ignore">Ignore referrals</option>
                    </select>
                  </Field>
                  <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={cfg.nestedGroups !== 'false'} onChange={e => setField('nestedGroups', String(e.target.checked))} />Resolve nested groups</label>
                  {providerType !== 'LDAP / LDAPS' && (
                    <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={cfg.adManagedPolicies !== 'false'} onChange={e => setField('adManagedPolicies', String(e.target.checked))} />MFA/password policies managed by AD</label>
                  )}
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
                <div className="sm:col-span-2"><Field label="Admin Client Secret (encrypted, separate from UI Client Secret)"><input type="password" autoComplete="new-password" className="field" placeholder={editing?.hasAdminSecret ? 'Leave blank to keep' : 'Admin client secret'} value={cfg.adminClientSecret || ''} onChange={e => setField('adminClientSecret', e.target.value)} /></Field></div>
              </>}
              {providerType === 'Microsoft Entra ID' && <>
                <Field label="Tenant ID"><input className="field" value={cfg.tenantId || ''} onChange={e => setField('tenantId', e.target.value)} /></Field>
                <Field label="Authority URL"><input className="field" placeholder="https://login.microsoftonline.com" value={cfg.authorityUrl || ''} onChange={e => setField('authorityUrl', e.target.value)} /></Field>
                <div className="sm:col-span-2"><Field label="Microsoft Graph Base URL"><input className="field" placeholder="https://graph.microsoft.com/v1.0" value={cfg.graphBaseUrl || ''} onChange={e => setField('graphBaseUrl', e.target.value)} /></Field></div>
              </>}
              {providerType === 'Okta' && <>
                <Field label="Okta Domain"><input className="field" placeholder="company.okta.com" value={cfg.domain || ''} onChange={e => setField('domain', e.target.value)} /></Field>
                <Field label="API Token (encrypted)"><input type="password" autoComplete="new-password" className="field" placeholder={editing?.hasApiToken ? 'Leave blank to keep' : 'SSWS API token'} value={cfg.apiToken || ''} onChange={e => setField('apiToken', e.target.value)} /></Field>
              </>}
              {providerType === 'Google Workspace' && <>
                <Field label="Workspace Domain"><input className="field" placeholder="company.com" value={cfg.domain || ''} onChange={e => setField('domain', e.target.value)} /></Field>
                <Field label="Admin SDK Bearer Token (encrypted)"><input type="password" autoComplete="new-password" className="field" placeholder={editing?.hasApiToken ? 'Leave blank to keep' : 'OAuth2 Admin SDK token'} value={cfg.apiToken || ''} onChange={e => setField('apiToken', e.target.value)} /></Field>
              </>}
              {providerType === 'JumpCloud' && <>
                <Field label="JumpCloud API Key (encrypted)"><input type="password" autoComplete="new-password" className="field" placeholder={editing?.hasApiToken ? 'Leave blank to keep' : 'x-api-key'} value={cfg.apiToken || ''} onChange={e => setField('apiToken', e.target.value)} /></Field>
                <Field label="Organization ID (optional)"><input className="field" value={cfg.orgId || ''} onChange={e => setField('orgId', e.target.value)} /></Field>
                <div className="sm:col-span-2"><Field label="Directory API URL"><input className="field" placeholder="https://console.jumpcloud.com" value={cfg.directoryApiUrl || ''} onChange={e => setField('directoryApiUrl', e.target.value)} /></Field></div>
              </>}
              {providerType === 'OneLogin' && <>
                <Field label="Region">
                  <select className="field" value={cfg.region || 'us'} onChange={e => setField('region', e.target.value)}>
                    <option value="us">US (api.us.onelogin.com)</option>
                    <option value="eu">EU (api.eu.onelogin.com)</option>
                  </select>
                </Field>
                <Field label="Directory API URL (optional)"><input className="field" value={cfg.directoryApiUrl || ''} onChange={e => setField('directoryApiUrl', e.target.value)} /></Field>
              </>}
              {providerType === 'Ping Identity' && <>
                <Field label="PingOne Environment ID"><input className="field" value={cfg.environmentId || ''} onChange={e => setField('environmentId', e.target.value)} /></Field>
                <Field label="Region">
                  <select className="field" value={cfg.region || 'com'} onChange={e => setField('region', e.target.value)}>
                    <option value="com">North America (.com)</option>
                    <option value="eu">Europe (.eu)</option>
                    <option value="asia">Asia-Pacific (.asia)</option>
                    <option value="ca">Canada (.ca)</option>
                  </select>
                </Field>
              </>}
              {providerType === 'Other OIDC' && <>
                <Field label="Authorization Endpoint (manual override)"><input className="field" placeholder="https://idp.company.com/oauth2/authorize" value={cfg.authorizationEndpoint || ''} onChange={e => setField('authorizationEndpoint', e.target.value)} /></Field>
                <Field label="Token Endpoint (manual override)"><input className="field" placeholder="https://idp.company.com/oauth2/token" value={cfg.tokenEndpoint || ''} onChange={e => setField('tokenEndpoint', e.target.value)} /></Field>
                <Field label="UserInfo Endpoint (optional)"><input className="field" placeholder="https://idp.company.com/oauth2/userinfo" value={cfg.userinfoEndpoint || ''} onChange={e => setField('userinfoEndpoint', e.target.value)} /></Field>
                <Field label="JWKS URI (manual override)"><input className="field" placeholder="https://idp.company.com/.well-known/jwks.json" value={cfg.jwksUri || ''} onChange={e => setField('jwksUri', e.target.value)} /></Field>
                <Field label="User ID claim"><input className="field" placeholder="sub" value={cfg.userIdClaim || ''} onChange={e => setField('userIdClaim', e.target.value)} /></Field>
                <Field label="Email claim"><input className="field" placeholder="email" value={cfg.emailClaim || ''} onChange={e => setField('emailClaim', e.target.value)} /></Field>
                <Field label="Name claim"><input className="field" placeholder="name" value={cfg.nameClaim || ''} onChange={e => setField('nameClaim', e.target.value)} /></Field>
                <Field label="Groups claim"><input className="field" placeholder="groups" value={cfg.groupsClaim || ''} onChange={e => setField('groupsClaim', e.target.value)} /></Field>
                <Field label="Directory Users API URL (optional)"><input className="field" value={cfg.directoryUsersUrl || ''} onChange={e => setField('directoryUsersUrl', e.target.value)} /></Field>
                <Field label="Directory Groups API URL (optional)"><input className="field" value={cfg.directoryGroupsUrl || ''} onChange={e => setField('directoryGroupsUrl', e.target.value)} /></Field>
                <div className="sm:col-span-2"><Field label="Directory API Bearer Token (encrypted, optional)"><input type="password" autoComplete="new-password" className="field" placeholder={editing?.hasApiToken ? 'Leave blank to keep' : 'Bearer token'} value={cfg.apiToken || ''} onChange={e => setField('apiToken', e.target.value)} /></Field></div>
              </>}
            </div>
          )}

          {protocol === 'SAML' && (
            <div className="grid gap-3 rounded-md border border-slate-200 p-4 sm:grid-cols-2 dark:border-slate-700">
              <div className="sm:col-span-2"><Field label="Metadata URL"><input className="field" placeholder="https://idp.company.com/metadata.xml" value={cfg.metadataUrl || ''} onChange={e => setField('metadataUrl', e.target.value)} /></Field></div>
              <Field label="Entity ID"><input className="field" value={cfg.entityId || ''} onChange={e => setField('entityId', e.target.value)} /></Field>
              <Field label="SSO URL"><input className="field" placeholder="https://idp.company.com/sso" value={cfg.ssoUrl || ''} onChange={e => setField('ssoUrl', e.target.value)} /></Field>
              <div className="sm:col-span-2"><Field label="IdP X.509 Certificate (PEM)"><textarea className="textarea font-mono text-xs" value={cfg.idpCert || ''} onChange={e => setField('idpCert', e.target.value)} /></Field></div>
              <Field label="ACS URL (override, optional)"><input className="field" placeholder="https://rbac.company.com/broker/<alias>/endpoint" value={cfg.acsUrl || ''} onChange={e => setField('acsUrl', e.target.value)} /></Field>
              <Field label="SLO URL (optional)"><input className="field" placeholder="https://idp.company.com/slo" value={cfg.sloUrl || ''} onChange={e => setField('sloUrl', e.target.value)} /></Field>
              <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={cfg.signRequests !== 'false'} onChange={e => setField('signRequests', String(e.target.checked))} />Sign AuthnRequests</label>
              <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={cfg.wantAssertionsSigned !== 'false'} onChange={e => setField('wantAssertionsSigned', String(e.target.checked))} />Require signed assertions</label>
              <Field label="User ID attribute"><input className="field" placeholder="uid" value={cfg.userIdAttr || ''} onChange={e => setField('userIdAttr', e.target.value)} /></Field>
              <Field label="Email attribute"><input className="field" placeholder="email" value={cfg.emailAttr || ''} onChange={e => setField('emailAttr', e.target.value)} /></Field>
              <Field label="Name attribute"><input className="field" placeholder="displayName" value={cfg.nameAttr || ''} onChange={e => setField('nameAttr', e.target.value)} /></Field>
              <Field label="Groups attribute"><input className="field" placeholder="groups" value={cfg.groupsAttr || ''} onChange={e => setField('groupsAttr', e.target.value)} /></Field>
              <Field label="Directory Users API URL (optional)"><input className="field" value={cfg.directoryUsersUrl || ''} onChange={e => setField('directoryUsersUrl', e.target.value)} /></Field>
              <Field label="Directory Groups API URL (optional)"><input className="field" value={cfg.directoryGroupsUrl || ''} onChange={e => setField('directoryGroupsUrl', e.target.value)} /></Field>
              <div className="sm:col-span-2"><Field label="Directory API Bearer Token (encrypted, optional)"><input type="password" autoComplete="new-password" className="field" placeholder={editing?.hasApiToken ? 'Leave blank to keep' : 'Bearer token'} value={cfg.apiToken || ''} onChange={e => setField('apiToken', e.target.value)} /></Field></div>
            </div>
          )}

          {protocol === 'CSV' && (
            <div className="space-y-3 rounded-md border border-slate-200 p-4 text-xs dark:border-slate-700">
              <div className="flex items-center justify-between gap-2">
                <strong>Bulk CSV Import Format (?)</strong>
                <Button type="button" size="sm" onClick={downloadCsvTemplate}><Download size={13} />Download Template</Button>
              </div>
              <p className="muted">Upload CSV files from the <strong>Directory Sync &amp; History</strong> tab with dry-run validation and reconciliation.</p>
              <pre className="overflow-x-auto rounded bg-slate-900 p-3 font-mono text-[11px] text-slate-100">{CSV_FORMAT_EXAMPLE}</pre>
            </div>
          )}

          {protocol === 'SCIM' && (
            <div className="grid gap-3 rounded-md border border-slate-200 p-4 sm:grid-cols-2 dark:border-slate-700">
              <div className="sm:col-span-2">
                <Field label="SCIM 2.0 Base URL"><input className="field font-mono text-xs" readOnly value={`${window.location.origin}/api/v1/scim/v2`} /></Field>
              </div>
              <div className="sm:col-span-2">
                <Field label="SCIM 2.0 Bearer Token (encrypted)"><input type="password" autoComplete="new-password" className="field" placeholder={editing?.hasApiToken ? 'Leave blank to keep' : 'Generate a strong random token'} value={cfg.apiToken || ''} onChange={e => setField('apiToken', e.target.value)} /></Field>
              </div>
              <p className="sm:col-span-2 text-xs muted">Supports RFC 7643/7644 endpoints: <code>/ServiceProviderConfig</code>, <code>/Schemas</code>, <code>/Users</code>, and <code>/Groups</code> (GET/POST/PATCH/DELETE).</p>
            </div>
          )}

          {protocol === 'KERBEROS' && (
            <div className="grid gap-3 rounded-md border border-slate-200 p-4 sm:grid-cols-2 dark:border-slate-700">
              <Field label="Kerberos Realm"><input className="field" placeholder="COMPANY.LOCAL" value={cfg.kerberosRealm || ''} onChange={e => setField('kerberosRealm', e.target.value)} /></Field>
              <Field label="KDC Host"><input className="field" placeholder="kdc.company.local:88" value={cfg.kdcHost || ''} onChange={e => setField('kdcHost', e.target.value)} /></Field>
              <Field label="Service Principal (SPN)"><input className="field" placeholder="HTTP/rbac.company.local@COMPANY.LOCAL" value={cfg.servicePrincipal || ''} onChange={e => setField('servicePrincipal', e.target.value)} /></Field>
              <Field label="Keytab Path (server-side)"><input className="field" placeholder="/etc/security/nexyom.keytab" value={cfg.keytabPath || ''} onChange={e => setField('keytabPath', e.target.value)} /></Field>
              <label className="sm:col-span-2 flex items-center gap-2 text-xs"><input type="checkbox" checked={cfg.allowFallbackLdap !== 'false'} onChange={e => setField('allowFallbackLdap', String(e.target.checked))} />Use linked AD/LDAP provider for user &amp; group directory sync</label>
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
