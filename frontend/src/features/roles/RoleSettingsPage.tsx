import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  GitBranch,
  Info,
  KeyRound,
  Lock,
  Save,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Trash2,
  UserPlus,
  Users,
  XCircle,
} from 'lucide-react'
import { api } from '../../lib/api'
import { prettyDate } from '../../lib/utils'
import { Badge, Button, Dialog, ErrorState, Field, Loading, PageHeading, statusTone } from '../../components/ui'
import { useUI } from '../../app/store'

type RoleTab =
  | 'overview'
  | 'permissions'
  | 'scopes'
  | 'capabilities'
  | 'assignment-settings'
  | 'assignments'
  | 'effective-access'

const TABS: { id: RoleTab; label: string; icon: typeof Info }[] = [
  { id: 'overview', label: 'Overview', icon: Info },
  { id: 'permissions', label: 'Permissions', icon: KeyRound },
  { id: 'scopes', label: 'Scopes', icon: GitBranch },
  { id: 'capabilities', label: 'Admin Capabilities', icon: UserPlus },
  { id: 'assignment-settings', label: 'Assignment Settings', icon: Sliders },
  { id: 'assignments', label: 'Assigned Users & Groups', icon: Users },
  { id: 'effective-access', label: 'Effective Access', icon: ShieldCheck },
]

const SCOPE_MODE_META: Record<'global'|'scoped'|'none', { label: string; tone: 'success'|'info'|'danger'; desc: string }> = {
  global: { label: 'Global Access', tone: 'success', desc: 'Role permissions apply across all scopes of this application (subject to policies and resource-scope restrictions).' },
  scoped: { label: 'Scoped Access', tone: 'info', desc: 'Role permissions apply ONLY to the selected scopes (and inheriting children). An empty selection strictly DENIES access.' },
  none: { label: 'No Access', tone: 'danger', desc: 'Explicitly denies scope access for this role across all endpoints until changed.' },
}

export function RoleSettingsPage() {
  const { appId, showToast } = useUI()
  const activeAppId = appId && appId !== 'global' && appId !== 'primary' ? appId : ''
  const qc = useQueryClient()
  const [params, setParams] = useSearchParams()
  const initialRoleId = params.get('roleId') || ''

  const matrixQ = useQuery({ queryKey: ['role-settings-matrix', activeAppId], queryFn: () => api.roleSettingsMatrix(activeAppId), enabled: Boolean(activeAppId) })
  const [search, setSearch] = useState('')
  const [typeFilter, setTypeFilter] = useState<'All'|'System'|'Default'|'Custom'>('All')
  const [selectedRoleId, setSelectedRoleId] = useState(initialRoleId)
  const [tab, setTab] = useState<RoleTab>('overview')

  // Local editable draft state
  const [draftDesc, setDraftDesc] = useState('')
  const [draftStatus, setDraftStatus] = useState<'Active'|'Draft'|'Paused'>('Active')
  const [draftScopeMode, setDraftScopeMode] = useState<'global'|'scoped'|'none'>('global')
  const [draftScopeIds, setDraftScopeIds] = useState<string[]>([])
  const [draftPerms, setDraftPerms] = useState<string[]>([])
  const [draftAssignSettings, setDraftAssignSettings] = useState({
    allowDirectAssignment: true,
    allowGroupAssignment: true,
    allowRoleInheritance: true,
    allowDelegatedAdmin: false,
    restrictions: '',
    requireExpiration: false,
    defaultExpirationDays: null as number | null,
  })
  const [dirty, setDirty] = useState(false)
  const [confirmSaveOpen, setConfirmSaveOpen] = useState(false)

  // Permissions tab UI state
  const [permSearch, setPermSearch] = useState('')
  const [permFilter, setPermFilter] = useState<'all'|'selected'|'unselected'>('all')
  const [collapsedModules, setCollapsedModules] = useState<Record<string, boolean>>({})

  // Reset selection and draft state whenever the active application workspace changes.
  useEffect(() => {
    setSelectedRoleId('')
    setDirty(false)
    setConfirmSaveOpen(false)
  }, [activeAppId])

  useEffect(() => {
    if (!selectedRoleId && matrixQ.data?.roles.length) {
      setSelectedRoleId(matrixQ.data.roles[0].id)
    }
  }, [matrixQ.data, selectedRoleId])

  const detailQ = useQuery({
    queryKey: ['role-detail', activeAppId, selectedRoleId],
    queryFn: () => api.roleDetail(selectedRoleId, activeAppId),
    enabled: Boolean(activeAppId) && !!selectedRoleId,
  })

  const impactQ = useQuery({
    queryKey: ['role-impact-preview', activeAppId, selectedRoleId, draftScopeMode, draftScopeIds.join(','), draftPerms.join(',')],
    queryFn: () => api.previewRoleImpact(selectedRoleId, {
      scopeAccessMode: draftScopeMode,
      scopeIds: draftScopeIds,
      permissions: draftPerms,
    }, activeAppId),
    enabled: Boolean(activeAppId) && confirmSaveOpen && !!selectedRoleId,
  })

  // Hydrate draft whenever a role loads
  useEffect(() => {
    if (!detailQ.data) return
    const r = detailQ.data.role
    setDraftDesc(r.description || '')
    setDraftStatus((r.status as 'Active'|'Draft'|'Paused') || 'Active')
    setDraftScopeMode(r.effectiveScopeMode)
    setDraftScopeIds(r.enabledScopeIds || [])
    setDraftPerms(detailQ.data.permissions || [])
    setDraftAssignSettings({
      allowDirectAssignment: r.assignmentSettings.allowDirectAssignment ?? true,
      allowGroupAssignment: r.assignmentSettings.allowGroupAssignment ?? true,
      allowRoleInheritance: r.assignmentSettings.allowRoleInheritance ?? true,
      allowDelegatedAdmin: r.assignmentSettings.allowDelegatedAdmin ?? false,
      restrictions: r.assignmentSettings.restrictions || '',
      requireExpiration: r.assignmentSettings.requireExpiration ?? false,
      defaultExpirationDays: r.assignmentSettings.defaultExpirationDays ?? null,
    })
    setDirty(false)
  }, [detailQ.data])

  const saveSettings = useMutation({
    mutationFn: async () => {
      const targetAppId = activeAppId
      const targetRoleId = selectedRoleId
      const res = await api.saveRoleSettings(targetRoleId, {
        description: draftDesc,
        status: draftStatus,
        scopeAccessMode: draftScopeMode,
        scopeIds: draftScopeMode === 'scoped' ? draftScopeIds : (draftScopeMode === 'none' ? [] : draftScopeIds),
        permissions: draftPerms,
        assignmentSettings: draftAssignSettings,
      }, targetAppId)
      return { res, targetAppId, targetRoleId }
    },
    onSuccess: ({ targetAppId, targetRoleId }) => {
      qc.invalidateQueries({ queryKey: ['role-detail', targetAppId, targetRoleId] })
      qc.invalidateQueries({ queryKey: ['role-settings-matrix', targetAppId] })
      qc.invalidateQueries({ queryKey: ['records', 'roles', targetAppId] })
      qc.invalidateQueries({ queryKey: ['role-scope-toggles', targetAppId] })
      setDirty(false)
      setConfirmSaveOpen(false)
      showToast('Role configuration saved')
    },
    onError: (err: Error) => showToast(err.message),
  })

  const toggleDelegated = useMutation({
    mutationFn: async ({ roleId, capability, enabled }: { roleId: string; capability: string; enabled: boolean }) => {
      const targetAppId = activeAppId
      const res = await api.toggleDelegatedPolicy(roleId, capability, enabled, targetAppId)
      return { res, targetAppId, roleId }
    },
    onSuccess: ({ res, targetAppId, roleId }) => {
      qc.invalidateQueries({ queryKey: ['role-detail', targetAppId, roleId] })
      qc.invalidateQueries({ queryKey: ['role-settings-matrix', targetAppId] })
      qc.invalidateQueries({ queryKey: ['records', 'policies', targetAppId] })
      showToast(res.enabled ? `Enabled capability '${res.capability}'` : `Disabled capability '${res.capability}'`)
    },
    onError: (err: Error) => showToast(err.message),
  })

  const revokeAssign = useMutation({
    mutationFn: async ({ kind, id }: { kind: string; id: string }) => {
      const targetAppId = activeAppId
      const targetRoleId = selectedRoleId
      await api.revokeAssignment(kind, id, targetAppId)
      return { targetAppId, targetRoleId }
    },
    onSuccess: ({ targetAppId, targetRoleId }) => {
      qc.invalidateQueries({ queryKey: ['role-detail', targetAppId, targetRoleId] })
      qc.invalidateQueries({ queryKey: ['role-settings-matrix', targetAppId] })
      qc.invalidateQueries({ queryKey: ['assignments', targetAppId] })
      showToast('Assignment revoked immediately')
    },
    onError: (err: Error) => showToast(err.message),
  })

  const deleteAssign = useMutation({
    mutationFn: async ({ kind, id }: { kind: string; id: string }) => {
      const targetAppId = activeAppId
      const targetRoleId = selectedRoleId
      await api.deleteAssignment(kind, id, targetAppId)
      return { targetAppId, targetRoleId }
    },
    onSuccess: ({ targetAppId, targetRoleId }) => {
      qc.invalidateQueries({ queryKey: ['role-detail', targetAppId, targetRoleId] })
      qc.invalidateQueries({ queryKey: ['role-settings-matrix', targetAppId] })
      qc.invalidateQueries({ queryKey: ['assignments', targetAppId] })
      showToast('Assignment removed')
    },
    onError: (err: Error) => showToast(err.message),
  })

  const filteredRoles = useMemo(() => {
    const q = search.trim().toLowerCase()
    return (matrixQ.data?.roles || []).filter(r => {
      const cat = r.isSystem ? 'System' : r.isDefault ? 'Default' : 'Custom'
      if (typeFilter !== 'All' && cat !== typeFilter) return false
      return !q || r.name.toLowerCase().includes(q) || (r.description || '').toLowerCase().includes(q)
    })
  }, [matrixQ.data, search, typeFilter])

  if (matrixQ.isLoading) return <Loading />
  if (matrixQ.isError) return <ErrorState message={matrixQ.error.message} retry={() => matrixQ.refetch()} />

  const detail = detailQ.data
  const isLocked = !!detail?.role.isSystem

  function selectRole(id: string) {
    setSelectedRoleId(id)
    setParams(prev => {
      prev.set('roleId', id)
      return prev
    }, { replace: true })
  }

  function togglePerm(pname: string) {
    if (isLocked) return
    setDraftPerms(cur => cur.includes(pname) ? cur.filter(p => p !== pname) : [...cur, pname])
    setDirty(true)
  }

  function toggleModuleAll(perms: string[]) {
    if (isLocked) return
    const allSelected = perms.every(p => draftPerms.includes(p))
    if (allSelected) {
      setDraftPerms(cur => cur.filter(p => !perms.includes(p)))
    } else {
      setDraftPerms(cur => Array.from(new Set([...cur, ...perms])))
    }
    setDirty(true)
  }

  function discardChanges() {
    if (!detail) return
    const r = detail.role
    setDraftDesc(r.description || '')
    setDraftStatus((r.status as 'Active'|'Draft'|'Paused') || 'Active')
    setDraftScopeMode(r.effectiveScopeMode)
    setDraftScopeIds(r.enabledScopeIds || [])
    setDraftPerms(detail.permissions || [])
    setDraftAssignSettings({ ...r.assignmentSettings })
    setDirty(false)
  }

  const scopedEmptyWarning = draftScopeMode === 'scoped' && draftScopeIds.length === 0

  return (
    <>
      <PageHeading
        eyebrow="Role management & delegated administration"
        title="Role Settings"
        description="Configure permissions, explicit scope access modes, independent administrative capabilities, assignment settings, and effective access per role."
        action={
          detail && !isLocked && dirty ? (
            <div className="flex items-center gap-2">
              <Badge tone="warning">Unsaved changes</Badge>
              <Button size="sm" onClick={discardChanges}>Discard</Button>
              <Button size="sm" variant="primary" onClick={() => setConfirmSaveOpen(true)} disabled={saveSettings.isPending}>
                <Save size={14} />Save configuration
              </Button>
            </div>
          ) : undefined
        }
      />

      <div className="grid gap-5 lg:grid-cols-[290px_1fr]">
        {/* Role selector sidebar */}
        <aside className="surface h-fit space-y-3 rounded-lg p-3.5">
          <div className="relative">
            <Search size={14} className="absolute left-3 top-2.5 text-slate-400" />
            <input className="field h-9 pl-9 text-xs" placeholder="Search roles..." value={search} onChange={e => setSearch(e.target.value)} />
          </div>
          <div className="flex flex-wrap gap-1">
            {(['All', 'System', 'Default', 'Custom'] as const).map(f => (
              <button
                key={f}
                type="button"
                onClick={() => setTypeFilter(f)}
                className={`rounded-md px-2 py-1 text-[10px] font-semibold transition ${typeFilter === f ? 'bg-blue-600 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300'}`}
              >
                {f}
              </button>
            ))}
          </div>
          <div className="max-h-[600px] space-y-1.5 overflow-y-auto pr-0.5">
            {filteredRoles.length === 0 ? (
              <p className="py-6 text-center text-xs muted">No matching roles.</p>
            ) : filteredRoles.map(item => {
              const active = selectedRoleId === item.id
              const modeMeta = SCOPE_MODE_META[item.effectiveScopeMode]
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => selectRole(item.id)}
                  className={`w-full rounded-md border p-2.5 text-left transition ${
                    active
                      ? 'border-blue-500 bg-blue-50/70 ring-1 ring-blue-500/20 dark:border-blue-400 dark:bg-blue-500/15'
                      : 'border-slate-200 bg-white hover:border-blue-300 dark:border-slate-700 dark:bg-slate-900/50'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-xs font-bold">{item.name}</span>
                    {item.isSystem ? <Lock size={12} className="shrink-0 text-amber-500" /> : <Badge tone={item.isDefault ? 'info' : 'neutral'}>{item.isDefault ? 'Default' : 'Custom'}</Badge>}
                  </div>
                  <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[10px] muted">
                    <span className={modeMeta.tone === 'danger' ? 'font-semibold text-red-600' : ''}>{modeMeta.label}</span>
                    <span>· {item.permissionCount} perm</span>
                    {item.delegatedCapabilities.length > 0 && <span>· {item.delegatedCapabilities.length} admin cap</span>}
                  </div>
                </button>
              )
            })}
          </div>
        </aside>

        {/* Role detail workspace */}
        {!selectedRoleId ? (
          <div className="surface flex items-center justify-center rounded-lg p-12 text-xs muted">Select a role to configure.</div>
        ) : detailQ.isLoading ? (
          <div className="surface rounded-lg p-8"><Loading /></div>
        ) : detailQ.isError || !detail ? (
          <div className="surface rounded-lg p-8"><ErrorState message={detailQ.error?.message || 'Unable to load role'} retry={() => detailQ.refetch()} /></div>
        ) : (
          <div className="space-y-4">
            {/* Header card */}
            <section className="surface rounded-lg p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="text-base font-bold text-slate-900 dark:text-white">{detail.role.name}</h2>
                    <Badge tone={detail.role.isSystem ? 'warning' : detail.role.isDefault ? 'info' : 'neutral'}>
                      {detail.role.isSystem && <Lock size={10} />}
                      {detail.role.isSystem ? 'System Role · Protected' : detail.role.isDefault ? 'Default Role' : 'Custom Role'}
                    </Badge>
                    <Badge tone={statusTone(detail.role.status)}>{detail.role.status}</Badge>
                    <Badge tone={SCOPE_MODE_META[detail.role.effectiveScopeMode].tone}>{SCOPE_MODE_META[detail.role.effectiveScopeMode].label}</Badge>
                  </div>
                  <p className="mt-1 text-xs muted">
                    Application: <strong className="text-slate-700 dark:text-slate-200">{detail.role.applicationName}</strong> · {draftPerms.length} permission(s) · {detail.assignments.filter(a => a.status === 'Active').length} active assignment(s) · {detail.delegatedCatalog.filter(c => c.enabled).length} admin capability(ies)
                  </p>
                </div>
                <div className="flex items-center gap-2 text-[11px] muted">
                  <ShieldAlert size={13} className="text-blue-600" />
                  <span>Scope depth never grants admin authority</span>
                </div>
              </div>

              {/* Tab Bar */}
              <div className="mt-4 flex flex-wrap gap-1 border-t border-slate-100 pt-3 dark:border-slate-800">
                {TABS.map(t => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setTab(t.id)}
                    className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition ${
                      tab === t.id
                        ? 'bg-blue-600 text-white'
                        : 'text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'
                    }`}
                  >
                    <t.icon size={13} />{t.label}
                  </button>
                ))}
              </div>
            </section>

            {/* Unsaved changes bar */}
            {dirty && !isLocked && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs text-amber-900 dark:border-amber-500/40 dark:bg-amber-500/10 dark:text-amber-200">
                <span className="flex items-center gap-2 font-medium"><AlertTriangle size={14} />You have unsaved configuration changes for <strong>{detail.role.name}</strong>.</span>
                <div className="flex gap-2">
                  <Button size="sm" onClick={discardChanges}>Discard</Button>
                  <Button size="sm" variant="primary" onClick={() => setConfirmSaveOpen(true)}><Save size={13} />Save changes</Button>
                </div>
              </div>
            )}

            {/* TAB 1: Overview */}
            {tab === 'overview' && (
              <section className="surface space-y-4 rounded-lg p-5">
                <div className="grid gap-4 sm:grid-cols-2">
                  <Field label="Role Name"><input className="field bg-slate-50 dark:bg-slate-800/60" readOnly value={detail.role.name} /></Field>
                  <Field label="Role Type"><input className="field bg-slate-50 dark:bg-slate-800/60" readOnly value={detail.role.type} /></Field>
                  <Field label="Associated Application"><input className="field bg-slate-50 dark:bg-slate-800/60" readOnly value={detail.role.applicationName} /></Field>
                  <Field label="Status">
                    <select className="field" disabled={isLocked} value={draftStatus} onChange={e => { setDraftStatus(e.target.value as 'Active'|'Draft'|'Paused'); setDirty(true) }}>
                      <option value="Active">Active</option>
                      <option value="Draft">Draft</option>
                      <option value="Paused">Paused</option>
                    </select>
                  </Field>
                </div>
                <Field label="Description">
                  <textarea className="textarea" disabled={isLocked} value={draftDesc} onChange={e => { setDraftDesc(e.target.value); setDirty(true) }} placeholder="Describe the purpose and responsibilities of this role" />
                </Field>
                <div className="grid gap-3 border-t border-slate-100 pt-4 text-xs sm:grid-cols-4 dark:border-slate-800">
                  <div><p className="section-title">Assigned Users</p><p className="mt-1 text-base font-bold tabular-nums">{detail.assignments.filter(a => a.principalType === 'User' && a.status === 'Active').length}</p></div>
                  <div><p className="section-title">Assigned Groups</p><p className="mt-1 text-base font-bold tabular-nums">{detail.assignments.filter(a => a.principalType === 'Group' && a.status === 'Active').length}</p></div>
                  <div><p className="section-title">Created</p><p className="mt-1 font-medium">{detail.role.createdAt ? prettyDate(detail.role.createdAt) : '—'}</p></div>
                  <div><p className="section-title">Last Updated</p><p className="mt-1 font-medium">{detail.role.updatedAt ? prettyDate(detail.role.updatedAt) : '—'}</p></div>
                </div>
              </section>
            )}

            {/* TAB 2: Permissions */}
            {tab === 'permissions' && (
              <section className="surface space-y-4 rounded-lg p-5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="relative">
                      <Search size={14} className="absolute left-3 top-2.5 text-slate-400" />
                      <input className="field h-9 w-56 pl-9 text-xs" placeholder="Search modules or actions..." value={permSearch} onChange={e => setPermSearch(e.target.value)} />
                    </div>
                    <select className="field h-9 w-36 text-xs" value={permFilter} onChange={e => setPermFilter(e.target.value as 'all'|'selected'|'unselected')}>
                      <option value="all">All actions</option>
                      <option value="selected">Selected only</option>
                      <option value="unselected">Unselected only</option>
                    </select>
                  </div>
                  <Badge tone="info">{draftPerms.length} selected</Badge>
                </div>

                {detail.modules.length === 0 ? (
                  <p className="py-6 text-center text-xs muted">No discovered resources or actions yet. Map endpoints in API Discovery first.</p>
                ) : (
                  <div className="space-y-3">
                    {detail.modules.map(mod => {
                      const q = permSearch.trim().toLowerCase()
                      const visibleRes = mod.resources.map(res => ({
                        ...res,
                        actions: res.actions.filter(a => {
                          const isSel = draftPerms.includes(a.permission)
                          if (permFilter === 'selected' && !isSel) return false
                          if (permFilter === 'unselected' && isSel) return false
                          if (!q) return true
                          return mod.module.toLowerCase().includes(q) || res.resource.toLowerCase().includes(q) || a.action.toLowerCase().includes(q) || a.permission.toLowerCase().includes(q)
                        }),
                      })).filter(r => r.actions.length > 0)
                      if (visibleRes.length === 0) return null
                      const modAllPerms = visibleRes.flatMap(r => r.actions.map(a => a.permission))
                      const allChecked = modAllPerms.length > 0 && modAllPerms.every(p => draftPerms.includes(p))
                      const collapsed = !!collapsedModules[mod.module]
                      return (
                        <div key={mod.module} className="overflow-hidden rounded-lg border border-slate-200 dark:border-slate-700">
                          <div className="flex items-center justify-between bg-slate-50 px-4 py-2.5 dark:bg-[#14233a]">
                            <button type="button" onClick={() => setCollapsedModules(c => ({ ...c, [mod.module]: !c[mod.module] }))} className="flex items-center gap-2 text-xs font-bold">
                              {collapsed ? <ChevronRight size={14} /> : <ChevronDown size={14} />}
                              <span>{mod.module}</span>
                              <Badge tone="neutral">{visibleRes.length} resource(s)</Badge>
                            </button>
                            <label className="flex cursor-pointer items-center gap-1.5 text-[11px] font-semibold">
                              <input type="checkbox" className="accent-blue-600" disabled={isLocked} checked={allChecked} onChange={() => toggleModuleAll(modAllPerms)} />
                              Select all
                            </label>
                          </div>
                          {!collapsed && (
                            <div className="divide-y divide-slate-100 dark:divide-slate-800">
                              {visibleRes.map(res => (
                                <div key={res.resourceId} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs">
                                  <div className="min-w-[160px]">
                                    <p className="font-semibold text-slate-900 dark:text-white">{res.resource}</p>
                                    {res.description && <p className="text-[11px] muted">{res.description}</p>}
                                  </div>
                                  <div className="flex flex-wrap gap-3">
                                    {res.actions.map(a => {
                                      const on = draftPerms.includes(a.permission)
                                      return (
                                        <label key={a.resourceActionId} className={`inline-flex cursor-pointer items-center gap-1.5 rounded border px-2.5 py-1 transition ${on ? 'border-blue-400 bg-blue-50 text-blue-700 dark:border-blue-500/50 dark:bg-blue-500/15 dark:text-blue-300' : 'border-slate-200 dark:border-slate-700'}`}>
                                          <input type="checkbox" className="accent-blue-600" disabled={isLocked} checked={on} onChange={() => togglePerm(a.permission)} />
                                          <span className="font-medium">{a.action}</span>
                                        </label>
                                      )
                                    })}
                                  </div>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      )
                    })}
                  </div>
                )}

                {draftPerms.length > 0 && (
                  <div className="border-t border-slate-100 pt-3 dark:border-slate-800">
                    <p className="section-title mb-2">Selected permission summary</p>
                    <div className="flex flex-wrap gap-1.5">
                      {draftPerms.sort().map(p => <Badge key={p} tone={p.endsWith(':write') ? 'warning' : 'info'}>{p}</Badge>)}
                    </div>
                  </div>
                )}
              </section>
            )}

            {/* TAB 3: Scopes */}
            {tab === 'scopes' && (
              <section className="surface space-y-5 rounded-lg p-5">
                <div>
                  <h3 className="text-sm font-bold">Explicit Scope Access Mode</h3>
                  <p className="mt-1 text-xs muted">Scope hierarchy controls <strong>where</strong> resource permissions apply — never how much administrative authority a role receives. Actual scope instances are selected during Access Assignment.</p>
                </div>

                <div className="grid gap-3 md:grid-cols-3">
                  {(['global', 'scoped', 'none'] as const).map(mode => {
                    const meta = SCOPE_MODE_META[mode]
                    const active = draftScopeMode === mode
                    return (
                      <button
                        key={mode}
                        type="button"
                        disabled={isLocked}
                        onClick={() => { setDraftScopeMode(mode); setDirty(true) }}
                        className={`rounded-lg border p-3.5 text-left transition disabled:opacity-60 ${
                          active
                            ? 'border-blue-500 bg-blue-50/70 ring-1 ring-blue-500/20 dark:border-blue-400 dark:bg-blue-500/15'
                            : 'border-slate-200 hover:border-blue-300 dark:border-slate-700'
                        }`}
                      >
                        <div className="flex items-center justify-between">
                          <span className="text-xs font-bold">{meta.label}</span>
                          {active && <CheckCircle2 size={14} className="text-blue-600" />}
                        </div>
                        <p className="mt-1.5 text-[11px] leading-4 muted">{meta.desc}</p>
                      </button>
                    )
                  })}
                </div>

                {scopedEmptyWarning && (
                  <div className="flex items-center gap-2 rounded-lg border border-red-300 bg-red-50 px-3.5 py-2.5 text-xs text-red-700 dark:border-red-500/40 dark:bg-red-500/10 dark:text-red-300">
                    <XCircle size={15} />
                    <span><strong>No scopes selected:</strong> An empty selection under Scoped Access strictly DENIES access and never grants unrestricted access.</span>
                  </div>
                )}

                {draftScopeMode === 'scoped' && (
                  <div className="space-y-2 border-t border-slate-100 pt-4 dark:border-slate-800">
                    <p className="text-xs font-semibold">Allowed Scope Types / Scopes</p>
                    {detail.scopes.length === 0 ? (
                      <p className="text-xs muted">Create scopes in Scopes &amp; Hierarchy first.</p>
                    ) : (
                      <div className="space-y-1.5">
                        {detail.scopes.map(s => {
                          const on = draftScopeIds.includes(s.id)
                          return (
                            <label key={s.id} className="flex cursor-pointer items-center justify-between gap-3 rounded-md border border-slate-200 px-3 py-2 text-xs hover:border-blue-300 dark:border-slate-700" style={{ marginLeft: `${Math.max(0, s.level - 1) * 18}px` }}>
                              <div className="flex items-center gap-2">
                                <input
                                  type="checkbox"
                                  className="accent-blue-600"
                                  disabled={isLocked}
                                  checked={on}
                                  onChange={() => {
                                    setDraftScopeIds(cur => cur.includes(s.id) ? cur.filter(id => id !== s.id) : [...cur, s.id])
                                    setDirty(true)
                                  }}
                                />
                                <Badge tone="neutral">#{s.level}</Badge>
                                <span className="font-semibold">{s.name}</span>
                                <span className="text-[10px] muted">{s.inheritPermissions ? 'Inherits parent' : 'Isolated'}</span>
                              </div>
                              {s.isSystem && <Badge tone="warning"><Lock size={10} />System</Badge>}
                            </label>
                          )
                        })}
                      </div>
                    )}
                  </div>
                )}
              </section>
            )}

            {/* TAB 4: Administrative Capabilities */}
            {tab === 'capabilities' && (
              <section className="surface space-y-4 rounded-lg p-5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-bold">Delegated Administrative Capabilities</h3>
                    <p className="mt-0.5 text-xs muted">Loaded dynamically from the backend and enforced on every corresponding API endpoint. Completely independent of scope hierarchy depth and resource permissions.</p>
                  </div>
                  <Badge tone="info">{detail.delegatedCatalog.filter(c => c.enabled).length} / {detail.delegatedCatalog.length} enabled</Badge>
                </div>
                <div className="grid gap-2.5 sm:grid-cols-2">
                  {detail.delegatedCatalog.map(cap => (
                    <div key={cap.key} className="flex items-start justify-between gap-3 rounded-lg border border-slate-200 p-3.5 text-xs dark:border-slate-700">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-semibold">{cap.label}</span>
                          <Badge tone="neutral">{cap.category}</Badge>
                        </div>
                        <p className="mt-1 text-[11px] muted">{cap.description}</p>
                        <code className="mt-1 block text-[10px] text-slate-400">{cap.key}</code>
                      </div>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={cap.enabled}
                        aria-label={`Toggle ${cap.label}`}
                        disabled={isLocked || toggleDelegated.isPending}
                        onClick={() => toggleDelegated.mutate({ roleId: detail.role.id, capability: cap.key, enabled: !cap.enabled })}
                        className={`shrink-0 rounded-full border p-0.5 transition disabled:cursor-not-allowed disabled:opacity-50 ${cap.enabled ? 'border-emerald-400 bg-emerald-600' : 'border-slate-300 bg-slate-200 dark:border-slate-600 dark:bg-slate-700'}`}
                      >
                        <span className={`block h-4 w-4 rounded-full bg-white transition ${cap.enabled ? 'translate-x-4' : 'translate-x-0'}`} />
                      </button>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* TAB 5: Assignment Settings */}
            {tab === 'assignment-settings' && (
              <section className="surface space-y-4 rounded-lg p-5">
                <div className="grid gap-3 sm:grid-cols-2">
                  {([
                    ['allowDirectAssignment', 'Direct user assignment', 'Allow assigning this role directly to individual users.'],
                    ['allowGroupAssignment', 'Group-based assignment', 'Allow mapping this role to groups so members inherit it.'],
                    ['allowRoleInheritance', 'Role inheritance', 'Allow scope hierarchy inheritance for assignments of this role.'],
                    ['allowDelegatedAdmin', 'Delegated administration', 'Allow delegated admins within authority to assign this role.'],
                    ['requireExpiration', 'Require assignment expiration', 'Require an expiration timestamp on every new assignment.'],
                  ] as const).map(([key, label, desc]) => (
                    <label key={key} className="flex cursor-pointer items-start justify-between gap-3 rounded-lg border border-slate-200 p-3 text-xs dark:border-slate-700">
                      <div>
                        <p className="font-semibold">{label}</p>
                        <p className="mt-0.5 text-[11px] muted">{desc}</p>
                      </div>
                      <input
                        type="checkbox"
                        className="mt-0.5 accent-blue-600"
                        disabled={isLocked}
                        checked={Boolean(draftAssignSettings[key])}
                        onChange={e => { setDraftAssignSettings(s => ({ ...s, [key]: e.target.checked })); setDirty(true) }}
                      />
                    </label>
                  ))}
                </div>

                <Field label="Assignment restrictions (notes)">
                  <textarea className="textarea" disabled={isLocked} value={draftAssignSettings.restrictions} onChange={e => { setDraftAssignSettings(s => ({ ...s, restrictions: e.target.value })); setDirty(true) }} placeholder="Optional operational restrictions or approval guidelines" />
                </Field>

                {/* Mandatory read-only anti-escalation notice */}
                <div className="flex items-start gap-3 rounded-lg border border-emerald-200 bg-emerald-50/70 p-3.5 text-xs text-emerald-900 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-200">
                  <Lock size={15} className="mt-0.5 shrink-0" />
                  <div>
                    <p className="font-bold">Mandatory Privilege-Escalation Prevention (Always Enforced)</p>
                    <p className="mt-0.5 text-[11px]">{detail.privilegeEscalationPrevention.description}</p>
                  </div>
                </div>
              </section>
            )}

            {/* TAB 6: Assigned Users & Groups */}
            {tab === 'assignments' && (
              <section className="surface overflow-hidden rounded-lg">
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[760px] text-xs">
                    <thead className="bg-slate-50 dark:bg-[#14233a]">
                      <tr>{['Principal', 'Identity Source', 'Scope', 'Type', 'Assigned By', 'Date', 'Expiration', 'Status', ''].map(h => <th key={h} className="table-head px-4 py-2.5 text-left">{h}</th>)}</tr>
                    </thead>
                    <tbody>
                      {detail.assignments.length === 0 ? (
                        <tr><td colSpan={9} className="px-4 py-8 text-center muted">No users or groups assigned to this role yet.</td></tr>
                      ) : detail.assignments.map(a => (
                        <tr key={`${a.kind}-${a.id}`} className="border-t border-slate-100 dark:border-slate-800">
                          <td className="px-4 py-2.5 font-semibold">{a.principalName} <span className="ml-1 text-[10px] muted">({a.principalType})</span></td>
                          <td className="px-4 py-2.5 muted">{a.identitySource}</td>
                          <td className="px-4 py-2.5"><Badge tone="neutral">{a.scopeValue}</Badge></td>
                          <td className="px-4 py-2.5">{a.assignmentType}</td>
                          <td className="px-4 py-2.5 muted">{a.assignedBy}</td>
                          <td className="px-4 py-2.5 muted">{a.assignedAt ? prettyDate(a.assignedAt) : '—'}</td>
                          <td className="px-4 py-2.5 muted">{a.expiresAt ? prettyDate(a.expiresAt) : 'No expiry'}</td>
                          <td className="px-4 py-2.5"><Badge tone={a.status === 'Active' ? 'success' : a.status === 'Expired' ? 'warning' : 'danger'}>{a.status}</Badge></td>
                          <td className="px-4 py-2.5 text-right">
                            {a.isImmutable ? (
                              <Badge tone="warning"><Lock size={10} />Immutable</Badge>
                            ) : (
                              <div className="flex justify-end gap-1">
                                {a.status === 'Active' && <Button size="sm" variant="ghost" onClick={() => revokeAssign.mutate({ kind: a.kind, id: a.id })}>Revoke</Button>}
                                <Button size="icon" variant="ghost" aria-label="Remove assignment" onClick={() => deleteAssign.mutate({ kind: a.kind, id: a.id })}><Trash2 size={13} /></Button>
                              </div>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            )}

            {/* TAB 7: Effective Access */}
            {tab === 'effective-access' && (
              <section className="surface overflow-hidden rounded-lg">
                <div className="border-b border-slate-100 px-5 py-3 text-xs muted dark:border-slate-800">
                  Shows resulting permissions derived from role grants, explicit scope access mode, and attached policies ({detail.policies.length} policy link(s)).
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[640px] text-xs">
                    <thead className="bg-slate-50 dark:bg-[#14233a]">
                      <tr>{['Permission', 'Decision', 'Source', 'Explanation'].map(h => <th key={h} className="table-head px-4 py-2.5 text-left">{h}</th>)}</tr>
                    </thead>
                    <tbody>
                      {detail.effectiveAccess.length === 0 ? (
                        <tr><td colSpan={4} className="px-4 py-8 text-center muted">No permissions configured on this role yet.</td></tr>
                      ) : detail.effectiveAccess.map(row => (
                        <tr key={row.permission} className="border-t border-slate-100 dark:border-slate-800">
                          <td className="px-4 py-2.5 font-mono font-semibold">{row.permission}</td>
                          <td className="px-4 py-2.5"><Badge tone={row.decision === 'ALLOW' ? 'success' : 'danger'}>{row.decision}</Badge></td>
                          <td className="px-4 py-2.5 muted">{row.source}</td>
                          <td className="px-4 py-2.5 muted">{row.reason}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            )}
          </div>
        )}
      </div>

      {/* Confirmation dialog for sensitive role configuration changes */}
      <Dialog
        open={confirmSaveOpen}
        onOpenChange={setConfirmSaveOpen}
        title="Confirm role configuration changes"
        description={`Apply updates to '${detail?.role.name || ''}'? Cached authorization decisions will be invalidated immediately.`}
        footer={
          <>
            <Button onClick={() => setConfirmSaveOpen(false)}>Cancel</Button>
            <Button variant="primary" disabled={saveSettings.isPending} onClick={() => saveSettings.mutate()}>
              {saveSettings.isPending ? 'Saving...' : 'Confirm & Save'}
            </Button>
          </>
        }
      >
        <div className="space-y-3 text-xs">
          {impactQ.isLoading ? (
            <p className="muted">Calculating impact preview (read-only)...</p>
          ) : impactQ.isError ? (
            <p className="text-red-600">Unable to load impact preview: {impactQ.error instanceof Error ? impactQ.error.message : 'Error'}</p>
          ) : impactQ.data ? (
            <>
              <div className="grid grid-cols-3 gap-2 rounded-md border border-slate-200 bg-slate-50/70 p-2.5 text-center dark:border-slate-700 dark:bg-slate-800/40">
                <div><p className="text-[10px] uppercase muted">Affected Users</p><p className="text-sm font-bold">{impactQ.data.affectedUserCount}</p></div>
                <div><p className="text-[10px] uppercase muted">Affected Groups</p><p className="text-sm font-bold">{impactQ.data.affectedGroupCount}</p></div>
                <div><p className="text-[10px] uppercase muted">Scope Instances</p><p className="text-sm font-bold">{impactQ.data.affectedScopeInstanceCount}</p></div>
              </div>
              <p><strong>Scope Mode:</strong> <span className="font-mono">{impactQ.data.currentScopeAccessMode}</span> → <span className="font-mono">{impactQ.data.proposedScopeAccessMode}</span></p>
              {impactQ.data.permissionsAdded.length > 0 && (
                <div><p className="font-semibold text-emerald-700 dark:text-emerald-300">Permissions added ({impactQ.data.permissionsAdded.length}):</p><p className="font-mono text-[11px]">{impactQ.data.permissionsAdded.join(', ')}</p></div>
              )}
              {impactQ.data.permissionsRemoved.length > 0 && (
                <div><p className="font-semibold text-red-700 dark:text-red-300">Permissions removed ({impactQ.data.permissionsRemoved.length}):</p><p className="font-mono text-[11px]">{impactQ.data.permissionsRemoved.join(', ')}</p></div>
              )}
              {impactQ.data.scopesAdded.length > 0 && (
                <div><p className="font-semibold text-emerald-700 dark:text-emerald-300">Scopes added:</p><p className="text-[11px]">{impactQ.data.scopesAdded.join(', ')}</p></div>
              )}
              {impactQ.data.scopesRemoved.length > 0 && (
                <div><p className="font-semibold text-red-700 dark:text-red-300">Scopes removed:</p><p className="text-[11px]">{impactQ.data.scopesRemoved.join(', ')}</p></div>
              )}
            </>
          ) : null}
          {scopedEmptyWarning && (
            <p className="font-semibold text-red-600">Warning: Saving Scoped Access with 0 scopes selected will deny all access for this role.</p>
          )}
        </div>
      </Dialog>
    </>
  )
}
