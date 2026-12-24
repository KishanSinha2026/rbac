import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { GitBranch, KeyRound, Lock, Plus, ShieldCheck, Trash2, Users, UsersRound } from 'lucide-react'
import { api } from '../../lib/api'
import { Badge, Button, Dialog, Field } from '../../components/ui'
import { useUI } from '../../app/store'
import type { RecordItem, ScopeInstanceItem } from '../../lib/types'

type ScopeTab = 'permissions'|'roles'|'policies'|'users'|'groups'|'instances'

interface Props {
  scope: RecordItem
  instances: ScopeInstanceItem[]
  users: RecordItem[]
  groups: RecordItem[]
  roles: RecordItem[]
  resources: RecordItem[]
}

export function ScopeSettingsPanel({ scope, instances, users, groups, roles, resources }: Props) {
  const { showToast } = useUI()
  const qc = useQueryClient()
  const [tab, setTab] = useState<ScopeTab>('permissions')

  const assignmentsQ = useQuery({ queryKey: ['assignments'], queryFn: api.listAssignments })
  const rsaQ = useQuery({ queryKey: ['resource-scope-actions'], queryFn: api.resourceScopeActions })
  const roleTogglesQ = useQuery({ queryKey: ['role-scope-toggles'], queryFn: api.roleScopeToggles })
  const policiesQ = useQuery({ queryKey: ['scope-policies', scope.id], queryFn: () => api.listScopePolicies(scope.id) })

  const activeRoles = roles.filter(r => r.status === 'Active' && r.type !== 'System')
  const instanceIds = new Set(instances.map(i => i.id))
  const isSystemLocked = ['system', 'built-in'].includes(String(scope.type || '').toLowerCase())

  // Scoped instance form
  const [instValue, setInstValue] = useState('')
  const [instParentId, setInstParentId] = useState('')
  const [instInherit, setInstInherit] = useState(true)

  // Scoped role/user/group assignment state
  const [roleInstId, setRoleInstId] = useState('')
  const [userId, setUserId] = useState('')
  const [userRoleId, setUserRoleId] = useState('')
  const [groupId, setGroupId] = useState('')
  const [groupRoleId, setGroupRoleId] = useState('')

  // New scoped role state
  const [newRoleName, setNewRoleName] = useState('')
  const [newRoleType, setNewRoleType] = useState<'Custom'|'System'>('Custom')
  const [confirmLockOpen, setConfirmLockOpen] = useState(false)

  // New scoped policy state
  const [polName, setPolName] = useState('')
  const [polEffect, setPolEffect] = useState<'Allow'|'Deny'>('Allow')
  const [polType, setPolType] = useState<'Scope'|'System'>('Scope')
  const [polPriority, setPolPriority] = useState('100')
  const [polInstId, setPolInstId] = useState('')
  const [polResourceId, setPolResourceId] = useState('')
  const [polRoleId, setPolRoleId] = useState('')
  const [polGroupId, setPolGroupId] = useState('')
  const [polAllowNoRole, setPolAllowNoRole] = useState(false)

  const togglePerm = useMutation({
    mutationFn: ({ raId, scopeIds }: { raId: string; scopeIds: string[] }) => api.saveResourceScopeActions(raId, scopeIds),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['resource-scope-actions'] }); showToast(`Updated permission boundary for ${scope.name}`) },
    onError: (e: Error) => showToast(e.message),
  })

  const addInstance = useMutation({
    mutationFn: () => api.createScopeInstance(scope.id, { value: instValue, displayName: instValue, parentId: instParentId || null, inheritFromParent: instInherit }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['scope-instances', scope.id] }); setInstValue(''); setInstParentId(''); showToast('Scope instance added') },
    onError: (e: Error) => showToast(e.message),
  })

  const delInstance = useMutation({
    mutationFn: (id: string) => api.deleteScopeInstance(id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['scope-instances', scope.id] }); showToast('Scope instance deleted') },
    onError: (e: Error) => showToast(e.message),
  })

  const toggleScopeRole = useMutation({
    mutationFn: ({ roleId, enabled }: { roleId: string; enabled: boolean }) => api.toggleScopeRole(scope.id, roleId, enabled),
    onSuccess: (_res, vars) => {
      qc.invalidateQueries({ queryKey: ['role-scope-toggles'] })
      showToast(vars.enabled ? `Role enabled in ${scope.name}` : `Role removed from ${scope.name}`)
    },
    onError: (e: Error) => showToast(e.message),
  })

  const createRole = useMutation({
    mutationFn: () => api.create('roles', { name: newRoleName.trim(), description: `Role for ${scope.name} scope`, type: newRoleType, status: 'Active' }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['records', 'roles'] }); setNewRoleName(''); setNewRoleType('Custom'); showToast(newRoleType === 'System' ? 'System role created (locked)' : 'Role created') },
    onError: (e: Error) => showToast(e.message),
  })

  const lockScopeAsSystem = useMutation({
    mutationFn: () => api.update('scopes', scope.id, { type: 'System' }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['records', 'scopes'] })
      setConfirmLockOpen(false)
      showToast(`'${scope.name}' is now a System scope (locked)`)
    },
    onError: (e: Error) => showToast(e.message),
  })

  const assignUser = useMutation({
    mutationFn: () => api.assignUserRole({ userId, roleId: userRoleId, scopeInstanceId: roleInstId }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['assignments'] }); setUserId(''); setUserRoleId(''); showToast('User assigned to scope') },
    onError: (e: Error) => showToast(e.message),
  })

  const assignGroup = useMutation({
    mutationFn: () => api.assignGroupRole({ groupId, roleId: groupRoleId, scopeInstanceId: roleInstId }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['assignments'] }); setGroupId(''); setGroupRoleId(''); showToast('Group assigned to scope') },
    onError: (e: Error) => showToast(e.message),
  })

  const revokeAssignment = useMutation({
    mutationFn: ({ kind, id }: { kind: string; id: string }) => api.deleteAssignment(kind, id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['assignments'] }); showToast('Assignment revoked') },
    onError: (e: Error) => showToast(e.message),
  })

  const createPolicy = useMutation({
    mutationFn: () => api.createScopePolicy(scope.id, {
      name: polName.trim(),
      effect: polEffect,
      type: polType,
      priority: Number(polPriority) || 100,
      unconditional: true,
      allowWithoutRole: polAllowNoRole,
      scopeInstanceId: polInstId || null,
      resourceId: polResourceId || null,
      roleId: polRoleId || null,
      groupId: polGroupId || null,
    }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['scope-policies', scope.id] })
      qc.invalidateQueries({ queryKey: ['records', 'policies'] })
      setPolName('')
      showToast(`Policy created for ${scope.name}`)
    },
    onError: (e: Error) => showToast(e.message),
  })

  const deletePolicy = useMutation({
    mutationFn: (id: string) => api.deleteScopePolicy(scope.id, id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['scope-policies', scope.id] })
      qc.invalidateQueries({ queryKey: ['records', 'policies'] })
      showToast('Policy deleted')
    },
    onError: (e: Error) => showToast(e.message),
  })

  const scopedUserAssignments = (assignmentsQ.data?.userAssignments || []).filter(a => a.scopeInstanceId && instanceIds.has(String(a.scopeInstanceId)))
  const scopedGroupAssignments = (assignmentsQ.data?.groupAssignments || []).filter(a => a.scopeInstanceId && instanceIds.has(String(a.scopeInstanceId)))
  const activePolicies = policiesQ.data || []
  const allowedPermCount = (rsaQ.data?.resourceActions || []).filter(ra => ra.allowedScopeIds.includes(scope.id)).length

  const tabs: { id: ScopeTab; label: string; icon: typeof KeyRound; count?: number }[] = [
    { id: 'permissions', label: 'Permissions', icon: KeyRound, count: allowedPermCount },
    { id: 'roles', label: 'Roles', icon: ShieldCheck, count: new Set([...scopedUserAssignments, ...scopedGroupAssignments].map(a => String(a.roleId))).size },
    { id: 'policies', label: 'Policies', icon: Lock, count: activePolicies.length },
    { id: 'users', label: 'Users', icon: Users, count: scopedUserAssignments.length },
    { id: 'groups', label: 'Groups', icon: UsersRound, count: scopedGroupAssignments.length },
    { id: 'instances', label: 'Instances', icon: GitBranch, count: instances.length },
  ]

  function onAddInst(e: FormEvent) {
    e.preventDefault()
    if (instValue.trim()) addInstance.mutate()
  }

  return (
    <section className="surface rounded-lg border-2 border-blue-100 dark:border-blue-900/50">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 px-5 py-4 dark:border-slate-800">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <p className="text-[11px] font-bold uppercase tracking-wider text-blue-600">Scope Settings</p>
            {isSystemLocked && <Badge tone="warning"><Lock size={10} />System Scope · Read-only</Badge>}
          </div>
          <h2 className="text-base font-bold">{scope.name}</h2>
          <p className="text-xs muted">{isSystemLocked ? 'System-level scopes cannot be edited or deleted.' : 'Manage permissions, roles, policies, users, and groups specifically for this scope. Unassigned access returns HTTP 403.'}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {isSystemLocked ? (
            <Badge tone="warning"><Lock size={10} />System (Locked)</Badge>
          ) : (
            <label className="inline-flex items-center gap-1.5 text-xs">
              <span className="muted font-medium">Type:</span>
              <select
                className="field h-8 w-36 text-xs"
                value={scope.type || 'Custom'}
                onChange={e => {
                  if (e.target.value === 'System') setConfirmLockOpen(true)
                }}
                aria-label="Scope type"
              >
                <option value="Custom">Custom</option>
                <option value="System">System (Lock)</option>
              </select>
            </label>
          )}
          <Badge tone="info">{instances.length} instance(s)</Badge>
          <Badge tone="success">{allowedPermCount} permission(s)</Badge>
        </div>
      </div>

      <div className="flex flex-wrap gap-1 border-b border-slate-100 px-4 dark:border-slate-800">
        {tabs.map(item => (
          <button
            key={item.id}
            onClick={() => setTab(item.id)}
            className={`inline-flex items-center gap-1.5 border-b-2 px-3 py-2.5 text-xs font-semibold transition-colors ${tab === item.id ? 'border-blue-600 text-blue-600' : 'border-transparent text-slate-500 hover:text-slate-800 dark:text-slate-400'}`}
          >
            <item.icon size={14} />
            {item.label}
            {typeof item.count === 'number' && <span className="rounded-full bg-slate-100 px-1.5 py-0.5 text-[10px] dark:bg-slate-800">{item.count}</span>}
          </button>
        ))}
      </div>

      <div className="p-5">
        {tab === 'permissions' && (
          <div className="space-y-3">
            <p className="text-xs muted">Enable which <span className="font-mono">resource:action</span> permissions are allowed inside <strong>{scope.name}</strong> (e.g. <span className="font-mono">GET = read</span>, <span className="font-mono">POST = write</span>). If none are restricted, default role grants apply.</p>
            <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {(rsaQ.data?.resourceActions || []).map(ra => {
                const checked = ra.allowedScopeIds.includes(scope.id)
                return (
                  <label key={ra.resourceActionId} className="flex cursor-pointer items-center justify-between rounded-md border border-slate-200 px-3 py-2 text-xs hover:border-blue-300 dark:border-slate-700">
                    <span className="font-mono font-semibold">{ra.resource}:{ra.action}</span>
                    <input
                      type="checkbox"
                      className="h-4 w-4 accent-blue-600"
                      disabled={isSystemLocked}
                      checked={checked}
                      onChange={() => {
                        if (isSystemLocked) return
                        const next = checked ? ra.allowedScopeIds.filter(id => id !== scope.id) : [...ra.allowedScopeIds, scope.id]
                        togglePerm.mutate({ raId: ra.resourceActionId, scopeIds: next })
                      }}
                    />
                  </label>
                )
              })}
            </div>
          </div>
        )}

        {tab === 'roles' && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <input className="field max-w-xs" placeholder={`New role name (e.g. ${scope.name} Editor)`} value={newRoleName} onChange={e => setNewRoleName(e.target.value)} />
              <select className="field h-9 w-36 text-xs" value={newRoleType} onChange={e => setNewRoleType(e.target.value as 'Custom'|'System')} aria-label="Role type">
                <option value="Custom">Custom</option>
                <option value="System">System (Locked)</option>
              </select>
              <Button variant="primary" size="sm" onClick={() => createRole.mutate()} disabled={!newRoleName.trim()}><Plus size={14} />Create Role</Button>
            </div>
            <p className="text-xs muted">Toggle which <strong>Custom</strong> roles are enabled in <strong>{scope.name}</strong>. Roles with no scope toggles stay unrestricted (existing flow). <strong>System</strong> roles are locked.</p>
            <div className="divide-y divide-slate-100 dark:divide-slate-800">
              {roles.filter(r => r.status === 'Active').map(role => {
                const lockedRole = role.type === 'System' || role.type === 'Built-in'
                const uCount = scopedUserAssignments.filter(a => String(a.roleId) === role.id).length
                const gCount = scopedGroupAssignments.filter(a => String(a.roleId) === role.id).length
                const toggleInfo = roleTogglesQ.data?.roles.find(item => item.id === role.id)
                const enabledScopeIds = toggleInfo?.enabledScopeIds || []
                const isEnabledHere = enabledScopeIds.includes(scope.id)
                const isUnrestricted = enabledScopeIds.length === 0
                return (
                  <div key={role.id} className="flex flex-wrap items-center justify-between gap-3 py-3 text-xs">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold">{role.name}</span>
                        {lockedRole ? (
                          <Badge tone="warning"><Lock size={10} />System · Locked</Badge>
                        ) : isUnrestricted ? (
                          <Badge tone="neutral">All scopes (default)</Badge>
                        ) : (
                          <Badge tone="info">{enabledScopeIds.length} scope(s)</Badge>
                        )}
                      </div>
                      <p className="mt-0.5 text-[11px] muted">{role.description}</p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2.5">
                      <Badge tone={uCount ? 'success' : 'neutral'}>{uCount} user(s)</Badge>
                      <Badge tone={gCount ? 'info' : 'neutral'}>{gCount} group(s)</Badge>
                      {!lockedRole && (
                        <button
                          type="button"
                          role="switch"
                          aria-checked={isEnabledHere}
                          aria-label={`Toggle ${role.name} in ${scope.name}`}
                          disabled={isSystemLocked || toggleScopeRole.isPending}
                          onClick={() => toggleScopeRole.mutate({ roleId: role.id, enabled: !isEnabledHere })}
                          className={`inline-flex items-center gap-2 rounded-full border px-2.5 py-1 text-[11px] font-semibold transition disabled:cursor-not-allowed disabled:opacity-50 ${
                            isEnabledHere
                              ? 'border-emerald-300 bg-emerald-50 text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-500/15 dark:text-emerald-300'
                              : 'border-slate-200 bg-slate-50 text-slate-600 hover:border-blue-300 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300'
                          }`}
                        >
                          <span className={`relative inline-flex h-4 w-7 items-center rounded-full transition ${isEnabledHere ? 'bg-emerald-600' : 'bg-slate-300 dark:bg-slate-600'}`}>
                            <span className={`inline-block h-3 w-3 transform rounded-full bg-white transition ${isEnabledHere ? 'translate-x-3.5' : 'translate-x-0.5'}`} />
                          </span>
                          <span>{isEnabledHere ? 'Enabled' : 'Enable'}</span>
                        </button>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        )}

        {tab === 'policies' && (
          <div className="space-y-4">
            <div className="grid gap-3 rounded-md border border-slate-200 p-4 dark:border-slate-700 sm:grid-cols-3">
              <Field label="Policy name"><input className="field" value={polName} onChange={e => setPolName(e.target.value)} placeholder={`Allow read in ${scope.name}`} /></Field>
              <Field label="Effect">
                <select className="field" value={polEffect} onChange={e => setPolEffect(e.target.value as 'Allow'|'Deny')}>
                  <option value="Allow">Allow</option>
                  <option value="Deny">Deny (overrides Allow)</option>
                </select>
              </Field>
              <Field label="Type" hint={polType === 'System' ? 'Locked — cannot be edited or deleted.' : undefined}>
                <select className="field" value={polType} onChange={e => setPolType(e.target.value as 'Scope'|'System')}>
                  <option value="Scope">Scope</option>
                  <option value="System">System (Locked)</option>
                </select>
              </Field>
              <Field label="Priority (lower first)"><input type="number" min={1} max={10000} className="field" value={polPriority} onChange={e => setPolPriority(e.target.value)} /></Field>
              <Field label="Scope instance">
                <select className="field" value={polInstId} onChange={e => setPolInstId(e.target.value)}>
                  <option value="">All instances in {scope.name}</option>
                  {instances.map(i => <option key={i.id} value={i.id}>{i.value}</option>)}
                </select>
              </Field>
              <Field label="Resource (optional)">
                <select className="field" value={polResourceId} onChange={e => setPolResourceId(e.target.value)}>
                  <option value="">All resources</option>
                  {resources.map(r => <option key={r.id} value={r.id}>{r.name}</option>)}
                </select>
              </Field>
              <Field label="Role (optional)">
                <select className="field" value={polRoleId} onChange={e => setPolRoleId(e.target.value)}>
                  <option value="">Any role</option>
                  {activeRoles.map(r => <option key={r.id} value={r.id}>{r.name}</option>)}
                </select>
              </Field>
              <Field label="Group (optional)">
                <select className="field" value={polGroupId} onChange={e => setPolGroupId(e.target.value)}>
                  <option value="">Any group</option>
                  {groups.map(g => <option key={g.id} value={g.id}>{g.name}</option>)}
                </select>
              </Field>
              <label className="flex items-center gap-2 self-end pb-2 text-xs">
                <input type="checkbox" className="accent-blue-600" checked={polAllowNoRole} onChange={e => setPolAllowNoRole(e.target.checked)} />
                Allow without role grant
              </label>
              <div className="flex items-end">
                <Button variant="primary" size="sm" onClick={() => createPolicy.mutate()} disabled={isSystemLocked || !polName.trim()}><Plus size={14} />Add Policy</Button>
              </div>
            </div>
            <div className="divide-y divide-slate-100 dark:divide-slate-800">
              {activePolicies.length === 0 ? <p className="py-4 text-xs muted">No policies defined for {scope.name} yet.</p> : activePolicies.map(p => (
                <div key={p.id} className="flex items-center justify-between gap-3 py-2.5 text-xs">
                  <div className="space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold">{p.name}</span>
                      <Badge tone={p.effect === 'Deny' ? 'danger' : 'success'}>{p.effect}</Badge>
                      {Boolean(p.isSystem) && <Badge tone="warning"><Lock size={10} />System · Locked</Badge>}
                      <Badge tone="neutral">p={p.priority}</Badge>
                      <Badge tone="info">{p.scopeInstanceLabel}</Badge>
                    </div>
                    <p className="text-[11px] muted">{p.resourceName} · {p.actionName}{p.roleName ? ` · Role: ${p.roleName}` : ''}{p.groupName ? ` · Group: ${p.groupName}` : ''}</p>
                  </div>
                  {!isSystemLocked && !p.isSystem && <Button size="icon" variant="ghost" onClick={() => deletePolicy.mutate(p.id)} aria-label={`Delete ${p.name}`}><Trash2 size={14} className="text-red-500" /></Button>}
                </div>
              ))}
            </div>
          </div>
        )}

        {tab === 'users' && (
          <div className="space-y-4">
            <div className="grid gap-2 sm:grid-cols-[1fr_1fr_1fr_auto]">
              <select className="field" value={userId} onChange={e => setUserId(e.target.value)}>
                <option value="">Select user</option>
                {users.map(u => <option key={u.id} value={u.id}>{u.name}</option>)}
              </select>
              <select className="field" value={userRoleId} onChange={e => setUserRoleId(e.target.value)}>
                <option value="">Select role</option>
                {activeRoles.map(r => <option key={r.id} value={r.id}>{r.name}</option>)}
              </select>
              <select className="field" value={roleInstId} onChange={e => setRoleInstId(e.target.value)}>
                <option value="">Select instance</option>
                {instances.map(i => <option key={i.id} value={i.id}>{i.value}</option>)}
              </select>
              <Button variant="primary" size="sm" className="h-9" disabled={!userId || !userRoleId || !roleInstId} onClick={() => assignUser.mutate()}><Plus size={14} />Assign</Button>
            </div>
            {instances.length === 0 && <p className="text-xs text-amber-600">Create at least one instance under the Instances tab to assign users to this scope.</p>}
            <div className="divide-y divide-slate-100 dark:divide-slate-800">
              {scopedUserAssignments.length === 0 ? <p className="py-4 text-xs muted">No users assigned inside {scope.name} yet.</p> : scopedUserAssignments.map(a => (
                <div key={String(a.id)} className="flex items-center justify-between py-2.5 text-xs">
                  <span><strong>{String(a.userName)}</strong> → {String(a.roleName)} <span className="font-mono muted">({String(a.scopeValue)})</span></span>
                  <Button size="icon" variant="ghost" onClick={() => revokeAssignment.mutate({ kind: String(a.kind), id: String(a.id) })}><Trash2 size={14} className="text-red-500" /></Button>
                </div>
              ))}
            </div>
          </div>
        )}

        {tab === 'groups' && (
          <div className="space-y-4">
            <div className="grid gap-2 sm:grid-cols-[1fr_1fr_1fr_auto]">
              <select className="field" value={groupId} onChange={e => setGroupId(e.target.value)}>
                <option value="">Select group</option>
                {groups.map(g => <option key={g.id} value={g.id}>{g.name}</option>)}
              </select>
              <select className="field" value={groupRoleId} onChange={e => setGroupRoleId(e.target.value)}>
                <option value="">Select role</option>
                {activeRoles.map(r => <option key={r.id} value={r.id}>{r.name}</option>)}
              </select>
              <select className="field" value={roleInstId} onChange={e => setRoleInstId(e.target.value)}>
                <option value="">Select instance</option>
                {instances.map(i => <option key={i.id} value={i.id}>{i.value}</option>)}
              </select>
              <Button variant="primary" size="sm" className="h-9" disabled={!groupId || !groupRoleId || !roleInstId} onClick={() => assignGroup.mutate()}><Plus size={14} />Assign</Button>
            </div>
            {instances.length === 0 && <p className="text-xs text-amber-600">Create at least one instance under the Instances tab to assign groups to this scope.</p>}
            <div className="divide-y divide-slate-100 dark:divide-slate-800">
              {scopedGroupAssignments.length === 0 ? <p className="py-4 text-xs muted">No groups assigned inside {scope.name} yet.</p> : scopedGroupAssignments.map(a => (
                <div key={String(a.id)} className="flex items-center justify-between py-2.5 text-xs">
                  <span><strong>{String(a.groupName)}</strong> → {String(a.roleName)} <span className="font-mono muted">({String(a.scopeValue)})</span></span>
                  <Button size="icon" variant="ghost" onClick={() => revokeAssignment.mutate({ kind: String(a.kind), id: String(a.id) })}><Trash2 size={14} className="text-red-500" /></Button>
                </div>
              ))}
            </div>
          </div>
        )}

        {tab === 'instances' && (
          <div className="space-y-4">
            <form onSubmit={onAddInst} className="grid gap-2 sm:grid-cols-[1fr_1fr_auto]">
              <input className="field" placeholder={`Instance value (e.g. ${scope.name.toLowerCase()}-prod)`} value={instValue} onChange={e => setInstValue(e.target.value)} />
              <select className="field" value={instParentId} onChange={e => setInstParentId(e.target.value)}>
                <option value="">No parent (root)</option>
                {instances.map(i => <option key={i.id} value={i.id}>Parent: {i.value}</option>)}
              </select>
              <Button type="submit" variant="primary" size="sm" className="h-9" disabled={isSystemLocked}><Plus size={14} />Add Instance</Button>
            </form>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" className="accent-blue-600" checked={instInherit} onChange={e => setInstInherit(e.target.checked)} />Inherit parent permissions</label>
            <div className="divide-y divide-slate-100 dark:divide-slate-800">
              {instances.length === 0 ? <p className="py-4 text-xs muted">No instances yet for {scope.name}.</p> : instances.map(i => {
                const level = i.level || 1
                return (
                  <div key={i.id} className="flex items-center justify-between py-2 text-xs" style={{ paddingLeft: `${(level - 1) * 16}px` }}>
                    <span className="flex items-center gap-2 font-mono font-semibold">
                      <Badge tone="info">#{level}</Badge>
                      {i.value}
                      <span className="font-sans font-normal muted">({i.parentId ? 'Child' : 'Root'} · {i.inheritFromParent ? 'Inherits' : 'Isolated'})</span>
                    </span>
                    {!isSystemLocked && <Button size="icon" variant="ghost" onClick={() => delInstance.mutate(i.id)}><Trash2 size={14} className="text-red-500" /></Button>}
                  </div>
                )
              })}
            </div>
          </div>
        )}
      </div>

      <Dialog
        open={confirmLockOpen}
        onOpenChange={setConfirmLockOpen}
        title={`Lock '${scope.name}' as System scope?`}
        description="Once marked as System, this scope cannot be edited, modified, or deleted."
        footer={
          <>
            <Button onClick={() => setConfirmLockOpen(false)}>Cancel</Button>
            <Button variant="danger" disabled={lockScopeAsSystem.isPending} onClick={() => lockScopeAsSystem.mutate()}>
              <Lock size={14} />{lockScopeAsSystem.isPending ? 'Locking...' : 'Lock as System'}
            </Button>
          </>
        }
      >
        <p className="text-xs muted">Configure all permissions, instances, and policies inside <strong>{scope.name}</strong> before locking it. Locking applies immediately across both the UI and API (`403 Forbidden` on edit/delete).</p>
      </Dialog>
    </section>
  )
}
