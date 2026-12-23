import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { GitBranch, Lock, Plus, Trash2, Users } from 'lucide-react'
import { api } from '../../lib/api'
import { Badge, Button, Field, Loading, PageHeading } from '../../components/ui'
import { useUI } from '../../app/store'

export function ScopesPage() {
  const { showToast } = useUI()
  const qc = useQueryClient()
  const scopeTypesQ = useQuery({ queryKey: ['scope-types'], queryFn: api.listScopeTypes })
  const scopesQ = useQuery({ queryKey: ['records', 'scopes'], queryFn: () => api.list('scopes') })
  const usersQ = useQuery({ queryKey: ['records', 'users'], queryFn: () => api.list('users') })
  const groupsQ = useQuery({ queryKey: ['records', 'groups'], queryFn: () => api.list('groups') })
  const rolesQ = useQuery({ queryKey: ['records', 'roles'], queryFn: () => api.list('roles') })
  const assignmentsQ = useQuery({ queryKey: ['assignments'], queryFn: api.listAssignments })
  const membershipsQ = useQuery({ queryKey: ['group-memberships'], queryFn: api.listGroupMemberships })
  const rsaQ = useQuery({ queryKey: ['resource-scope-actions'], queryFn: api.resourceScopeActions })

  const [selectedScopeId, setSelectedScopeId] = useState('')
  const instancesQ = useQuery({
    queryKey: ['scope-instances', selectedScopeId],
    queryFn: () => api.listScopeInstances(selectedScopeId),
    enabled: !!selectedScopeId,
  })

  // Form states
  const [stName, setStName] = useState('')
  const [stKey, setStKey] = useState('')
  const [stInherit, setStInherit] = useState(true)
  const [scopeName, setScopeName] = useState('')
  const [instValue, setInstValue] = useState('')
  const [instParentId, setInstParentId] = useState('')
  const [instInherit, setInstInherit] = useState(true)
  const [assignKind, setAssignKind] = useState<'user'|'group'>('user')
  const [targetPrincipalId, setTargetPrincipalId] = useState('')
  const [targetRoleId, setTargetRoleId] = useState('')
  const [targetInstId, setTargetInstId] = useState('')
  const [memberUserId, setMemberUserId] = useState('')
  const [memberGroupId, setMemberGroupId] = useState('')

  const addScopeType = useMutation({
    mutationFn: () => api.createScopeType({ name: stName, resolverKey: stKey || stName.toLowerCase(), inheritPermissions: stInherit }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['scope-types'] }); setStName(''); setStKey(''); showToast('Scope type created') },
    onError: (err: Error) => showToast(err.message),
  })

  const addScope = useMutation({
    mutationFn: () => api.create('scopes', { name: scopeName, description: `${scopeName} scope`, type: 'Custom', status: 'Active' }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['records', 'scopes'] }); qc.invalidateQueries({ queryKey: ['resource-scope-actions'] }); setScopeName(''); showToast('Scope created') },
    onError: (err: Error) => showToast(err.message),
  })

  const addInstance = useMutation({
    mutationFn: () => api.createScopeInstance(selectedScopeId, { value: instValue, displayName: instValue, parentId: instParentId || null, inheritFromParent: instInherit }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['scope-instances', selectedScopeId] }); setInstValue(''); setInstParentId(''); showToast('Scope instance added') },
    onError: (err: Error) => showToast(err.message),
  })

  const assign = useMutation({
    mutationFn: async () => {
      if (assignKind === 'user') {
        await api.assignUserRole({ userId: targetPrincipalId, roleId: targetRoleId, scopeInstanceId: targetInstId || null })
      } else {
        await api.assignGroupRole({ groupId: targetPrincipalId, roleId: targetRoleId, scopeInstanceId: targetInstId || null })
      }
    },
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['assignments'] }); qc.invalidateQueries({ queryKey: ['setup-status'] }); showToast('Scoped role assignment created') },
    onError: (err: Error) => showToast(err.message),
  })

  const revoke = useMutation({
    mutationFn: ({ kind, id }: { kind: string; id: string }) => api.deleteAssignment(kind, id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['assignments'] }); showToast('Assignment revoked') },
    onError: (err: Error) => showToast(err.message),
  })

  const toggleScopeAction = useMutation({
    mutationFn: ({ raId, scopeIds }: { raId: string; scopeIds: string[] }) => api.saveResourceScopeActions(raId, scopeIds),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['resource-scope-actions'] }); showToast('Scope permission toggle updated') },
    onError: (err: Error) => showToast(err.message),
  })

  const addMember = useMutation({
    mutationFn: () => api.addGroupMember(memberUserId, memberGroupId),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['group-memberships'] }); qc.invalidateQueries({ queryKey: ['setup-status'] }); setMemberUserId(''); setMemberGroupId(''); showToast('User added to group') },
    onError: (err: Error) => showToast(err.message),
  })

  const removeMember = useMutation({
    mutationFn: (id: string) => api.removeGroupMember(id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['group-memberships'] }); showToast('User removed from group') },
    onError: (err: Error) => showToast(err.message),
  })

  if (scopesQ.isLoading || scopeTypesQ.isLoading) return <Loading />

  function handleScopeType(e: FormEvent) { e.preventDefault(); if (stName.trim()) addScopeType.mutate() }
  function handleScope(e: FormEvent) { e.preventDefault(); if (scopeName.trim()) addScope.mutate() }
  function handleInst(e: FormEvent) { e.preventDefault(); if (selectedScopeId && instValue.trim()) addInstance.mutate() }

  const activeRoles = (rolesQ.data || []).filter(r => r.status === 'Active' && r.type !== 'System')

  return (
    <>
      <PageHeading eyebrow="Dynamic RBAC & hierarchy" title="Scopes, Hierarchy & Assignments" description="Define dynamic scope types, parent-child inheritance trees, scope-level permission toggles, and scoped user/group role assignments." />

      <div className="grid gap-5 xl:grid-cols-2">
        <section className="surface space-y-4 rounded-lg p-5">
          <div className="flex items-center gap-2 text-sm font-bold"><GitBranch size={16} className="text-blue-600" />Dynamic Scope Types</div>
          <form onSubmit={handleScopeType} className="grid gap-2 sm:grid-cols-[1fr_1fr_auto]">
            <input className="field" placeholder="Type name (e.g. Region)" value={stName} onChange={e => setStName(e.target.value)} />
            <input className="field" placeholder="Resolver key" value={stKey} onChange={e => setStKey(e.target.value)} />
            <Button type="submit" variant="primary" size="sm" className="h-9"><Plus size={14} />Add</Button>
          </form>
          <label className="flex items-center gap-2 text-xs"><input type="checkbox" className="accent-blue-600" checked={stInherit} onChange={e => setStInherit(e.target.checked)} />Enable configurable permission inheritance</label>
          <div className="divide-y divide-slate-100 dark:divide-slate-700">
            {(scopeTypesQ.data || []).map(st => (
              <div key={st.id} className="flex items-center justify-between py-2.5 text-xs">
                <div><span className="font-semibold">{st.name}</span> <span className="font-mono muted">({st.resolverKey})</span></div>
                <div className="flex items-center gap-2"><Badge tone={st.inheritPermissions ? 'success' : 'neutral'}>{st.inheritPermissions ? 'Inherits' : 'Isolated'}</Badge></div>
              </div>
            ))}
          </div>
        </section>

        <section className="surface space-y-4 rounded-lg p-5">
          <div className="flex items-center gap-2 text-sm font-bold"><GitBranch size={16} className="text-blue-600" />Scopes & Hierarchy Instances</div>
          <form onSubmit={handleScope} className="flex gap-2">
            <input className="field" placeholder="New scope name (e.g. Organization)" value={scopeName} onChange={e => setScopeName(e.target.value)} />
            <Button type="submit" variant="primary" size="sm" className="h-9"><Plus size={14} />Add Scope</Button>
          </form>
          <Field label="Select Scope to Manage Instances">
            <select className="field" value={selectedScopeId} onChange={e => setSelectedScopeId(e.target.value)}>
              <option value="">Choose a scope...</option>
              {(scopesQ.data || []).map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
          </Field>
          {selectedScopeId && (
            <div className="space-y-3 rounded-md border border-slate-200 p-3 dark:border-slate-700">
              <form onSubmit={handleInst} className="grid gap-2 sm:grid-cols-[1fr_1fr_auto]">
                <input className="field" placeholder="Instance value (e.g. org-acme)" value={instValue} onChange={e => setInstValue(e.target.value)} />
                <select className="field" value={instParentId} onChange={e => setInstParentId(e.target.value)}>
                  <option value="">No parent (root)</option>
                  {(instancesQ.data || []).map(i => <option key={i.id} value={i.id}>Parent: {i.value}</option>)}
                </select>
                <Button type="submit" size="sm" className="h-9">Add</Button>
              </form>
              <label className="flex items-center gap-2 text-xs"><input type="checkbox" className="accent-blue-600" checked={instInherit} onChange={e => setInstInherit(e.target.checked)} />Inherit parent permissions</label>
              <div className="max-h-40 divide-y divide-slate-100 overflow-y-auto dark:divide-slate-700">
                {(instancesQ.data || []).map(i => (
                  <div key={i.id} className="flex items-center justify-between py-2 text-xs">
                    <span className="font-mono font-semibold">{i.value}</span>
                    <span className="muted">{i.parentId ? 'Child' : 'Root'} · {i.inheritFromParent ? 'Inherits' : 'Isolated'}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      </div>

      <section className="surface mt-5 space-y-4 rounded-lg p-5">
        <div>
          <div className="flex items-center gap-2 text-sm font-bold"><Users size={16} className="text-blue-600" />1. Group Mapping (Users ↔ Groups)</div>
          <p className="mt-1 text-xs muted">Like Databricks Unity Catalog: add users into groups first, then grant roles to the group below (or assign a role directly to a user).</p>
        </div>
        <div className="grid gap-3 sm:grid-cols-3">
          <select className="field" value={memberUserId} onChange={e => setMemberUserId(e.target.value)}>
            <option value="">Select user</option>
            {(usersQ.data || []).map(u => <option key={u.id} value={u.id}>{u.name}</option>)}
          </select>
          <select className="field" value={memberGroupId} onChange={e => setMemberGroupId(e.target.value)}>
            <option value="">Select group</option>
            {(groupsQ.data || []).map(g => <option key={g.id} value={g.id}>{g.name}</option>)}
          </select>
          <Button variant="primary" disabled={!memberUserId || !memberGroupId || addMember.isPending} onClick={() => addMember.mutate()}>
            <Plus size={14} />{addMember.isPending ? 'Adding...' : 'Add User to Group'}
          </Button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[520px]">
            <thead className="bg-slate-50 dark:bg-[#14233a]">
              <tr>{['User', 'Group', ''].map(h => <th key={h} className="table-head px-4 py-2.5">{h}</th>)}</tr>
            </thead>
            <tbody>
              {(membershipsQ.data || []).length === 0 ? (
                <tr><td colSpan={3} className="px-4 py-4 text-center text-xs muted">No users mapped to groups yet.</td></tr>
              ) : (membershipsQ.data || []).map(m => (
                <tr key={m.id} className="border-t border-slate-100 text-xs dark:border-slate-700">
                  <td className="px-4 py-2.5 font-semibold">{m.userName}</td>
                  <td className="px-4 py-2.5"><Badge tone="info">{m.groupName}</Badge></td>
                  <td className="px-4 py-2.5 text-right"><Button size="icon" variant="ghost" onClick={() => removeMember.mutate(m.id)} aria-label={`Remove ${m.userName} from ${m.groupName}`}><Trash2 size={14} /></Button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="surface mt-5 space-y-4 rounded-lg p-5">
        <div>
          <div className="flex items-center gap-2 text-sm font-bold"><Users size={16} className="text-blue-600" />2. Role Mapping (Users / Groups → Roles &amp; Scopes)</div>
          <p className="mt-1 text-xs muted">Assign roles to a group (recommended) or directly to an individual user, globally or scoped to a specific hierarchy instance.</p>
        </div>
        <div className="grid gap-3 sm:grid-cols-5">
          <select className="field" value={assignKind} onChange={e => { setAssignKind(e.target.value as 'user'|'group'); setTargetPrincipalId('') }}>
            <option value="user">User</option><option value="group">Group</option>
          </select>
          <select className="field" value={targetPrincipalId} onChange={e => setTargetPrincipalId(e.target.value)}>
            <option value="">Select {assignKind}</option>
            {(assignKind === 'user' ? usersQ.data : groupsQ.data)?.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select>
          <select className="field" value={targetRoleId} onChange={e => setTargetRoleId(e.target.value)}>
            <option value="">Select role</option>
            {activeRoles.map(r => <option key={r.id} value={r.id}>{r.name}</option>)}
          </select>
          <select className="field" value={targetInstId} onChange={e => setTargetInstId(e.target.value)}>
            <option value="">Global (all scopes)</option>
            {(instancesQ.data || []).map(i => <option key={i.id} value={i.id}>Scope: {i.value}</option>)}
          </select>
          <Button variant="primary" disabled={!targetPrincipalId || !targetRoleId || assign.isPending} onClick={() => assign.mutate()}>Assign Role</Button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[600px]">
            <thead className="bg-slate-50 dark:bg-[#14233a]">
              <tr>{['Kind', 'Principal', 'Role', 'Scope Instance', 'Management', ''].map(h => <th key={h} className="table-head px-4 py-2.5">{h}</th>)}</tr>
            </thead>
            <tbody>
              {[...(assignmentsQ.data?.userAssignments || []), ...(assignmentsQ.data?.groupAssignments || [])].map(a => {
                const immutable = Boolean(a.isImmutable)
                return (
                  <tr key={`${String(a.kind)}-${String(a.id)}`} className="border-t border-slate-100 text-xs dark:border-slate-700">
                    <td className="px-4 py-2.5"><Badge tone="info">{String(a.kind)}</Badge></td>
                    <td className="px-4 py-2.5 font-semibold">{String(a.userName || a.groupName)}</td>
                    <td className="px-4 py-2.5">{String(a.roleName)}</td>
                    <td className="px-4 py-2.5 font-mono">{String(a.scopeValue)}</td>
                    <td className="px-4 py-2.5">
                      {immutable ? (
                        <Badge tone="warning"><Lock size={11} />System Managed</Badge>
                      ) : (
                        <Badge tone="neutral">Manual</Badge>
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      {immutable ? (
                        <span className="inline-flex items-center gap-1 text-[11px] font-medium muted" title="Immutable assignment created on first-time user provisioning">
                          <Lock size={13} />Locked
                        </span>
                      ) : (
                        <Button size="icon" variant="ghost" onClick={() => revoke.mutate({ kind: String(a.kind), id: String(a.id) })} aria-label="Revoke assignment"><Trash2 size={14} /></Button>
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </section>

      {rsaQ.data && rsaQ.data.scopes.length > 0 && rsaQ.data.resourceActions.length > 0 && (
        <section className="surface mt-5 overflow-hidden rounded-lg">
          <div className="border-b border-slate-100 px-5 py-4 text-sm font-bold dark:border-slate-700">Scope-Level Permission Toggles</div>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px]">
              <thead className="bg-slate-50 dark:bg-[#14233a]">
                <tr>
                  <th className="table-head px-4 py-2.5">Resource : Action</th>
                  {rsaQ.data.scopes.map(s => <th key={s.id} className="table-head px-4 py-2.5 text-center">{s.name}</th>)}
                </tr>
              </thead>
              <tbody>
                {rsaQ.data.resourceActions.map(ra => (
                  <tr key={ra.resourceActionId} className="border-t border-slate-100 text-xs dark:border-slate-700">
                    <td className="px-4 py-2.5 font-mono font-semibold">{ra.resource}:{ra.action}</td>
                    {rsaQ.data!.scopes.map(s => {
                      const checked = ra.allowedScopeIds.includes(s.id)
                      return (
                        <td key={s.id} className="px-4 py-2.5 text-center">
                          <input
                            type="checkbox"
                            className="accent-blue-600"
                            checked={checked}
                            onChange={() => {
                              const next = checked ? ra.allowedScopeIds.filter(id => id !== s.id) : [...ra.allowedScopeIds, s.id]
                              toggleScopeAction.mutate({ raId: ra.resourceActionId, scopeIds: next })
                            }}
                          />
                        </td>
                      )
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  )
}
