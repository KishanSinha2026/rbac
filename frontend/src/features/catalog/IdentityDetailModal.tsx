import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Lock, Plus, ShieldCheck, Trash2 } from 'lucide-react'
import { api } from '../../lib/api'
import { prettyDate } from '../../lib/utils'
import { Badge, Button, ErrorState, Loading, statusTone } from '../../components/ui'
import { SearchableSelect } from '../../components/SearchableSelect'
import { useUI } from '../../app/store'

type UserTab = 'overview'|'groups'|'roles'|'scoped'|'effective'|'activity'
type GroupTab = 'overview'|'members'|'roles'|'scoped'|'effective'|'activity'

export function UserDetailPanel({ userId, onChanged }: { userId: string; onChanged: () => void }) {
  const { appId, showToast } = useUI()
  const activeAppId = appId && appId !== 'global' && appId !== 'primary' ? appId : ''
  const qc = useQueryClient()
  const [tab, setTab] = useState<UserTab>('overview')
  const [scopeFilter, setScopeFilter] = useState('')
  const q = useQuery({ queryKey: ['user-detail', activeAppId, userId, scopeFilter], queryFn: () => api.userDetail(userId, scopeFilter, activeAppId), enabled: Boolean(activeAppId && userId) })

  const revokeAssign = useMutation({
    mutationFn: ({ kind, id }: { kind: string; id: string }) => api.revokeAssignment(kind, id, activeAppId),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['user-detail', activeAppId, userId] }); onChanged(); showToast('Assignment revoked') },
    onError: (e: Error) => showToast(e.message),
  })

  if (q.isLoading) return <Loading />
  if (q.isError || !q.data) return <ErrorState message={q.error?.message || 'Unable to load user'} retry={() => q.refetch()} />

  const d = q.data
  const tabs: [UserTab, string][] = [
    ['overview', 'Overview'],
    ['groups', `Groups (${d.groups.length})`],
    ['roles', `Assigned Roles (${d.assignments.length})`],
    ['scoped', `Scoped Access (${d.scopedAccess.length})`],
    ['effective', 'Effective Permissions'],
    ['activity', `Activity (${d.activity.length})`],
  ]

  return (
    <div className="space-y-4 text-xs">
      <div className="flex flex-wrap gap-1 border-b border-slate-100 pb-2 dark:border-slate-700">
        {tabs.map(([id, label]) => (
          <button key={id} type="button" onClick={() => setTab(id)} className={`rounded-md px-2.5 py-1.5 font-semibold transition ${tab === id ? 'bg-blue-600 text-white' : 'text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'}`}>{label}</button>
        ))}
      </div>

      {tab === 'overview' && (
        <div className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <div><p className="section-title">Email</p><p className="mt-1 font-medium">{d.user.email || '—'}</p></div>
            <div><p className="section-title">Subject / ID</p><code className="mt-1 block truncate rounded bg-slate-50 px-2 py-1 text-[11px] dark:bg-slate-800">{d.user.subject}</code></div>
            <div>
              <p className="section-title">Identity Source</p>
              <div className="mt-1 flex items-center gap-2">
                <Badge tone={d.user.isDirectoryManaged ? 'info' : 'neutral'}>{d.user.externalSource}</Badge>
                {d.user.isDirectoryManaged && <span className="inline-flex items-center gap-1 text-[11px] muted"><Lock size={11} />Directory-managed</span>}
              </div>
            </div>
            <div><p className="section-title">Last Synced</p><p className="mt-1">{d.user.lastSyncedAt ? prettyDate(d.user.lastSyncedAt) : '—'}</p></div>
            <div><p className="section-title">Created</p><p className="mt-1">{d.user.createdAt ? prettyDate(d.user.createdAt) : '—'}</p></div>
            <div><p className="section-title">Updated</p><p className="mt-1">{d.user.updatedAt ? prettyDate(d.user.updatedAt) : '—'}</p></div>
          </div>
          <div className="grid grid-cols-2 gap-2 rounded-md border border-slate-200 bg-slate-50/70 p-3 sm:grid-cols-5 dark:border-slate-700 dark:bg-slate-800/40">
            <div><p className="text-[10px] uppercase muted">Active</p><p className="text-sm font-bold text-emerald-600">{d.reviewSummary?.activeAssignments ?? d.assignments.filter(a => a.status === 'Active').length}</p></div>
            <div><p className="text-[10px] uppercase muted">Expired</p><p className="text-sm font-bold text-amber-600">{d.reviewSummary?.expiredAssignments ?? d.assignments.filter(a => a.status === 'Expired').length}</p></div>
            <div><p className="text-[10px] uppercase muted">Revoked</p><p className="text-sm font-bold text-red-600">{d.reviewSummary?.revokedAssignments ?? d.assignments.filter(a => a.status === 'Revoked').length}</p></div>
            <div><p className="text-[10px] uppercase muted">Direct</p><p className="text-sm font-bold">{d.reviewSummary?.directAssignments ?? d.assignments.filter(a => a.kind.startsWith('user-')).length}</p></div>
            <div><p className="text-[10px] uppercase muted">Inherited</p><p className="text-sm font-bold">{d.reviewSummary?.inheritedAssignments ?? d.assignments.filter(a => a.kind.startsWith('group-')).length}</p></div>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-3 dark:border-slate-700">
            <div>
              <p className="font-semibold">Offboarding &amp; emergency access control</p>
              <p className="muted">
                {d.user.accessRevoked
                  ? `Access is currently suspended (${d.user.revokedReason || 'revoked'}). Restoring re-enables active role & group grants only.`
                  : `Revoking immediately blocks all ${d.reviewSummary?.activeAssignments ?? d.assignments.filter(a => a.status === 'Active').length} active grant(s) (direct and group-inherited) across all scopes. 0 access remains while revoked.`}
              </p>
            </div>
            {d.user.accessRevoked ? (
              <Button size="sm" variant="primary" onClick={async () => { try { await api.restoreUserAccess(d.user.id); q.refetch(); onChanged(); showToast('User access restored') } catch (e) { showToast(e instanceof Error ? e.message : 'Restore failed') } }}>Restore access</Button>
            ) : (
              <Button size="sm" variant="danger" onClick={async () => { try { await api.revokeUserAccess(d.user.id, 'Emergency revocation by admin'); q.refetch(); onChanged(); showToast('User access revoked') } catch (e) { showToast(e instanceof Error ? e.message : 'Revoke failed') } }}>Revoke access</Button>
            )}
          </div>
        </div>
      )}

      {tab === 'groups' && (
        d.groups.length === 0 ? <p className="py-4 text-center muted">Not a member of any group.</p> : (
          <div className="divide-y divide-slate-100 rounded-md border border-slate-200 dark:divide-slate-700 dark:border-slate-700">
            {d.groups.map(g => (
              <div key={g.membershipId} className="flex items-center justify-between px-3 py-2.5">
                <div>
                  <span className="font-semibold">{g.name}</span>
                  <span className="ml-2 text-[11px] muted">{g.type} · {g.externalSource}</span>
                </div>
                {!g.localMembershipEditable && <Badge tone="info"><Lock size={10} />Synced</Badge>}
              </div>
            ))}
          </div>
        )
      )}

      {(tab === 'roles' || tab === 'scoped') && (() => {
        const rows = tab === 'scoped' ? d.scopedAccess : d.assignments
        return rows.length === 0 ? <p className="py-4 text-center muted">No matching role assignments.</p> : (
          <div className="overflow-x-auto rounded-md border border-slate-200 dark:border-slate-700">
            <table className="w-full text-left">
              <thead className="bg-slate-50 dark:bg-[#14233a]"><tr>{['Role', 'Scope', 'Type', 'Assigned By', 'Expires', 'Status', ''].map(h => <th key={h} className="table-head px-3 py-2">{h}</th>)}</tr></thead>
              <tbody>
                {rows.map(a => (
                  <tr key={`${a.kind}-${a.id}`} className="border-t border-slate-100 dark:border-slate-700">
                    <td className="px-3 py-2 font-semibold">{a.roleName}</td>
                    <td className="px-3 py-2"><Badge tone="neutral">{a.scopeValue}</Badge></td>
                    <td className="px-3 py-2 muted">{a.assignmentType}</td>
                    <td className="px-3 py-2 muted">{a.assignedBy}</td>
                    <td className="px-3 py-2 muted">{a.expiresAt ? prettyDate(a.expiresAt) : '—'}</td>
                    <td className="px-3 py-2"><Badge tone={a.status === 'Active' ? 'success' : a.status === 'Expired' ? 'warning' : 'danger'}>{a.status}</Badge></td>
                    <td className="px-3 py-2 text-right">
                      {!a.isImmutable && a.status === 'Active' && a.kind.startsWith('user-') && (
                        <Button size="sm" variant="ghost" onClick={() => revokeAssign.mutate({ kind: a.kind, id: a.id })}>Revoke</Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      })()}

      {tab === 'effective' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 font-semibold"><ShieldCheck size={14} className="text-blue-600" />Effective permissions</span>
            <input className="field h-8 w-44 text-xs" placeholder="Evaluate scope (optional)" value={scopeFilter} onChange={e => setScopeFilter(e.target.value)} />
          </div>
          <div className="max-h-64 overflow-y-auto rounded-md border border-slate-200 dark:border-slate-700">
            <table className="w-full text-left">
              <thead className="bg-slate-50 dark:bg-[#14233a]"><tr>{['Permission', 'Decision', 'Reason'].map(h => <th key={h} className="table-head px-3 py-2">{h}</th>)}</tr></thead>
              <tbody>
                {d.effectivePermissions.map(p => (
                  <tr key={p.permission} className="border-t border-slate-100 dark:border-slate-700">
                    <td className="px-3 py-1.5 font-mono font-semibold">{p.permission}</td>
                    <td className="px-3 py-1.5"><Badge tone={p.decision === 'ALLOW' ? 'success' : 'danger'}>{p.decision}</Badge></td>
                    <td className="px-3 py-1.5 muted">{p.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'activity' && (
        d.activity.length === 0 ? <p className="py-4 text-center muted">No audit activity recorded for this user yet.</p> : (
          <div className="max-h-64 divide-y divide-slate-100 overflow-y-auto rounded-md border border-slate-200 dark:divide-slate-700 dark:border-slate-700">
            {d.activity.map(ev => (
              <div key={ev.id} className="flex items-center justify-between gap-3 px-3 py-2">
                <div><span className="font-semibold">{ev.action}</span><span className="ml-2 muted">by {ev.actor} · {ev.source}</span></div>
                <div className="flex items-center gap-2"><Badge tone={ev.result === 'Allowed' ? 'success' : ev.result === 'Denied' ? 'danger' : 'info'}>{ev.result}</Badge><span className="text-[10px] muted">{prettyDate(ev.time)}</span></div>
              </div>
            ))}
          </div>
        )
      )}
    </div>
  )
}

export function GroupDetailPanel({ groupId, onChanged }: { groupId: string; onChanged: () => void }) {
  const { appId, showToast } = useUI()
  const activeAppId = appId && appId !== 'global' && appId !== 'primary' ? appId : ''
  const qc = useQueryClient()
  const [tab, setTab] = useState<GroupTab>('overview')
  const [newUserIds, setNewUserIds] = useState<string[]>([])
  const q = useQuery({ queryKey: ['group-detail', activeAppId, groupId], queryFn: () => api.groupDetail(groupId, '', activeAppId), enabled: Boolean(activeAppId && groupId) })

  const addMember = useMutation({
    mutationFn: async () => {
      const existing = new Set((q.data?.members || []).map(m => m.userId))
      const targets = newUserIds.filter(id => !existing.has(id))
      await Promise.all(targets.map(uid => api.addGroupMember(uid, groupId)))
      return targets.length
    },
    onSuccess: count => { qc.invalidateQueries({ queryKey: ['group-detail', groupId] }); onChanged(); setNewUserIds([]); showToast(`Added ${count} member(s) to group`) },
    onError: (e: Error) => showToast(e.message),
  })
  const removeMember = useMutation({
    mutationFn: (membershipId: string) => api.removeGroupMember(membershipId),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['group-detail', groupId] }); onChanged(); showToast('Member removed from group') },
    onError: (e: Error) => showToast(e.message),
  })

  if (q.isLoading) return <Loading />
  if (q.isError || !q.data) return <ErrorState message={q.error?.message || 'Unable to load group'} retry={() => q.refetch()} />

  const d = q.data
  const tabs: [GroupTab, string][] = [
    ['overview', 'Overview'],
    ['members', `Members (${d.members.length})`],
    ['roles', `Role Mapping (${d.roleMappings.length})`],
    ['scoped', `Scoped Access (${d.scopedAccess.length})`],
    ['effective', 'Effective Permissions'],
    ['activity', `Activity (${d.activity.length})`],
  ]

  return (
    <div className="space-y-4 text-xs">
      <div className="flex flex-wrap gap-1 border-b border-slate-100 pb-2 dark:border-slate-700">
        {tabs.map(([id, label]) => (
          <button key={id} type="button" onClick={() => setTab(id)} className={`rounded-md px-2.5 py-1.5 font-semibold transition ${tab === id ? 'bg-blue-600 text-white' : 'text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'}`}>{label}</button>
        ))}
      </div>

      {tab === 'overview' && (
        <div className="grid gap-4 sm:grid-cols-2">
          <div><p className="section-title">Group Type</p><div className="mt-1"><Badge tone={d.group.groupSourceType === 'System' ? 'warning' : d.group.groupSourceType === 'External directory' ? 'info' : 'neutral'}>{d.group.groupSourceType}</Badge></div></div>
          <div><p className="section-title">Identity Source</p><p className="mt-1 font-medium">{d.group.externalSource}</p></div>
          <div><p className="section-title">Membership Ownership</p><p className="mt-1">{d.group.localMembershipEditable ? 'Editable locally' : 'Read-only (managed by source directory)'}</p></div>
          <div><p className="section-title">Status</p><div className="mt-1"><Badge tone={statusTone(d.group.status)}>{d.group.status}</Badge></div></div>
          <div><p className="section-title">Last Synced</p><p className="mt-1">{d.group.lastSyncedAt ? prettyDate(d.group.lastSyncedAt) : '—'}</p></div>
          <div><p className="section-title">Updated</p><p className="mt-1">{d.group.updatedAt ? prettyDate(d.group.updatedAt) : '—'}</p></div>
        </div>
      )}

      {tab === 'members' && (
        <div className="space-y-3">
          {d.group.localMembershipEditable ? (
            <div className="flex flex-wrap items-start gap-2">
              <div className="min-w-[220px] flex-1">
                <SearchableSelect
                  kind="users"
                  multiple
                  value={newUserIds}
                  onChange={setNewUserIds}
                  placeholder="Search and select users to add..."
                />
              </div>
              <Button size="sm" variant="primary" disabled={!newUserIds.length || addMember.isPending} onClick={() => addMember.mutate()}><Plus size={13} />{addMember.isPending ? 'Adding...' : `Add member${newUserIds.length > 1 ? `s (${newUserIds.length})` : ''}`}</Button>
            </div>
          ) : (
            <div className="flex items-center gap-2 rounded-md border border-blue-200 bg-blue-50/70 px-3 py-2 text-blue-900 dark:border-blue-500/30 dark:bg-blue-500/10 dark:text-blue-200">
              <Lock size={13} />Membership is synchronized from <strong>{d.group.externalSource}</strong>. Manage members in the source directory.
            </div>
          )}
          {d.members.length === 0 ? <p className="py-4 text-center muted">No members in this group yet.</p> : (
            <div className="divide-y divide-slate-100 rounded-md border border-slate-200 dark:divide-slate-700 dark:border-slate-700">
              {d.members.map(m => (
                <div key={m.membershipId} className="flex items-center justify-between px-3 py-2">
                  <div><span className="font-semibold">{m.name}</span><span className="ml-2 muted">{m.email || ''} · {m.externalSource}</span></div>
                  {d.group.localMembershipEditable && <Button size="icon" variant="ghost" aria-label="Remove member" onClick={() => removeMember.mutate(m.membershipId)}><Trash2 size={13} /></Button>}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {(tab === 'roles' || tab === 'scoped') && (() => {
        const rows = tab === 'scoped' ? d.scopedAccess : d.roleMappings
        return rows.length === 0 ? <p className="py-4 text-center muted">No mapped roles.</p> : (
          <div className="overflow-x-auto rounded-md border border-slate-200 dark:border-slate-700">
            <table className="w-full text-left">
              <thead className="bg-slate-50 dark:bg-[#14233a]"><tr>{['Role', 'Scope', 'Assigned By', 'Expires', 'Status'].map(h => <th key={h} className="table-head px-3 py-2">{h}</th>)}</tr></thead>
              <tbody>
                {rows.map(m => (
                  <tr key={`${m.kind}-${m.id}`} className="border-t border-slate-100 dark:border-slate-700">
                    <td className="px-3 py-2 font-semibold">{m.roleName}</td>
                    <td className="px-3 py-2"><Badge tone="neutral">{m.scopeValue}</Badge></td>
                    <td className="px-3 py-2 muted">{m.assignedBy}</td>
                    <td className="px-3 py-2 muted">{m.expiresAt ? prettyDate(m.expiresAt) : '—'}</td>
                    <td className="px-3 py-2"><Badge tone={m.status === 'Active' ? 'success' : 'warning'}>{m.status}</Badge></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )
      })()}

      {tab === 'effective' && (
        <div className="max-h-64 overflow-y-auto rounded-md border border-slate-200 dark:border-slate-700">
          <table className="w-full text-left">
            <thead className="bg-slate-50 dark:bg-[#14233a]"><tr>{['Permission', 'Decision', 'Reason'].map(h => <th key={h} className="table-head px-3 py-2">{h}</th>)}</tr></thead>
            <tbody>
              {d.effectivePermissions.map(p => (
                <tr key={p.permission} className="border-t border-slate-100 dark:border-slate-700">
                  <td className="px-3 py-1.5 font-mono font-semibold">{p.permission}</td>
                  <td className="px-3 py-1.5"><Badge tone={p.decision === 'ALLOW' ? 'success' : 'danger'}>{p.decision}</Badge></td>
                  <td className="px-3 py-1.5 muted">{p.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'activity' && (
        d.activity.length === 0 ? <p className="py-4 text-center muted">No audit activity recorded for this group yet.</p> : (
          <div className="max-h-64 divide-y divide-slate-100 overflow-y-auto rounded-md border border-slate-200 dark:divide-slate-700 dark:border-slate-700">
            {d.activity.map(ev => (
              <div key={ev.id} className="flex items-center justify-between gap-3 px-3 py-2">
                <div><span className="font-semibold">{ev.action}</span><span className="ml-2 muted">by {ev.actor}</span></div>
                <div className="flex items-center gap-2"><Badge tone="info">{ev.result}</Badge><span className="text-[10px] muted">{prettyDate(ev.time)}</span></div>
              </div>
            ))}
          </div>
        )
      )}
    </div>
  )
}
