import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ChevronRight,
  GitBranch,
  Grid3x3,
  Layers,
  Lock,
  Plus,
  Search,
  Sparkles,
  Trash2,
  Users,
  X,
} from 'lucide-react'
import { api } from '../../lib/api'
import { Badge, Button, Dialog, Loading, PageHeading } from '../../components/ui'
import { HelpTip } from '../../components/HelpTip'
import { SearchableSelect } from '../../components/SearchableSelect'
import { useUI } from '../../app/store'
import type { ScopeInstanceItem, ScopeTypeItem } from '../../lib/types'
import { ScopeSettingsPanel } from './ScopeSettingsPanel'

type MainTab = 'hierarchy'|'custom'|'assignments'|'matrix'

interface TreeNode<T> {
  item: T
  level: number
  children: TreeNode<T>[]
}

function toKey(name: string): string {
  return name.trim().toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '') || 'scope'
}

function buildTree<T extends { id: string; parentId?: string | null }>(rows: T[]): TreeNode<T>[] {
  const byId = new Map(rows.map(r => [r.id, r]))
  const childrenMap = new Map<string | null, T[]>()
  for (const r of rows) {
    const pid = r.parentId && byId.has(r.parentId) && r.parentId !== r.id ? r.parentId : null
    const list = childrenMap.get(pid) || []
    list.push(r)
    childrenMap.set(pid, list)
  }
  const seen = new Set<string>()
  const walk = (parentId: string | null, depth: number): TreeNode<T>[] => {
    const nodes: TreeNode<T>[] = []
    for (const item of childrenMap.get(parentId) || []) {
      if (seen.has(item.id)) continue
      seen.add(item.id)
      nodes.push({ item, level: depth, children: walk(item.id, depth + 1) })
    }
    return nodes
  }
  return walk(null, 1)
}

const TEMPLATES: { label: string; levels: string[] }[] = [
  { label: 'Org → Team → Project', levels: ['Organization', 'Team', 'Project'] },
  { label: 'Region → Environment', levels: ['Region', 'Environment'] },
  { label: 'Department → Workspace', levels: ['Department', 'Workspace'] },
]

export function ScopesPage() {
  const { appId, showToast } = useUI()
  const qc = useQueryClient()
  const [tab, setTab] = useState<MainTab>('hierarchy')

  const scopeTypesQ = useQuery({ queryKey: ['scope-types', appId], queryFn: () => api.listScopeTypes(appId) })
  const scopesQ = useQuery({ queryKey: ['records', 'scopes', appId], queryFn: () => api.list('scopes', appId) })
  const rolesQ = useQuery({ queryKey: ['records', 'roles', appId], queryFn: () => api.list('roles', appId) })
  // Assignments state + server-side search/filter/pagination
  const [assignSearch, setAssignSearch] = useState('')
  const [debouncedAssignSearch, setDebouncedAssignSearch] = useState('')
  const [assignStatusFilter, setAssignStatusFilter] = useState('All')
  const [assignKindFilter, setAssignKindFilter] = useState('All')
  const [assignPage, setAssignPage] = useState(1)
  const [assignPageSize, setAssignPageSize] = useState(10)

  useEffect(() => {
    const t = setTimeout(() => {
      setDebouncedAssignSearch(assignSearch.trim())
      setAssignPage(1)
    }, 250)
    return () => clearTimeout(t)
  }, [assignSearch])

  const assignmentsQ = useQuery({
    queryKey: ['assignments', appId, debouncedAssignSearch, assignStatusFilter, assignKindFilter, assignPage, assignPageSize],
    queryFn: () => api.listAssignments({
      search: debouncedAssignSearch || undefined,
      status: assignStatusFilter !== 'All' ? assignStatusFilter : undefined,
      kind: assignKindFilter !== 'All' ? assignKindFilter : undefined,
      page: assignPage,
      pageSize: assignPageSize,
    }, appId),
  })
  const allInstancesQ = useQuery({ queryKey: ['all-scope-instances', appId], queryFn: () => api.listAllScopeInstances(appId) })
  const membershipsQ = useQuery({ queryKey: ['group-memberships', appId], queryFn: () => api.listGroupMemberships(appId) })
  const rsaQ = useQuery({ queryKey: ['resource-scope-actions', appId], queryFn: () => api.resourceScopeActions(appId) })

  const [selectedScopeId, setSelectedScopeId] = useState('')
  useEffect(() => {
    setSelectedScopeId('')
    setRootInstValue('')
    setAddingInstChildOf(null)
    setChildInstValue('')
    setTargetInstId('')
    setTargetPrincipalIds([])
    setTargetRoleId('')
    setTargetExpiresAt('')
    setConfirmRevoke(null)
    setConfirmRemoveMember(null)
    setMemberUserIds([])
    setMemberGroupId('')
    setAddingChildOf(null)
    setChildName('')
  }, [appId])
  const instancesQ = useQuery({
    queryKey: ['scope-instances', appId, selectedScopeId],
    queryFn: () => api.listScopeInstances(selectedScopeId, appId),
    enabled: !!selectedScopeId,
  })

  // Hierarchy root form
  const [rootName, setRootName] = useState('')
  const [rootKey, setRootKey] = useState('')
  const [showAdvancedKey, setShowAdvancedKey] = useState(false)
  const [rootInherit, setRootInherit] = useState(true)
  const [rootType, setRootType] = useState<'Dynamic'|'System'>('Dynamic')

  // Inline child form inside hierarchy tree
  const [addingChildOf, setAddingChildOf] = useState<string | null>(null)
  const [childName, setChildName] = useState('')
  const [childInherit, setChildInherit] = useState(true)
  const [childType, setChildType] = useState<'Dynamic'|'System'>('Dynamic')

  // Custom scopes state
  const [scopeName, setScopeName] = useState('')
  const [scopeType, setScopeType] = useState<'Custom'|'System'>('Custom')
  const [scopeSearch, setScopeSearch] = useState('')

  // Scope instance inline forms
  const [rootInstValue, setRootInstValue] = useState('')
  const [rootInstInherit, setRootInstInherit] = useState(true)
  const [addingInstChildOf, setAddingInstChildOf] = useState<string | null>(null)
  const [childInstValue, setChildInstValue] = useState('')
  const [childInstInherit, setChildInstInherit] = useState(true)

  // Assignments state
  const [assignKind, setAssignKind] = useState<'user'|'group'>('user')
  const [targetPrincipalIds, setTargetPrincipalIds] = useState<string[]>([])
  const [targetRoleId, setTargetRoleId] = useState('')
  const [targetInstId, setTargetInstId] = useState('')
  const [targetExpiresAt, setTargetExpiresAt] = useState('')
  const [confirmRevoke, setConfirmRevoke] = useState<{ kind: string; id: string; label: string } | null>(null)
  const [confirmRemoveMember, setConfirmRemoveMember] = useState<{ id: string; label: string } | null>(null)
  const [memberUserIds, setMemberUserIds] = useState<string[]>([])
  const [memberGroupId, setMemberGroupId] = useState('')

  const addScopeType = useMutation({
    mutationFn: (payload: { name: string; resolverKey?: string; parentId?: string | null; inheritPermissions: boolean; type: 'Dynamic'|'System' }) =>
      api.createScopeType({
        name: payload.name.trim(),
        resolverKey: (payload.resolverKey || '').trim() || toKey(payload.name),
        parentId: payload.parentId || null,
        inheritPermissions: payload.inheritPermissions,
        type: payload.type,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['scope-types'] })
      setRootName('')
      setRootKey('')
      setRootType('Dynamic')
      setAddingChildOf(null)
      setChildName('')
      setChildType('Dynamic')
      showToast('Hierarchy level added')
    },
    onError: (err: Error) => showToast(err.message),
  })

  const applyTemplate = useMutation({
    mutationFn: async (levels: string[]) => {
      const existing = scopeTypesQ.data || []
      let parentId: string | null = null
      let created = 0
      for (const name of levels) {
        const match = existing.find(st => st.name.toLowerCase() === name.toLowerCase())
        if (match) {
          parentId = match.id
          continue
        }
        const res = await api.createScopeType({
          name,
          resolverKey: toKey(name),
          parentId,
          inheritPermissions: true,
        })
        parentId = res.id
        created += 1
      }
      return created
    },
    onSuccess: count => {
      qc.invalidateQueries({ queryKey: ['scope-types'] })
      showToast(count > 0 ? `Created ${count} hierarchy level(s)` : 'Template levels already exist')
    },
    onError: (err: Error) => showToast(err.message),
  })

  const deleteScopeType = useMutation({
    mutationFn: (id: string) => api.deleteScopeType(id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['scope-types'] }); showToast('Hierarchy level deleted') },
    onError: (err: Error) => showToast(err.message),
  })

  const addScope = useMutation({
    mutationFn: () => api.create('scopes', { name: scopeName.trim(), description: `${scopeName.trim()} scope`, type: scopeType, status: 'Active' }),
    onSuccess: created => {
      qc.invalidateQueries({ queryKey: ['records', 'scopes'] })
      qc.invalidateQueries({ queryKey: ['resource-scope-actions'] })
      setSelectedScopeId(created.id)
      setScopeName('')
      setScopeType('Custom')
      showToast(scopeType === 'System' ? `System scope '${created.name}' created (locked)` : `Scope '${created.name}' created`)
    },
    onError: (err: Error) => showToast(err.message),
  })

  const addInstance = useMutation({
    mutationFn: async (payload: { value: string; parentId?: string | null; inheritFromParent: boolean }) => {
      const targetAppId = appId
      const targetScopeId = selectedScopeId
      const res = await api.createScopeInstance(targetScopeId, {
        value: payload.value.trim(),
        displayName: payload.value.trim(),
        parentId: payload.parentId || null,
        inheritFromParent: payload.inheritFromParent,
      }, targetAppId)
      return { res, targetAppId, targetScopeId }
    },
    onSuccess: ({ targetAppId, targetScopeId }) => {
      qc.invalidateQueries({ queryKey: ['scope-instances', targetAppId, targetScopeId] })
      qc.invalidateQueries({ queryKey: ['all-scope-instances', targetAppId] })
      setRootInstValue('')
      setAddingInstChildOf(null)
      setChildInstValue('')
      showToast('Instance added')
    },
    onError: (err: Error) => showToast(err.message),
  })

  const deleteInstance = useMutation({
    mutationFn: async (id: string) => {
      const targetAppId = appId
      const targetScopeId = selectedScopeId
      const res = await api.deleteScopeInstance(id, targetAppId)
      return { res, targetAppId, targetScopeId }
    },
    onSuccess: ({ targetAppId, targetScopeId }) => {
      qc.invalidateQueries({ queryKey: ['scope-instances', targetAppId, targetScopeId] })
      qc.invalidateQueries({ queryKey: ['all-scope-instances', targetAppId] })
      showToast('Instance deleted')
    },
    onError: (err: Error) => showToast(err.message),
  })

  const assign = useMutation({
    mutationFn: async () => {
      const targetAppId = appId
      const expiresIso = targetExpiresAt ? new Date(`${targetExpiresAt}T23:59:59Z`).toISOString() : null
      if (assignKind === 'user') {
        await Promise.all(targetPrincipalIds.map(uid => api.assignUserRole({ userId: uid, roleId: targetRoleId, scopeInstanceId: targetInstId || null, expiresAt: expiresIso }, targetAppId)))
      } else {
        await Promise.all(targetPrincipalIds.map(gid => api.assignGroupRole({ groupId: gid, roleId: targetRoleId, scopeInstanceId: targetInstId || null, expiresAt: expiresIso }, targetAppId)))
      }
      return { count: targetPrincipalIds.length, targetAppId }
    },
    onSuccess: ({ count, targetAppId }) => { qc.invalidateQueries({ queryKey: ['assignments', targetAppId] }); qc.invalidateQueries({ queryKey: ['setup-status'] }); setTargetPrincipalIds([]); setTargetExpiresAt(''); showToast(`Role assigned to ${count} ${assignKind}(s)`) },
    onError: (err: Error) => showToast(err.message),
  })

  const revoke = useMutation({
    mutationFn: async ({ kind, id }: { kind: string; id: string }) => {
      const targetAppId = appId
      await api.deleteAssignment(kind, id, targetAppId)
      return { targetAppId }
    },
    onSuccess: ({ targetAppId }) => { qc.invalidateQueries({ queryKey: ['assignments', targetAppId] }); setConfirmRevoke(null); showToast('Assignment revoked') },
    onError: (err: Error) => showToast(err.message),
  })

  const toggleScopeAction = useMutation({
    mutationFn: async ({ raId, scopeIds }: { raId: string; scopeIds: string[] }) => {
      const targetAppId = appId
      await api.saveResourceScopeActions(raId, scopeIds, targetAppId)
      return { targetAppId }
    },
    onSuccess: ({ targetAppId }) => { qc.invalidateQueries({ queryKey: ['resource-scope-actions', targetAppId] }); showToast('Permission updated') },
    onError: (err: Error) => showToast(err.message),
  })

  const addMember = useMutation({
    mutationFn: async () => {
      const targetAppId = appId
      await Promise.all(memberUserIds.map(uid => api.addGroupMember(uid, memberGroupId, targetAppId)))
      return { count: memberUserIds.length, targetAppId }
    },
    onSuccess: ({ count, targetAppId }) => { qc.invalidateQueries({ queryKey: ['group-memberships', targetAppId] }); qc.invalidateQueries({ queryKey: ['setup-status'] }); setMemberUserIds([]); setMemberGroupId(''); showToast(`Added ${count} user(s) to group`) },
    onError: (err: Error) => showToast(err.message),
  })

  const removeMember = useMutation({
    mutationFn: async (id: string) => {
      const targetAppId = appId
      await api.removeGroupMember(id, targetAppId)
      return { targetAppId }
    },
    onSuccess: ({ targetAppId }) => { qc.invalidateQueries({ queryKey: ['group-memberships', targetAppId] }); setConfirmRemoveMember(null); showToast('User removed from group') },
    onError: (err: Error) => showToast(err.message),
  })

  const typeTree = useMemo(() => buildTree(scopeTypesQ.data || []), [scopeTypesQ.data])
  const instTree = useMemo(() => buildTree(instancesQ.data || []), [instancesQ.data])
  const filteredScopes = useMemo(() => {
    const q = scopeSearch.trim().toLowerCase()
    return (scopesQ.data || []).filter(s => !q || s.name.toLowerCase().includes(q) || (s.description || '').toLowerCase().includes(q))
  }, [scopesQ.data, scopeSearch])

  if (scopesQ.isLoading || scopeTypesQ.isLoading) return <Loading />

  const selectedScope = (scopesQ.data || []).find(s => s.id === selectedScopeId) || null

  function handleAddRootType(e: FormEvent) {
    e.preventDefault()
    if (!rootName.trim()) return
    addScopeType.mutate({ name: rootName, resolverKey: rootKey, parentId: null, inheritPermissions: rootInherit, type: rootType })
  }

  function handleAddChildType(e: FormEvent, parentId: string) {
    e.preventDefault()
    if (!childName.trim()) return
    addScopeType.mutate({ name: childName, parentId, inheritPermissions: childInherit, type: childType })
  }

  function handleAddScope(e: FormEvent) {
    e.preventDefault()
    if (!scopeName.trim()) return
    addScope.mutate()
  }

  function handleAddRootInst(e: FormEvent) {
    e.preventDefault()
    if (!selectedScopeId || !rootInstValue.trim()) return
    addInstance.mutate({ value: rootInstValue, parentId: null, inheritFromParent: rootInstInherit })
  }

  function handleAddChildInst(e: FormEvent, parentId: string) {
    e.preventDefault()
    if (!selectedScopeId || !childInstValue.trim()) return
    addInstance.mutate({ value: childInstValue, parentId, inheritFromParent: childInstInherit })
  }

  function renderTypeNode(node: TreeNode<ScopeTypeItem>) {
    const { item, level, children } = node
    const locked = Boolean(item.isSystem)
    const isAddingHere = addingChildOf === item.id
    return (
      <div key={item.id}>
        <div className="group flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-3.5 py-2.5 transition hover:border-blue-300 dark:border-slate-700 dark:bg-slate-900/50 dark:hover:border-blue-500/50">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone="info">#{level}</Badge>
            <span className="text-sm font-semibold">{item.name}</span>
            <Badge tone={item.inheritPermissions ? 'success' : 'neutral'}>
              {item.inheritPermissions ? 'Inherits parent' : 'Isolated'}
            </Badge>
            {locked && <Badge tone="warning"><Lock size={10} />System · Locked</Badge>}
            <span className="font-mono text-[11px] muted">key: {item.resolverKey}</span>
          </div>
          <div className="flex items-center gap-1.5">
            <Button
              size="sm"
              className="whitespace-nowrap"
              onClick={() => { setAddingChildOf(isAddingHere ? null : item.id); setChildName(''); setChildInherit(true) }}
            >
              <Plus size={13} />Add child (#{level + 1})
            </Button>
            {!locked && (
              <Button size="icon" variant="ghost" onClick={() => deleteScopeType.mutate(item.id)} aria-label={`Delete ${item.name}`}>
                <Trash2 size={14} className="text-red-500" />
              </Button>
            )}
          </div>
        </div>

        {isAddingHere && (
          <form
            onSubmit={e => handleAddChildType(e, item.id)}
            className="ml-6 mt-2 flex flex-wrap items-center gap-2 rounded-lg border border-dashed border-blue-300 bg-blue-50/40 p-3 dark:border-blue-500/40 dark:bg-blue-500/10"
          >
            <Badge tone="info">#{level + 1}</Badge>
            <input
              autoFocus
              className="field min-w-[200px] flex-1"
              placeholder={`Child level under ${item.name} (e.g. Project)`}
              value={childName}
              onChange={e => setChildName(e.target.value)}
            />
            <label className="flex items-center gap-1.5 whitespace-nowrap text-xs">
              <input type="checkbox" className="accent-blue-600" checked={childInherit} onChange={e => setChildInherit(e.target.checked)} />
              Inherit permissions
            </label>
            <select className="field h-8 w-32 text-xs" value={childType} onChange={e => setChildType(e.target.value as 'Dynamic'|'System')} aria-label="Child level type">
              <option value="Dynamic">Custom</option>
              <option value="System">System (Locked)</option>
            </select>
            <Button type="submit" size="sm" variant="primary" className="whitespace-nowrap" disabled={!childName.trim() || addScopeType.isPending}>
              Add Level #{level + 1}
            </Button>
            <Button type="button" size="icon" variant="ghost" onClick={() => setAddingChildOf(null)} aria-label="Cancel"><X size={14} /></Button>
          </form>
        )}

        {children.length > 0 && (
          <div className="ml-5 mt-2 space-y-2 border-l-2 border-blue-200 pl-4 dark:border-blue-500/30">
            {children.map(renderTypeNode)}
          </div>
        )}
      </div>
    )
  }

  function renderInstNode(node: TreeNode<ScopeInstanceItem>) {
    const { item, level, children } = node
    const locked = Boolean(item.isSystem)
    const isAddingHere = addingInstChildOf === item.id
    return (
      <div key={item.id}>
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-200 bg-white px-3 py-2 text-xs dark:border-slate-700 dark:bg-slate-900/50">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone="info">#{level}</Badge>
            <span className="font-mono font-semibold">{item.value}</span>
            <Badge tone={item.inheritFromParent ? 'success' : 'neutral'}>
              {item.inheritFromParent ? 'Inherits' : 'Isolated'}
            </Badge>
            {locked && <Badge tone="warning"><Lock size={10} />Locked</Badge>}
          </div>
          <div className="flex items-center gap-1.5">
            <Button
              size="sm"
              className="whitespace-nowrap"
              onClick={() => { setAddingInstChildOf(isAddingHere ? null : item.id); setChildInstValue(''); setChildInstInherit(true) }}
            >
              <Plus size={12} />Add child
            </Button>
            {!locked && (
              <Button size="icon" variant="ghost" onClick={() => deleteInstance.mutate(item.id)} aria-label={`Delete ${item.value}`}>
                <Trash2 size={13} className="text-red-500" />
              </Button>
            )}
          </div>
        </div>

        {isAddingHere && (
          <form
            onSubmit={e => handleAddChildInst(e, item.id)}
            className="ml-5 mt-1.5 flex flex-wrap items-center gap-2 rounded-md border border-dashed border-blue-300 bg-blue-50/40 p-2.5 text-xs dark:border-blue-500/40 dark:bg-blue-500/10"
          >
            <Badge tone="info">#{level + 1}</Badge>
            <input
              autoFocus
              className="field h-8 min-w-[180px] flex-1 text-xs"
              placeholder={`Child under ${item.value}`}
              value={childInstValue}
              onChange={e => setChildInstValue(e.target.value)}
            />
            <label className="flex items-center gap-1.5 whitespace-nowrap">
              <input type="checkbox" className="accent-blue-600" checked={childInstInherit} onChange={e => setChildInstInherit(e.target.checked)} />
              Inherit
            </label>
            <Button type="submit" size="sm" variant="primary" className="whitespace-nowrap" disabled={!childInstValue.trim() || addInstance.isPending}>Add</Button>
            <Button type="button" size="icon" variant="ghost" onClick={() => setAddingInstChildOf(null)} aria-label="Cancel"><X size={13} /></Button>
          </form>
        )}

        {children.length > 0 && (
          <div className="ml-4 mt-1.5 space-y-1.5 border-l-2 border-slate-200 pl-3 dark:border-slate-700">
            {children.map(renderInstNode)}
          </div>
        )}
      </div>
    )
  }

  return (
    <>
      <PageHeading
        eyebrow="Access boundaries"
        title="Scopes & Hierarchy"
        description="Build nested hierarchy levels (Organization → Team → Project) or create standalone custom scopes, then manage permissions, roles, policies, users, and groups."
        action={
          <HelpTip
            title="Scopes & hierarchy"
            text="Define where a role applies (e.g. org → project). Parent assignments inherit down to child scopes when inheritance is enabled."
            steps={[
              'Create Hierarchy Levels (e.g. org → project).',
              'Add concrete scope instances (e.g. org-3 → proj-12).',
              'Assign users or groups on Users & Groups with optional validFrom / validUntil.',
            ]}
            example={'org-3 (admin)\n  └── proj-12 (inherits admin; project_owner: alice)\n  └── proj-14 (inherits admin; project_user: bob)'}
            tip="An admin of org-3 has zero access to org-4."
          />
        }
      />

      <div className="mb-5 flex flex-wrap gap-2 border-b border-slate-200 dark:border-slate-700">
        {([
          ['hierarchy', 'Hierarchy Levels', GitBranch, (scopeTypesQ.data || []).length],
          ['custom', 'Custom Scopes', Layers, (scopesQ.data || []).length],
          ['assignments', 'Users & Groups', Users, ((assignmentsQ.data?.userAssignments.length || 0) + (assignmentsQ.data?.groupAssignments.length || 0))],
          ['matrix', 'Permission Matrix', Grid3x3, rsaQ.data?.resourceActions.length || 0],
        ] as [MainTab, string, typeof GitBranch, number][]).map(([id, label, Icon, count]) => (
          <button
            key={id}
            onClick={() => setTab(id)}
            className={`inline-flex items-center gap-2 border-b-2 px-4 py-2.5 text-xs font-semibold transition ${
              tab === id
                ? 'border-blue-600 text-blue-600'
                : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
            }`}
          >
            <Icon size={14} />
            <span>{label}</span>
            <span className="rounded-full bg-slate-100 px-1.5 py-0.5 text-[10px] font-bold text-slate-600 dark:bg-slate-800 dark:text-slate-300">{count}</span>
          </button>
        ))}
      </div>

      {/* TAB 1: HIERARCHY LEVELS */}
      {tab === 'hierarchy' && (
        <div className="space-y-5">
          <section className="surface rounded-lg p-5">
            <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
              <div>
                <h2 className="flex items-center gap-2 text-sm font-bold"><GitBranch size={16} className="text-blue-600" />How Hierarchy Works</h2>
                <p className="mt-1 text-xs muted">Top level starts at <strong>#1</strong>. Click <strong>+ Add child</strong> on any row to nest <strong>#2</strong>, <strong>#3</strong>, and deeper levels. System levels are locked. <strong>Scope hierarchy determines where permissions apply — never administrative authority.</strong></p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wide muted"><Sparkles size={12} />Quick start:</span>
                {TEMPLATES.map(tpl => (
                  <Button key={tpl.label} size="sm" className="whitespace-nowrap" disabled={applyTemplate.isPending} onClick={() => applyTemplate.mutate(tpl.levels)}>
                    {tpl.label}
                  </Button>
                ))}
              </div>
            </div>

            <form onSubmit={handleAddRootType} className="mb-5 rounded-lg border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-700 dark:bg-slate-800/40">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone="info">#1</Badge>
                <input
                  className="field min-w-[220px] flex-1"
                  placeholder="Add a top-level name (e.g. Organization, Region, Company)"
                  value={rootName}
                  onChange={e => setRootName(e.target.value)}
                />
                <label className="flex items-center gap-1.5 whitespace-nowrap px-2 text-xs font-medium">
                  <input type="checkbox" className="accent-blue-600" checked={rootInherit} onChange={e => setRootInherit(e.target.checked)} />
                  Allow child inheritance
                </label>
                <select className="field h-9 w-36 text-xs" value={rootType} onChange={e => setRootType(e.target.value as 'Dynamic'|'System')} aria-label="Level type">
                  <option value="Dynamic">Custom</option>
                  <option value="System">System (Locked)</option>
                </select>
                <Button type="submit" variant="primary" size="sm" className="h-9 whitespace-nowrap shrink-0" disabled={!rootName.trim() || addScopeType.isPending}>
                  <Plus size={14} />Add Level 1
                </Button>
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-3 pl-9">
                <button type="button" onClick={() => setShowAdvancedKey(v => !v)} className="text-[11px] font-medium text-blue-600 hover:underline">
                  {showAdvancedKey ? 'Hide advanced key' : 'Advanced: custom resolver key (optional)'}
                </button>
                {showAdvancedKey && (
                  <input
                    className="field h-8 w-56 font-mono text-xs"
                    placeholder={`Auto: ${rootName.trim() ? toKey(rootName) : 'organization'}`}
                    value={rootKey}
                    onChange={e => setRootKey(e.target.value)}
                  />
                )}
              </div>
            </form>

            {typeTree.length === 0 ? (
              <div className="rounded-lg border border-dashed border-slate-300 px-6 py-10 text-center dark:border-slate-700">
                <GitBranch size={24} className="mx-auto mb-2 text-slate-400" />
                <p className="text-sm font-semibold">No hierarchy levels yet</p>
                <p className="mt-1 text-xs muted">Pick a quick-start template above or type your first Level #1 name.</p>
              </div>
            ) : (
              <div className="space-y-2.5">{typeTree.map(renderTypeNode)}</div>
            )}
          </section>
        </div>
      )}

      {/* TAB 2: CUSTOM SCOPES */}
      {tab === 'custom' && (
        <div className="space-y-5">
          <section className="surface rounded-lg p-5">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="flex items-center gap-2 text-sm font-bold"><Layers size={16} className="text-blue-600" />Standalone Custom Scopes</h2>
                <p className="mt-1 text-xs muted">Click any scope card below to manage its instances, permissions, roles, policies, users, and groups.</p>
              </div>
              <form onSubmit={handleAddScope} className="flex flex-wrap items-center gap-2">
                <input
                  className="field w-56"
                  placeholder="New scope name (e.g. Billing)"
                  value={scopeName}
                  onChange={e => setScopeName(e.target.value)}
                />
                <select className="field h-9 w-28 text-xs" value={scopeType} onChange={e => setScopeType(e.target.value as 'Custom'|'System')} aria-label="Scope type">
                  <option value="Custom">Custom</option>
                  <option value="System">System</option>
                </select>
                <Button type="submit" variant="primary" size="sm" className="h-9 whitespace-nowrap shrink-0" disabled={!scopeName.trim() || addScope.isPending}>
                  <Plus size={14} />New Scope
                </Button>
              </form>
            </div>

            {(scopesQ.data || []).length > 4 && (
              <div className="relative mb-4 max-w-xs">
                <Search size={14} className="absolute left-3 top-2.5 text-slate-400" />
                <input className="field h-9 pl-9 text-xs" placeholder="Filter scopes..." value={scopeSearch} onChange={e => setScopeSearch(e.target.value)} />
              </div>
            )}

            {filteredScopes.length === 0 ? (
              <div className="rounded-lg border border-dashed border-slate-300 px-6 py-8 text-center dark:border-slate-700">
                <Layers size={22} className="mx-auto mb-2 text-slate-400" />
                <p className="text-sm font-semibold">No custom scopes yet</p>
                <p className="mt-1 text-xs muted">Create one above (for example: Billing, Production, or Support).</p>
              </div>
            ) : (
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {filteredScopes.map(s => {
                  const active = s.id === selectedScopeId
                  const locked = ['system', 'built-in'].includes(String(s.type || '').toLowerCase())
                  return (
                    <button
                      key={s.id}
                      type="button"
                      onClick={() => setSelectedScopeId(s.id)}
                      className={`flex items-center justify-between gap-3 rounded-lg border p-3.5 text-left transition ${
                        active
                          ? 'border-blue-500 bg-blue-50/70 ring-1 ring-blue-500/30 dark:border-blue-400 dark:bg-blue-500/15'
                          : 'border-slate-200 bg-white hover:border-blue-300 dark:border-slate-700 dark:bg-slate-900/50 dark:hover:border-blue-500/40'
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="truncate text-sm font-semibold">{s.name}</span>
                          {locked && <Badge tone="warning"><Lock size={10} />Locked</Badge>}
                        </div>
                        <p className="mt-0.5 truncate text-[11px] muted">{s.description || `${s.type || 'Custom'} scope`}</p>
                      </div>
                      <ChevronRight size={16} className={`shrink-0 ${active ? 'text-blue-600' : 'text-slate-400'}`} />
                    </button>
                  )
                })}
              </div>
            )}
          </section>

          {selectedScope && (
            <>
              <section className="surface space-y-4 rounded-lg p-5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-bold">Instances inside <span className="text-blue-600">{selectedScope.name}</span></h3>
                    <p className="mt-0.5 text-xs muted">Add real values (e.g. <span className="font-mono">org-acme</span>, <span className="font-mono">team-alpha</span>). Click <strong>+ Add child</strong> on any instance to nest values.</p>
                  </div>
                </div>

                <form onSubmit={handleAddRootInst} className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-700 dark:bg-slate-800/40">
                  <Badge tone="info">#1</Badge>
                  <input
                    className="field min-w-[200px] flex-1"
                    placeholder={`New root value in ${selectedScope.name} (e.g. acme)`}
                    value={rootInstValue}
                    onChange={e => setRootInstValue(e.target.value)}
                  />
                  <label className="flex items-center gap-1.5 whitespace-nowrap px-2 text-xs">
                    <input type="checkbox" className="accent-blue-600" checked={rootInstInherit} onChange={e => setRootInstInherit(e.target.checked)} />
                    Inherit permissions
                  </label>
                  <Button type="submit" size="sm" variant="primary" className="h-9 whitespace-nowrap shrink-0" disabled={!rootInstValue.trim() || addInstance.isPending}>
                    <Plus size={14} />Add Instance
                  </Button>
                </form>

                {instTree.length === 0 ? (
                  <p className="rounded-md border border-dashed border-slate-300 px-4 py-6 text-center text-xs muted dark:border-slate-700">No instances yet — add one above.</p>
                ) : (
                  <div className="space-y-2">{instTree.map(renderInstNode)}</div>
                )}
              </section>

              <ScopeSettingsPanel
                scope={selectedScope}
                instances={instancesQ.data || []}
                roles={rolesQ.data || []}
              />
            </>
          )}
        </div>
      )}

      {/* TAB 3: USERS & GROUPS */}
      {tab === 'assignments' && (
        <div className="space-y-5">
          <section className="surface space-y-4 rounded-lg p-5">
            <div>
              <div className="flex items-center gap-2 text-sm font-bold"><Users size={16} className="text-blue-600" />1. Group Mapping (Users ↔ Groups)</div>
              <p className="mt-1 text-xs muted">Add users into groups first, then grant roles to the group below (or assign a role directly to a user).</p>
            </div>
            <div className="grid gap-3 sm:grid-cols-3 items-start">
              <SearchableSelect kind="users" multiple value={memberUserIds} onChange={setMemberUserIds} placeholder="Search & select user(s)..." />
              <SearchableSelect kind="groups" value={memberGroupId} onChange={val => setMemberGroupId(val)} placeholder="Search & select group..." />
              <Button variant="primary" className="whitespace-nowrap" disabled={!memberUserIds.length || !memberGroupId || addMember.isPending} onClick={() => addMember.mutate()}>
                <Plus size={14} />{addMember.isPending ? 'Adding...' : `Add ${memberUserIds.length > 1 ? `${memberUserIds.length} Users` : 'User'} to Group`}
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
                      <td className="px-4 py-2.5 text-right"><Button size="icon" variant="ghost" onClick={() => setConfirmRemoveMember({ id: m.id, label: `${m.userName} from ${m.groupName}` })} aria-label={`Remove ${m.userName} from ${m.groupName}`}><Trash2 size={14} /></Button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="surface space-y-4 rounded-lg p-5">
            <div>
              <div className="flex items-center gap-2 text-sm font-bold"><Users size={16} className="text-blue-600" />2. Role Mapping (Users / Groups → Roles &amp; Scopes)</div>
              <p className="mt-1 text-xs muted">Assign roles to a group (recommended) or directly to an individual user, globally or scoped to a specific instance.</p>
            </div>
            <div className="grid gap-3 sm:grid-cols-6 items-start">
              <select className="field" value={assignKind} onChange={e => { setAssignKind(e.target.value as 'user'|'group'); setTargetPrincipalIds([]) }}>
                <option value="user">User</option><option value="group">Group</option>
              </select>
              <SearchableSelect
                kind={assignKind === 'user' ? 'users' : 'groups'}
                multiple
                value={targetPrincipalIds}
                onChange={setTargetPrincipalIds}
                placeholder={`Search ${assignKind}(s)...`}
              />
              <SearchableSelect
                kind="roles"
                statusFilter="Active"
                value={targetRoleId}
                onChange={val => setTargetRoleId(val)}
                placeholder="Search role..."
              />
              <select className="field" value={targetInstId} onChange={e => setTargetInstId(e.target.value)}>
                <option value="">Global (all scopes)</option>
                {(allInstancesQ.data || []).map(i => (
                  <option key={i.id} value={i.id}>
                    {i.scopeName ? `${i.scopeName}: ${i.value}` : i.value}
                  </option>
                ))}
              </select>
              <input
                type="date"
                className="field"
                aria-label="Assignment expiration date (optional or required by role policy)"
                title="Expiration date (optional unless required by the role)"
                value={targetExpiresAt}
                onChange={e => setTargetExpiresAt(e.target.value)}
              />
              <Button variant="primary" className="whitespace-nowrap" disabled={!targetPrincipalIds.length || !targetRoleId || assign.isPending} onClick={() => assign.mutate()}>
                {assign.isPending ? 'Assigning...' : `Assign Role${targetPrincipalIds.length > 1 ? ` (${targetPrincipalIds.length})` : ''}`}
              </Button>
            </div>
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <div className="relative min-w-[200px] flex-1">
                <Search size={13} className="muted absolute left-2.5 top-2.5" />
                <input className="field h-8 pl-8 text-xs" placeholder="Search assignments by principal, role, scope..." value={assignSearch} onChange={e => setAssignSearch(e.target.value)} />
              </div>
              <select className="field h-8 w-32 text-xs" value={assignStatusFilter} onChange={e => { setAssignStatusFilter(e.target.value); setAssignPage(1) }}>
                <option value="All">All statuses</option>
                <option value="Active">Active</option>
                <option value="Expired">Expired</option>
                <option value="Revoked">Revoked</option>
              </select>
              <select className="field h-8 w-36 text-xs" value={assignKindFilter} onChange={e => { setAssignKindFilter(e.target.value); setAssignPage(1) }}>
                <option value="All">All types</option>
                <option value="user-global">user-global</option>
                <option value="user-scoped">user-scoped</option>
                <option value="group-global">group-global</option>
                <option value="group-scoped">group-scoped</option>
              </select>
              <select className="field h-8 w-24 text-xs" value={assignPageSize} onChange={e => { setAssignPageSize(Number(e.target.value)); setAssignPage(1) }}>
                {[10, 25, 50].map(sz => <option key={sz} value={sz}>{sz}/page</option>)}
              </select>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[600px]">
                <thead className="bg-slate-50 dark:bg-[#14233a]">
                  <tr>{['Kind', 'Principal', 'Role', 'Scope Instance', 'Expires', 'Status', 'Management', ''].map(h => <th key={h} className="table-head px-4 py-2.5">{h}</th>)}</tr>
                </thead>
                <tbody>
                  {[...(assignmentsQ.data?.userAssignments || []), ...(assignmentsQ.data?.groupAssignments || [])].length === 0 ? (
                    <tr><td colSpan={8} className="px-4 py-5 text-center text-xs muted">{assignmentsQ.isLoading ? 'Loading assignments...' : 'No matching assignments found.'}</td></tr>
                  ) : [...(assignmentsQ.data?.userAssignments || []), ...(assignmentsQ.data?.groupAssignments || [])].map(a => {
                    const immutable = Boolean(a.isImmutable)
                    const rowStatus = String(a.status || 'Active')
                    const expLabel = a.expiresAt ? new Date(String(a.expiresAt)).toLocaleDateString() : 'Never'
                    return (
                      <tr key={`${String(a.kind)}-${String(a.id)}`} className="border-t border-slate-100 text-xs dark:border-slate-700">
                        <td className="px-4 py-2.5"><Badge tone="info">{String(a.kind)}</Badge></td>
                        <td className="px-4 py-2.5 font-semibold">{String(a.userName || a.groupName)}</td>
                        <td className="px-4 py-2.5">{String(a.roleName)}</td>
                        <td className="px-4 py-2.5 font-mono">{String(a.scopeValue)}</td>
                        <td className="px-4 py-2.5 muted">{expLabel}</td>
                        <td className="px-4 py-2.5"><Badge tone={rowStatus === 'Active' ? 'success' : rowStatus === 'Expired' ? 'warning' : 'danger'}>{rowStatus}</Badge></td>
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
                            <Button size="icon" variant="ghost" onClick={() => setConfirmRevoke({ kind: String(a.kind), id: String(a.id), label: `${String(a.roleName)} from ${String(a.userName || a.groupName)}` })} aria-label="Revoke assignment"><Trash2 size={14} /></Button>
                          )}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
            {(() => {
              const total = assignmentsQ.data?.total ?? 0
              const totalPages = Math.max(1, Math.ceil(total / assignPageSize))
              return (
                <div className="flex items-center justify-between border-t border-slate-100 pt-2 text-xs muted dark:border-slate-800">
                  <span>{total} total assignment(s) · Page {assignPage} of {totalPages}</span>
                  <div className="flex gap-1">
                    <Button size="sm" disabled={assignPage <= 1} onClick={() => setAssignPage(p => Math.max(1, p - 1))}>Previous</Button>
                    <Button size="sm" disabled={assignPage >= totalPages} onClick={() => setAssignPage(p => Math.min(totalPages, p + 1))}>Next</Button>
                  </div>
                </div>
              )
            })()}
          </section>
        </div>
      )}

      {/* TAB 4: PERMISSION MATRIX */}
      {tab === 'matrix' && (
        <section className="surface overflow-hidden rounded-lg">
          <div className="border-b border-slate-100 px-5 py-4 dark:border-slate-700">
            <h2 className="text-sm font-bold">Scope-Level Permission Matrix</h2>
            <p className="mt-1 text-xs muted">Check which scopes are allowed to perform each resource action. Leave all unchecked to allow everywhere by default.</p>
          </div>
          {!rsaQ.data || rsaQ.data.scopes.length === 0 || rsaQ.data.resourceActions.length === 0 ? (
            <p className="px-5 py-10 text-center text-xs muted">Create at least one custom scope and import/create a resource action to populate the matrix.</p>
          ) : (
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
                      {rsaQ.data.scopes.map(s => {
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
          )}
        </section>
      )}
      <Dialog
        open={!!confirmRevoke}
        onOpenChange={() => setConfirmRevoke(null)}
        title="Revoke role assignment?"
        description={`Remove ${confirmRevoke?.label || 'this assignment'}.`}
        footer={
          <>
            <Button onClick={() => setConfirmRevoke(null)}>Cancel</Button>
            <Button variant="danger" disabled={revoke.isPending} onClick={() => confirmRevoke && revoke.mutate({ kind: confirmRevoke.kind, id: confirmRevoke.id })}>
              {revoke.isPending ? 'Revoking...' : 'Confirm revoke'}
            </Button>
          </>
        }
      >
        <p className="text-sm muted">This immediately invalidates cached authorization decisions for the affected application.</p>
      </Dialog>
      <Dialog
        open={!!confirmRemoveMember}
        onOpenChange={() => setConfirmRemoveMember(null)}
        title="Remove group member?"
        description={`Remove ${confirmRemoveMember?.label || 'this user'}.`}
        footer={
          <>
            <Button onClick={() => setConfirmRemoveMember(null)}>Cancel</Button>
            <Button variant="danger" disabled={removeMember.isPending} onClick={() => confirmRemoveMember && removeMember.mutate(confirmRemoveMember.id)}>
              {removeMember.isPending ? 'Removing...' : 'Confirm remove'}
            </Button>
          </>
        }
      >
        <p className="text-sm muted">The user will immediately lose roles inherited from this group.</p>
      </Dialog>
    </>
  )
}
