import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { CheckCircle2, ArrowUpRight, Lock, Search, ShieldCheck, Sliders, UserPlus } from 'lucide-react'
import { api } from '../../lib/api'
import { Badge, ErrorState, Loading, PageHeading } from '../../components/ui'
import { useUI } from '../../app/store'

type Tier = 'top'|'mid'|'leaf'

const TIER_META: Record<Tier, { label: string; short: string; tone: 'success'|'info'|'neutral'; hint: string }> = {
  top: { label: 'Top Level (#1) · Full Control', short: 'Top (#1)', tone: 'success', hint: 'Highest authority — all settings unlocked' },
  mid: { label: 'Middle Level (#2) · Scoped Manager', short: 'Mid (#2)', tone: 'info', hint: 'Scoped management — global platform settings hidden' },
  leaf: { label: 'Lowest Level (#3+) · Least Privilege', short: 'Leaf (#3+)', tone: 'neutral', hint: 'Minimal options — read-focused scoped settings only' },
}

const REQUIREMENT_LABEL: Record<Tier, string> = {
  top: 'Requires #1 Top Scope',
  mid: 'Requires #2 or higher',
  leaf: 'Available at all levels',
}

export function RoleSettingsPage() {
  const { showToast } = useUI()
  const qc = useQueryClient()
  const matrixQ = useQuery({ queryKey: ['role-settings-matrix'], queryFn: api.roleSettingsMatrix })
  const [search, setSearch] = useState('')
  const [selectedRoleId, setSelectedRoleId] = useState('')

  useEffect(() => {
    if (!selectedRoleId && matrixQ.data?.roles.length) {
      setSelectedRoleId(matrixQ.data.roles[0].id)
    }
  }, [matrixQ.data, selectedRoleId])

  const saveScopes = useMutation({
    mutationFn: ({ roleId, scopeIds }: { roleId: string; scopeIds: string[] }) => api.saveRoleScopes(roleId, scopeIds),
    onSuccess: res => {
      qc.invalidateQueries({ queryKey: ['role-settings-matrix'] })
      qc.invalidateQueries({ queryKey: ['role-scope-toggles'] })
      showToast(res.enabledScopeIds.length ? `Updated scope level (${res.enabledScopeIds.length} scope(s))` : 'Role set to unrestricted (Top Level)')
    },
    onError: (err: Error) => showToast(err.message),
  })

  const toggleDelegated = useMutation({
    mutationFn: ({ roleId, capability, enabled }: { roleId: string; capability: string; enabled: boolean }) =>
      api.toggleDelegatedPolicy(roleId, capability, enabled),
    onSuccess: res => {
      qc.invalidateQueries({ queryKey: ['role-settings-matrix'] })
      qc.invalidateQueries({ queryKey: ['records', 'policies'] })
      showToast(res.enabled ? `Policy '${res.capability}' mapped to role` : `Policy '${res.capability}' removed from role`)
    },
    onError: (err: Error) => showToast(err.message),
  })

  const filteredRoles = useMemo(() => {
    const q = search.trim().toLowerCase()
    return (matrixQ.data?.roles || []).filter(r => !q || r.name.toLowerCase().includes(q) || (r.description || '').toLowerCase().includes(q))
  }, [matrixQ.data, search])

  if (matrixQ.isLoading) return <Loading />
  if (matrixQ.isError) return <ErrorState message={matrixQ.error.message} retry={() => matrixQ.refetch()} />

  const data = matrixQ.data!
  const role = data.roles.find(r => r.id === selectedRoleId) || data.roles[0] || null
  const enabledOptions = role ? data.catalog.filter(opt => role.availableOptionKeys.includes(opt.key)) : []
  const lockedOptions = role ? data.catalog.filter(opt => !role.availableOptionKeys.includes(opt.key)) : []

  return (
    <>
      <PageHeading
        eyebrow="Scope-tiered access control"
        title="Role-Wise Settings"
        description="Settings automatically scale with each role's scope hierarchy level — top scope (#1) gets all options, middle scope (#2) gets scoped management, and lowest scope (#3+) gets minimal least-privilege options."
      />

      {/* Tier Reference Strip */}
      <div className="mb-5 grid gap-3 sm:grid-cols-3">
        {(['top', 'mid', 'leaf'] as Tier[]).map(tier => {
          const meta = TIER_META[tier]
          const count = data.catalog.filter(c =>
            tier === 'top' ? true : tier === 'mid' ? c.minTier !== 'top' : c.minTier === 'leaf'
          ).length
          return (
            <div key={tier} className="surface rounded-lg px-4 py-3">
              <div className="flex items-center justify-between gap-2">
                <Badge tone={meta.tone}>{meta.short}</Badge>
                <span className="text-xs font-bold tabular-nums">{count} / {data.catalog.length} options</span>
              </div>
              <p className="mt-1.5 text-[11px] muted">{meta.hint}</p>
            </div>
          )
        })}
      </div>

      <div className="grid gap-5 lg:grid-cols-[310px_1fr]">
        {/* Left: Role selector */}
        <aside className="surface h-fit space-y-3 rounded-lg p-4">
          <div className="relative">
            <Search size={14} className="absolute left-3 top-2.5 text-slate-400" />
            <input className="field h-9 pl-9 text-xs" placeholder="Search roles..." value={search} onChange={e => setSearch(e.target.value)} />
          </div>
          <div className="space-y-2">
            {filteredRoles.length === 0 ? (
              <p className="py-6 text-center text-xs muted">No matching roles.</p>
            ) : filteredRoles.map(item => {
              const active = role?.id === item.id
              const meta = TIER_META[item.tier]
              const pct = Math.round((item.availableCount / Math.max(1, item.totalOptions)) * 100)
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSelectedRoleId(item.id)}
                  className={`w-full rounded-lg border p-3 text-left transition ${
                    active
                      ? 'border-blue-500 bg-blue-50/70 ring-1 ring-blue-500/20 dark:border-blue-400 dark:bg-blue-500/15'
                      : 'border-slate-200 bg-white hover:border-blue-300 dark:border-slate-700 dark:bg-slate-900/50'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-xs font-bold">{item.name}</span>
                    {item.isSystem ? <Lock size={12} className="shrink-0 text-amber-500" /> : <Badge tone={meta.tone}>#{item.effectiveLevel}</Badge>}
                  </div>
                  <div className="mt-2 flex items-center justify-between text-[10px] muted">
                    <span>{item.isGlobal ? 'All scopes (Top)' : `${item.enabledScopeIds.length} scope(s)`}{item.delegatedCapabilities.length ? ` · +${item.delegatedCapabilities.length} policy` : ''}</span>
                    <span className="font-semibold tabular-nums">{item.availableCount}/{item.totalOptions}</span>
                  </div>
                  <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-700">
                    <div
                      className={`h-full rounded-full transition-all ${item.tier === 'top' ? 'bg-emerald-500' : item.tier === 'mid' ? 'bg-blue-500' : 'bg-slate-400'}`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </button>
              )
            })}
          </div>
        </aside>

        {/* Right: Role workspace */}
        {!role ? (
          <div className="surface flex items-center justify-center rounded-lg p-12 text-xs muted">Select a role to view its scope-tiered settings.</div>
        ) : (
          <div className="space-y-5">
            <section className="surface rounded-lg p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Sliders size={16} className="text-blue-600" />
                    <h2 className="text-base font-bold">{role.name}</h2>
                    <Badge tone={TIER_META[role.tier].tone}>{TIER_META[role.tier].label}</Badge>
                    {role.isSystem && <Badge tone="warning"><Lock size={10} />System · Locked</Badge>}
                  </div>
                  <p className="mt-1 text-xs muted">{role.description || 'Custom role'} · {role.readCount} read · {role.writeCount} write permission(s)</p>
                </div>
                <div className="text-right">
                  <p className="text-xl font-bold tabular-nums">{role.availableCount} / {role.totalOptions}</p>
                  <p className="text-[11px] muted">settings available</p>
                </div>
              </div>

              {/* Scope-level assignment toggles */}
              <div className="mt-4 border-t border-slate-100 pt-4 dark:border-slate-800">
                <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                  <p className="text-xs font-semibold">Assigned Scope Level(s)</p>
                  <span className="text-[11px] muted">
                    {role.isSystem
                      ? 'System roles are locked at Top Level (#1).'
                      : 'Toggle scopes to expand or narrow this role’s available settings.'}
                  </span>
                </div>
                {data.scopes.length === 0 ? (
                  <p className="text-xs muted">Create scopes in Scopes &amp; Hierarchy to control role levels.</p>
                ) : (
                  <div className="flex flex-wrap gap-2">
                    {data.scopes.map(s => {
                      const on = role.enabledScopeIds.includes(s.id)
                      return (
                        <button
                          key={s.id}
                          type="button"
                          role="switch"
                          aria-checked={on}
                          disabled={role.isSystem || saveScopes.isPending}
                          onClick={() => {
                            const next = on ? role.enabledScopeIds.filter(id => id !== s.id) : [...role.enabledScopeIds, s.id]
                            saveScopes.mutate({ roleId: role.id, scopeIds: next })
                          }}
                          className={`inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-semibold transition disabled:cursor-not-allowed disabled:opacity-50 ${
                            on
                              ? 'border-emerald-300 bg-emerald-50 text-emerald-700 dark:border-emerald-500/40 dark:bg-emerald-500/15 dark:text-emerald-300'
                              : 'border-slate-200 bg-slate-50 text-slate-600 hover:border-blue-300 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300'
                          }`}
                        >
                          <span className={`relative inline-flex h-4 w-7 items-center rounded-full transition ${on ? 'bg-emerald-600' : 'bg-slate-300 dark:bg-slate-600'}`}>
                            <span className={`inline-block h-3 w-3 transform rounded-full bg-white transition ${on ? 'translate-x-3.5' : 'translate-x-0.5'}`} />
                          </span>
                          <span>#{s.level} {s.name}</span>
                        </button>
                      )
                    })}
                  </div>
                )}
              </div>
            </section>

            {/* Enabled Settings */}
            <section className="surface rounded-lg p-5">
              <div className="mb-3 flex items-center justify-between gap-2">
                <h3 className="flex items-center gap-2 text-sm font-bold"><CheckCircle2 size={15} className="text-emerald-600" />Available Settings ({enabledOptions.length})</h3>
                <Badge tone="success">Unlocked at #{role.effectiveLevel}</Badge>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                {enabledOptions.map(opt => (
                  <Link
                    key={opt.key}
                    to={opt.route}
                    className="group flex items-start justify-between gap-2 rounded-lg border border-slate-200 bg-white p-3.5 text-xs transition hover:border-blue-400 dark:border-slate-700 dark:bg-slate-900/50"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-bold group-hover:text-blue-600">{opt.label}</span>
                        <Badge tone="neutral">{opt.category}</Badge>
                      </div>
                      <p className="mt-1 text-[11px] muted">{opt.description}</p>
                    </div>
                    <ArrowUpRight size={14} className="shrink-0 text-slate-400 group-hover:text-blue-600" />
                  </Link>
                ))}
              </div>
            </section>

            {/* Restricted Settings */}
            {lockedOptions.length > 0 && (
              <section className="surface rounded-lg p-5">
                <div className="mb-3 flex items-center justify-between gap-2">
                  <h3 className="flex items-center gap-2 text-sm font-bold"><Lock size={15} className="text-amber-500" />Restricted Settings ({lockedOptions.length})</h3>
                  <Badge tone="warning">Least privilege enforced</Badge>
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  {lockedOptions.map(opt => (
                    <div key={opt.key} className="rounded-lg border border-dashed border-slate-200 bg-slate-50/60 p-3.5 text-xs opacity-75 dark:border-slate-700 dark:bg-slate-800/30">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold">{opt.label}</span>
                        <Badge tone="warning"><Lock size={10} />{REQUIREMENT_LABEL[opt.minTier]}</Badge>
                      </div>
                      <p className="mt-1 text-[11px] muted">{opt.description}</p>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* Delegated Admin Policies (User Invite/Add, Groups, Members, Custom Roles) */}
            <section className="surface rounded-lg p-5">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="flex items-center gap-2 text-sm font-bold"><UserPlus size={15} className="text-blue-600" />Delegated Admin &amp; User Policies</h3>
                  <p className="mt-0.5 text-[11px] muted">Grant any derived or custom role explicit policy access to invite/add users, manage groups &amp; members, or create/assign custom roles. Backed by real <code>role_policies</code> records.</p>
                </div>
                <Badge tone="info">{role.delegatedCapabilities.length} / {(data.delegatedCatalog || []).length} enabled</Badge>
              </div>
              <div className="grid gap-2.5 sm:grid-cols-2">
                {(data.delegatedCatalog || []).map(cap => {
                  const on = role.delegatedCapabilities.includes(cap.key)
                  return (
                    <div key={cap.key} className="flex items-start justify-between gap-3 rounded-lg border border-slate-200 bg-white p-3 text-xs dark:border-slate-700 dark:bg-slate-900/50">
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
                        aria-checked={on}
                        aria-label={`Toggle ${cap.label} for ${role.name}`}
                        disabled={role.isSystem || toggleDelegated.isPending}
                        onClick={() => toggleDelegated.mutate({ roleId: role.id, capability: cap.key, enabled: !on })}
                        className={`shrink-0 rounded-full border p-0.5 transition disabled:cursor-not-allowed disabled:opacity-50 ${
                          on ? 'border-emerald-400 bg-emerald-600' : 'border-slate-300 bg-slate-200 dark:border-slate-600 dark:bg-slate-700'
                        }`}
                      >
                        <span className={`block h-4 w-4 rounded-full bg-white transition ${on ? 'translate-x-4' : 'translate-x-0'}`} />
                      </button>
                    </div>
                  )
                })}
              </div>
            </section>

            {/* Effective Permissions Summary */}
            <section className="surface rounded-lg p-5">
              <h3 className="mb-3 flex items-center gap-2 text-sm font-bold"><ShieldCheck size={15} className="text-blue-600" />Granted Permissions ({role.permissions.length})</h3>
              {role.permissions.length === 0 ? (
                <p className="text-xs muted">No permissions granted to this role yet. Edit the role under Roles to add <code>read</code> or <code>write</code> grants.</p>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {role.permissions.map(p => (
                    <Badge key={p} tone={p.endsWith(':write') ? 'warning' : 'info'}>{p}</Badge>
                  ))}
                </div>
              )}
            </section>
          </div>
        )}
      </div>
    </>
  )
}
