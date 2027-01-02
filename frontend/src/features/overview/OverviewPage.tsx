import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Activity, ArrowRight, CheckCircle2, FileClock, ListChecks, Shield, ShieldCheck, Users } from 'lucide-react'
import { api } from '../../lib/api'
import { useUI } from '../../app/store'
import { Badge, EmptyState, ErrorState, Loading, PageHeading, statusTone } from '../../components/ui'

export function OverviewPage() {
  const { appId } = useUI()
  const activeAppId = appId && appId !== 'global' && appId !== 'primary' ? appId : ''
  const enabled = Boolean(activeAppId)
  const summary = useQuery({ queryKey: ['metrics-summary', activeAppId], queryFn: api.metricsSummary, enabled })
  const setup = useQuery({ queryKey: ['setup-status', activeAppId], queryFn: api.getSetupStatus, enabled })
  const metrics = useQuery({ queryKey: ['metrics', activeAppId], queryFn: () => api.metrics(activeAppId), enabled })
  const audit = useQuery({ queryKey: ['audit', activeAppId], queryFn: () => api.audit(activeAppId), enabled })

  if (!enabled) {
    return (
      <EmptyState
        icon={Shield}
        title="No application selected"
        description="Register or select an application workspace to view authorization metrics, setup progress, and audit activity."
        action={<Link to="/applications" className="inline-flex h-9 items-center gap-2 rounded-md bg-blue-600 px-3.5 text-sm font-semibold text-white hover:bg-blue-700">Open Applications</Link>}
      />
    )
  }

  if (summary.isLoading || setup.isLoading || metrics.isLoading || audit.isLoading) return <Loading />
  if (summary.isError || setup.isError || metrics.isError || audit.isError || !summary.data || !setup.data) {
    return <ErrorState message="The overview could not be loaded." retry={() => { summary.refetch(); setup.refetch(); metrics.refetch(); audit.refetch() }} />
  }

  const s = summary.data
  const w = setup.data
  const points = metrics.data || []
  const total = points.reduce((sum, p) => sum + p.allow + p.deny, 0)

  const stats = [
    { label: 'Setup progress', value: `${w.progressPercent}%`, icon: ListChecks, path: '/setup', note: `${w.completedSteps} of ${w.totalSteps} workflow steps` },
    { label: 'Active identities', value: s.usersActive, icon: Users, path: '/users', note: `Mode: RBAC=${w.deploymentMode}` },
    { label: 'Active roles', value: s.rolesActive, icon: ShieldCheck, path: '/roles', note: `${s.policiesActive} active policies` },
    { label: 'Allow rate', value: s.totalDecisions ? `${s.allowRate}%` : '—', icon: CheckCircle2, path: '/monitoring', note: s.totalDecisions ? `${s.totalDecisions} decisions · ${s.avgLatencyMs} ms avg` : 'No decisions yet' },
  ]

  return (
    <>
      <PageHeading
        eyebrow="Single-application authorization control plane"
        title="Overview"
        description="Monitor identity sync, API discovery coverage, authorization decisions, and enforcement readiness."
        action={
          <div className="flex gap-2">
            <Link to="/setup" className="inline-flex h-9 items-center gap-2 rounded-md border border-slate-200 bg-white px-3.5 text-sm font-semibold text-slate-700 hover:border-blue-300 dark:border-slate-700 dark:bg-[#14233a] dark:text-slate-200">
              Setup Workflow ({w.completedSteps}/{w.totalSteps})
            </Link>
            <Link to="/simulator" className="inline-flex h-9 items-center gap-2 rounded-md bg-blue-600 px-3.5 text-sm font-semibold text-white hover:bg-blue-700">
              Run simulation <ArrowRight size={15} />
            </Link>
          </div>
        }
      />

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {stats.map(stat => (
          <Link key={stat.label} to={stat.path} className="surface group rounded-lg p-5 transition hover:border-blue-300">
            <div className="flex items-center justify-between">
              <p className="section-title">{stat.label}</p>
              <stat.icon size={18} className="text-slate-400 group-hover:text-blue-600" />
            </div>
            <p className="mt-4 text-[28px] font-bold leading-none tracking-tight text-slate-900 dark:text-white">{stat.value}</p>
            <p className="mt-2 text-xs muted">{stat.note}</p>
          </Link>
        ))}
      </div>

      <div className="mt-5 grid gap-5 xl:grid-cols-[1.7fr_1fr]">
        <section className="surface rounded-lg">
          <div className="border-b border-slate-100 px-5 py-4 dark:border-slate-700">
            <h2 className="text-sm font-bold">Authorization decisions</h2>
            <p className="mt-1 text-xs muted">Allowed and denied checks from recorded activity</p>
          </div>
          {total ? (
            <div className="h-72 px-3 pb-3 pt-5">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={points} margin={{ left: -20, right: 10 }}>
                  <CartesianGrid vertical={false} stroke="#e2e8f0" strokeDasharray="3 3" />
                  <XAxis dataKey="label" tickLine={false} axisLine={false} fontSize={11} stroke="#94a3b8" />
                  <YAxis tickLine={false} axisLine={false} fontSize={11} stroke="#94a3b8" />
                  <Tooltip contentStyle={{ borderRadius: 8, border: '1px solid #e2e8f0', fontSize: 12 }} />
                  <Area type="monotone" dataKey="allow" stroke="#2563EB" strokeWidth={2} fill="#dbeafe" name="Allowed" />
                  <Area type="monotone" dataKey="deny" stroke="#06B6D4" strokeWidth={2} fill="transparent" name="Denied" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <EmptyState icon={Activity} title="No decisions recorded" description="Authorization activity will appear here after your application begins calling /api/v1/decisions." />
          )}
        </section>

        <section className="surface rounded-lg">
          <div className="border-b border-slate-100 px-5 py-4 dark:border-slate-700">
            <h2 className="text-sm font-bold">Operational posture</h2>
            <p className="mt-1 text-xs muted">Live RBAC readiness and cache telemetry</p>
          </div>
          <div className="divide-y divide-slate-100 px-5 text-xs dark:divide-slate-700">
            <div className="flex items-center justify-between py-3.5"><span className="font-medium">Enforcement mode</span><Badge tone={s.enforcementMode === 'Enforced' ? 'success' : s.enforcementMode === 'Shadow' ? 'warning' : 'neutral'}>{s.enforcementMode}</Badge></div>
            <div className="flex items-center justify-between py-3.5"><span className="font-medium">API endpoint coverage</span><span className="font-semibold tabular-nums">{s.endpointsMapped} / {s.endpointsTotal} ({s.endpointCoverage}%)</span></div>
            <div className="flex items-center justify-between py-3.5"><span className="font-medium">Decision cache</span><Badge tone={s.cache.available ? 'success' : 'danger'}>{s.cache.available ? `${s.cache.hitRate}% hit` : 'Unavailable'}</Badge></div>
            <div className="flex items-center justify-between py-3.5"><span className="font-medium">Audit events recorded</span><span className="font-semibold tabular-nums">{w.auditEventCount}</span></div>
          </div>
          <Link to="/enforcement" className="flex items-center gap-2 border-t border-slate-100 px-5 py-4 text-xs font-semibold text-blue-600 dark:border-slate-700">
            <Shield size={14} /> Manage enforcement <ArrowRight size={14} />
          </Link>
        </section>
      </div>

      <div className="mt-5 grid gap-5 xl:grid-cols-[1.7fr_1fr]">
        <section className="surface rounded-lg">
          <div className="flex items-center justify-between border-b border-slate-100 px-5 py-4 dark:border-slate-700">
            <div><h2 className="text-sm font-bold">Recent audit activity</h2><p className="mt-1 text-xs muted">Continuous audit log across configuration and decisions</p></div>
            <Link to="/audit-logs" className="text-xs font-semibold text-blue-600">View all →</Link>
          </div>
          {audit.data?.length ? (
            <div className="divide-y divide-slate-100 dark:divide-slate-700">
              {audit.data.slice(0, 5).map(event => (
                <div key={event.id} className="flex items-center justify-between gap-3 px-5 py-3">
                  <div className="min-w-0">
                    <p className="truncate text-xs font-semibold">{event.actor} <span className="font-normal muted">· {event.action}</span></p>
                    <p className="mt-1 text-[11px] muted">{event.source} · {new Date(event.time).toLocaleString()}</p>
                  </div>
                  <Badge tone={statusTone(event.result)}>{event.result}</Badge>
                </div>
              ))}
            </div>
          ) : (
            <EmptyState icon={FileClock} title="No activity yet" description="Audit events will appear automatically as you configure the platform." />
          )}
        </section>

        <section className="surface rounded-lg p-5">
          <p className="section-title">Next recommended steps</p>
          <div className="mt-4 space-y-2.5">
            {w.steps.filter(st => st.status !== 'Complete').slice(0, 4).map(st => (
              <Link key={st.key} to={st.route} className="flex items-center gap-3 rounded-md border border-slate-200 px-3 py-2.5 text-xs font-semibold hover:border-blue-300 dark:border-slate-700">
                <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-blue-50 text-[10px] font-bold text-blue-600 dark:bg-blue-500/20">{st.step}</span>
                <span className="truncate">{st.title}</span>
                <ArrowRight size={13} className="ml-auto shrink-0 text-slate-400" />
              </Link>
            ))}
          </div>
        </section>
      </div>
    </>
  )
}
