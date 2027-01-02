import { useQuery } from '@tanstack/react-query'
import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Activity, CheckCircle2, Gauge, History, ShieldX } from 'lucide-react'
import { api } from '../../lib/api'
import { useUI } from '../../app/store'
import { Badge, EmptyState, ErrorState, Loading, PageHeading } from '../../components/ui'

export function MonitoringPage() {
  const { appId } = useUI()
  const activeAppId = appId && appId !== 'global' && appId !== 'primary' ? appId : ''
  const query = useQuery({ queryKey: ['metrics', activeAppId], queryFn: () => api.metrics(activeAppId), enabled: Boolean(activeAppId) })
  const summaryQ = useQuery({ queryKey: ['metrics-summary', activeAppId], queryFn: api.metricsSummary, enabled: Boolean(activeAppId) })
  const syncQ = useQuery({ queryKey: ['sync-history', activeAppId], queryFn: api.syncHistory, enabled: Boolean(activeAppId) })

  if (query.isLoading || summaryQ.isLoading) return <Loading />
  if (query.isError) return <ErrorState message={query.error.message} retry={() => query.refetch()} />

  const points = query.data || []
  const s = summaryQ.data
  const allow = points.reduce((sum, item) => sum + item.allow, 0)
  const deny = points.reduce((sum, item) => sum + item.deny, 0)
  const total = allow + deny

  const stats = [
    { icon: Activity, label: 'Recorded decisions', value: (s?.totalDecisions ?? total).toLocaleString(), note: `${s?.avgLatencyMs ?? 0} ms avg latency` },
    { icon: CheckCircle2, label: 'Allow rate', value: s?.totalDecisions ? `${s.allowRate}%` : '—', note: `${s?.allowCount ?? allow} allowed` },
    { icon: ShieldX, label: 'Denied requests', value: (s?.denyCount ?? deny).toLocaleString(), note: 'Role, scope & policy denials' },
    { icon: Gauge, label: 'Cache hit rate', value: s?.cache.available ? `${s.cache.hitRate}%` : 'Off', note: `${s?.cache.invalidations ?? 0} invalidations` },
  ]

  return (
    <>
      <PageHeading eyebrow="Operations & telemetry" title="Monitoring & Sync History" description="Decision throughput, latency, Redis cache performance, endpoint coverage, and synchronization history." />
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {stats.map(item => (
          <div key={item.label} className="surface rounded-lg p-5">
            <div className="flex items-center justify-between"><p className="section-title">{item.label}</p><item.icon size={18} className="text-slate-400" /></div>
            <p className="mt-4 text-2xl font-bold text-slate-900 dark:text-white">{item.value}</p>
            <p className="mt-1 text-xs muted">{item.note}</p>
          </div>
        ))}
      </div>

      <div className="mt-5 grid gap-5 xl:grid-cols-2">
        <section className="surface rounded-lg">
          <div className="border-b border-slate-100 px-5 py-4 dark:border-slate-700"><h2 className="text-sm font-bold">Decision volume</h2><p className="mt-1 text-xs muted">Allowed requests over time</p></div>
          {total ? <div className="h-72 p-4"><ResponsiveContainer width="100%" height="100%"><AreaChart data={points} margin={{ left: -20, right: 8 }}><CartesianGrid vertical={false} stroke="#e2e8f0" strokeDasharray="3 3" /><XAxis dataKey="label" tickLine={false} axisLine={false} fontSize={11} /><YAxis tickLine={false} axisLine={false} fontSize={11} /><Tooltip contentStyle={{ borderRadius: 8, fontSize: 12 }} /><Area dataKey="allow" stroke="#2563EB" fill="#dbeafe" strokeWidth={2} name="Allowed" /></AreaChart></ResponsiveContainer></div> : <EmptyState icon={Activity} title="No decision data" description="Decision volume will appear when authorization checks are recorded." />}
        </section>
        <section className="surface rounded-lg">
          <div className="border-b border-slate-100 px-5 py-4 dark:border-slate-700"><h2 className="text-sm font-bold">Denied requests</h2><p className="mt-1 text-xs muted">Denied checks over time</p></div>
          {total ? <div className="h-72 p-4"><ResponsiveContainer width="100%" height="100%"><BarChart data={points} margin={{ left: -20, right: 8 }}><CartesianGrid vertical={false} stroke="#e2e8f0" strokeDasharray="3 3" /><XAxis dataKey="label" tickLine={false} axisLine={false} fontSize={11} /><YAxis tickLine={false} axisLine={false} fontSize={11} /><Tooltip contentStyle={{ borderRadius: 8, fontSize: 12 }} /><Bar dataKey="deny" fill="#06B6D4" radius={[3, 3, 0, 0]} name="Denied" /></BarChart></ResponsiveContainer></div> : <EmptyState icon={ShieldX} title="No denial data" description="Denied decisions will appear here when recorded." />}
        </section>
      </div>

      <section className="surface mt-5 overflow-hidden rounded-lg">
        <div className="flex items-center gap-2 border-b border-slate-100 px-5 py-4 text-sm font-bold dark:border-slate-700"><History size={16} className="text-blue-600" />Unified Synchronization History</div>
        {!syncQ.data?.length ? <p className="p-6 text-center text-xs muted">No directory, APISIX/OpenAPI, or authorization discovery sync runs yet.</p> : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[680px]">
              <thead className="bg-slate-50 dark:bg-[#14233a]">
                <tr>{['Time', 'Type', 'Source', 'Status', 'Summary', 'Duration'].map(h => <th key={h} className="table-head px-4 py-3">{h}</th>)}</tr>
              </thead>
              <tbody>
                {syncQ.data.map(run => (
                  <tr key={`${run.kind}-${run.id}`} className="border-t border-slate-100 text-xs dark:border-slate-700">
                    <td className="px-4 py-3 muted">{new Date(run.createdAt).toLocaleString()}</td>
                    <td className="px-4 py-3 font-semibold">{run.kind}</td>
                    <td className="px-4 py-3 font-mono">{run.source}</td>
                    <td className="px-4 py-3"><Badge tone={run.status === 'Success' || run.status === 'Applied' ? 'success' : 'warning'}>{run.status}</Badge></td>
                    <td className="px-4 py-3">{run.summary}</td>
                    <td className="px-4 py-3 muted">{run.durationMs} ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  )
}
