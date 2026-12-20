import { useQuery } from '@tanstack/react-query'
import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Activity, CheckCircle2, ShieldX } from 'lucide-react'
import { api } from '../../lib/api'
import { EmptyState, ErrorState, Loading, PageHeading } from '../../components/ui'
import { useUI } from '../../app/store'

export function MonitoringPage(){
  const {appId}=useUI()
  const query=useQuery({queryKey:['metrics',appId],queryFn:()=>api.metrics(appId)})
  if(query.isLoading)return <Loading/>
  if(query.isError)return <ErrorState message={query.error.message} retry={()=>query.refetch()}/>
  const points=query.data||[], allow=points.reduce((sum,item)=>sum+item.allow,0),deny=points.reduce((sum,item)=>sum+item.deny,0),total=allow+deny
  const stats=[
    {icon:Activity,label:'Recorded decisions',value:total.toLocaleString(),note:'Across the selected scope'},
    {icon:CheckCircle2,label:'Allow rate',value:total?`${(allow/total*100).toFixed(1)}%`:'—',note:total?'Of recorded decisions':'No decisions yet'},
    {icon:ShieldX,label:'Denied requests',value:deny.toLocaleString(),note:'Policy and role denials'},
  ]
  return <><PageHeading eyebrow="Operations" title="Monitoring" description="Observe decision throughput and denial rates from recorded authorization activity."/>
    <div className="grid gap-3 sm:grid-cols-3">{stats.map(item=><div key={item.label} className="surface rounded-lg p-5"><div className="flex items-center justify-between"><p className="section-title">{item.label}</p><item.icon size={18} className="text-slate-400"/></div><p className="mt-4 text-2xl font-bold text-slate-900 dark:text-white">{item.value}</p><p className="mt-1 text-xs muted">{item.note}</p></div>)}</div>
    <div className="mt-5 grid gap-5 xl:grid-cols-2"><section className="surface rounded-lg"><div className="border-b border-slate-100 px-5 py-4 dark:border-slate-700"><h2 className="text-sm font-bold">Decision volume</h2><p className="mt-1 text-xs muted">Allowed requests over time</p></div>{total?<div className="h-72 p-4"><ResponsiveContainer width="100%" height="100%"><AreaChart data={points} margin={{left:-20,right:8}}><CartesianGrid vertical={false} stroke="#e2e8f0" strokeDasharray="3 3"/><XAxis dataKey="label" tickLine={false} axisLine={false} fontSize={11}/><YAxis tickLine={false} axisLine={false} fontSize={11}/><Tooltip contentStyle={{borderRadius:8,fontSize:12}}/><Area dataKey="allow" stroke="#2563EB" fill="#dbeafe" strokeWidth={2} name="Allowed"/></AreaChart></ResponsiveContainer></div>:<EmptyState icon={Activity} title="No decision data" description="Decision volume will appear when authorization checks are recorded."/>}</section>
      <section className="surface rounded-lg"><div className="border-b border-slate-100 px-5 py-4 dark:border-slate-700"><h2 className="text-sm font-bold">Denied requests</h2><p className="mt-1 text-xs muted">Denied checks over time</p></div>{total?<div className="h-72 p-4"><ResponsiveContainer width="100%" height="100%"><BarChart data={points} margin={{left:-20,right:8}}><CartesianGrid vertical={false} stroke="#e2e8f0" strokeDasharray="3 3"/><XAxis dataKey="label" tickLine={false} axisLine={false} fontSize={11}/><YAxis tickLine={false} axisLine={false} fontSize={11}/><Tooltip contentStyle={{borderRadius:8,fontSize:12}}/><Bar dataKey="deny" fill="#06B6D4" radius={[3,3,0,0]} name="Denied"/></BarChart></ResponsiveContainer></div>:<EmptyState icon={ShieldX} title="No denial data" description="Denied decisions will appear here when recorded."/>}</section></div>
  </>
}
