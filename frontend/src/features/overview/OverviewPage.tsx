import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Activity, ArrowRight, AppWindow, CheckCircle2, Fingerprint, FileClock, ShieldCheck, Users } from 'lucide-react'
import { api } from '../../lib/api'
import { Badge, EmptyState, ErrorState, Loading, PageHeading, statusTone } from '../../components/ui'
import { useUI } from '../../app/store'

export function OverviewPage() {
  const { appId } = useUI()
  const apps = useQuery({ queryKey:['records','applications'], queryFn:()=>api.list('applications') })
  const users = useQuery({ queryKey:['records','users',appId], queryFn:()=>api.list('users',appId) })
  const roles = useQuery({ queryKey:['records','roles',appId], queryFn:()=>api.list('roles',appId) })
  const providers = useQuery({ queryKey:['records','identity-providers'], queryFn:()=>api.list('identity-providers') })
  const metrics = useQuery({ queryKey:['metrics',appId], queryFn:()=>api.metrics(appId) })
  const audit = useQuery({ queryKey:['audit',appId], queryFn:()=>api.audit(appId) })
  if (apps.isLoading || users.isLoading || roles.isLoading || providers.isLoading || metrics.isLoading || audit.isLoading) return <Loading/>
  if (apps.isError || users.isError || roles.isError || providers.isError || metrics.isError || audit.isError) return <ErrorState message="The overview could not be loaded." retry={()=>{apps.refetch();users.refetch();roles.refetch();providers.refetch();metrics.refetch();audit.refetch()}}/>

  const points = metrics.data || []
  const total = points.reduce((sum, point)=>sum + point.allow + point.deny, 0)
  const denied = points.reduce((sum, point)=>sum + point.deny, 0)
  const stats = [
    { label:'Applications', value:apps.data?.length || 0, icon:AppWindow, path:'/applications', note:'Registered workspaces' },
    { label:'Active identities', value:users.data?.filter(item=>item.status==='Active').length || 0, icon:Users, path:'/users', note:'Across selected scope' },
    { label:'Configured roles', value:roles.data?.length || 0, icon:ShieldCheck, path:'/roles', note:'System and custom' },
    { label:'Decision success', value:total ? `${((total-denied)/total*100).toFixed(1)}%` : '—', icon:CheckCircle2, path:'/monitoring', note:total ? 'Recorded decisions' : 'No decisions yet' },
  ]
  const setup = [
    { label:'Applications', count:apps.data?.length || 0, path:'/applications' },
    { label:'Identity providers', count:providers.data?.length || 0, path:'/identity-providers' },
    { label:'Roles', count:roles.data?.length || 0, path:'/roles' },
  ]
  return <>
    <PageHeading eyebrow="Authorization control plane" title="Overview" description="Application access, policy decisions, and configuration activity." action={<Link to="/simulator" className="inline-flex h-9 items-center gap-2 rounded-md bg-blue-600 px-3.5 text-sm font-semibold text-white hover:bg-blue-700">Run policy simulation <ArrowRight size={15}/></Link>}/>
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">{stats.map(stat=><Link key={stat.label} to={stat.path} className="surface group rounded-lg p-5 transition hover:border-blue-300"><div className="flex items-center justify-between"><p className="section-title">{stat.label}</p><stat.icon size={18} className="text-slate-400 group-hover:text-blue-600"/></div><p className="mt-4 text-[28px] font-bold leading-none tracking-tight text-slate-900 dark:text-white">{stat.value}</p><p className="mt-2 text-xs muted">{stat.note}</p></Link>)}</div>
    <div className="mt-5 grid gap-5 xl:grid-cols-[1.7fr_1fr]">
      <section className="surface rounded-lg"><div className="border-b border-slate-100 px-5 py-4 dark:border-slate-700"><h2 className="text-sm font-bold">Authorization decisions</h2><p className="mt-1 text-xs muted">Allowed and denied checks from recorded activity</p></div>{total ? <div className="h-72 px-3 pb-3 pt-5"><ResponsiveContainer width="100%" height="100%"><AreaChart data={points} margin={{left:-20,right:10}}><CartesianGrid vertical={false} stroke="#e2e8f0" strokeDasharray="3 3"/><XAxis dataKey="label" tickLine={false} axisLine={false} fontSize={11} stroke="#94a3b8"/><YAxis tickLine={false} axisLine={false} fontSize={11} stroke="#94a3b8"/><Tooltip contentStyle={{borderRadius:8,border:'1px solid #e2e8f0',fontSize:12}}/><Area type="monotone" dataKey="allow" stroke="#2563EB" strokeWidth={2} fill="#dbeafe" name="Allowed"/><Area type="monotone" dataKey="deny" stroke="#06B6D4" strokeWidth={2} fill="transparent" name="Denied"/></AreaChart></ResponsiveContainer></div> : <EmptyState icon={Activity} title="No decisions recorded" description="Authorization activity will appear here after applications begin sending decisions."/>}</section>
      <section className="surface rounded-lg"><div className="border-b border-slate-100 px-5 py-4 dark:border-slate-700"><h2 className="text-sm font-bold">Configuration</h2><p className="mt-1 text-xs muted">Current platform setup</p></div><div className="divide-y divide-slate-100 px-5 dark:divide-slate-700">{setup.map(item=><Link key={item.label} to={item.path} className="flex items-center justify-between py-4 text-xs hover:text-blue-600"><span className="font-medium">{item.label}</span><span className="font-semibold tabular-nums">{item.count}</span></Link>)}</div><Link to="/applications" className="flex items-center gap-2 border-t border-slate-100 px-5 py-4 text-xs font-semibold text-blue-600 dark:border-slate-700">Manage applications <ArrowRight size={14}/></Link></section>
    </div>
    <div className="mt-5 grid gap-5 xl:grid-cols-[1.7fr_1fr]">
      <section className="surface rounded-lg"><div className="flex items-center justify-between border-b border-slate-100 px-5 py-4 dark:border-slate-700"><div><h2 className="text-sm font-bold">Recent activity</h2><p className="mt-1 text-xs muted">Access decisions and configuration changes</p></div><Link to="/audit-logs" className="text-xs font-semibold text-blue-600">View all →</Link></div>{audit.data?.length ? <div className="divide-y divide-slate-100 dark:divide-slate-700">{audit.data.slice(0,4).map(event=><div key={event.id} className="flex items-center justify-between gap-3 px-5 py-3"><div className="min-w-0"><p className="truncate text-xs font-semibold">{event.actor} <span className="font-normal muted">· {event.action}</span></p><p className="mt-1 text-[11px] muted">{event.application} · {new Date(event.time).toLocaleTimeString('en-US',{hour:'2-digit',minute:'2-digit'})}</p></div><Badge tone={statusTone(event.result)}>{event.result}</Badge></div>)}</div> : <EmptyState icon={FileClock} title="No activity yet" description="Audit events will appear as applications and access policies are configured."/>}</section>
      <section className="surface rounded-lg p-5"><p className="section-title">Get started</p><h2 className="mt-2 text-base font-bold">Build your access model</h2><p className="mt-1 text-xs leading-5 muted">Connect identity, model resources, then grant scoped permissions to roles.</p><div className="mt-5 space-y-3">{[{icon:AppWindow,text:'Register an application',path:'/applications'},{icon:Fingerprint,text:'Connect an identity provider',path:'/identity-providers'},{icon:ShieldCheck,text:'Define a role',path:'/roles'}].map(item=><Link key={item.path} to={item.path} className="flex items-center gap-3 rounded-md border border-slate-200 px-3 py-2.5 text-xs font-semibold hover:border-blue-300 dark:border-slate-700"><item.icon size={16} className="text-blue-600"/>{item.text}<ArrowRight size={14} className="ml-auto text-slate-400"/></Link>)}</div></section>
    </div>
  </>
}
