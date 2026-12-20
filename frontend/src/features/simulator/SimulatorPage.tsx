import { useState, type FormEvent } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { CheckCircle2, Play, ShieldCheck, XCircle } from 'lucide-react'
import { api } from '../../lib/api'
import type { SimulatorInput } from '../../lib/types'
import { Badge, Button, Field, PageHeading } from '../../components/ui'
import { useUI } from '../../app/store'

export function SimulatorPage() {
  const {showToast}=useUI()
  const apps=useQuery({queryKey:['records','applications'],queryFn:()=>api.list('applications')})
  const [input,setInput]=useState<SimulatorInput>({principal:'',application:'',resource:'',action:'',scope:'',context:''})
  const selectedApp=apps.data?.find(item=>item.name===input.application)
  const users=useQuery({queryKey:['records','users',selectedApp?.id],queryFn:()=>api.list('users',selectedApp?.id),enabled:!!selectedApp})
  const resources=useQuery({queryKey:['records','resources',selectedApp?.id],queryFn:()=>api.list('resources',selectedApp?.id),enabled:!!selectedApp})
  const scopes=useQuery({queryKey:['records','scopes',selectedApp?.id],queryFn:()=>api.list('scopes',selectedApp?.id),enabled:!!selectedApp})
  const simulate=useMutation({mutationFn:api.simulate,onError:(error:Error)=>showToast(error.message)})
  const selectedResource=resources.data?.find(item=>item.name===input.resource)
  const ready=!!selectedApp&&!!input.principal&&!!selectedResource&&!!input.action
  const set=(field:keyof SimulatorInput,value:string)=>{simulate.reset();setInput(current=>({...current,[field]:value}))}
  function submit(event:FormEvent){event.preventDefault();if(!ready)return;try{if(input.context)JSON.parse(input.context);simulate.mutate({...input,appId:selectedApp.id})}catch{showToast('Context must be valid JSON')}}

  return <><PageHeading eyebrow="Developer tools" title="Policy Simulator" description="Test an access request against configured users, roles, resources, scopes, and policies."/>
    <div className="grid gap-5 xl:grid-cols-[1fr_1.05fr]"><section className="surface rounded-lg"><div className="border-b border-slate-100 px-5 py-4 dark:border-slate-700"><h2 className="text-sm font-bold">Access request</h2><p className="mt-1 text-xs muted">Select a principal, action, and evaluation context.</p></div>
      <form className="space-y-5 p-5" onSubmit={submit}><div className="grid gap-4 sm:grid-cols-2">
        <Field label="Application"><select className="field" value={input.application} onChange={event=>{simulate.reset();setInput(current=>({...current,application:event.target.value,principal:'',resource:'',action:'',scope:''}))}}><option value="">Select application</option>{apps.data?.map(item=><option key={item.id}>{item.name}</option>)}</select></Field>
        <Field label="Principal"><select className="field" value={input.principal} disabled={!selectedApp} onChange={event=>set('principal',event.target.value)}><option value="">Select user</option>{users.data?.map(item=><option key={item.id}>{item.name}</option>)}</select></Field>
        <Field label="Resource"><select className="field" value={input.resource} disabled={!selectedApp} onChange={event=>{simulate.reset();setInput(current=>({...current,resource:event.target.value,action:''}))}}><option value="">Select resource</option>{resources.data?.map(item=><option key={item.id}>{item.name}</option>)}</select></Field>
        <Field label="Action"><select className="field" value={input.action} disabled={!selectedResource} onChange={event=>set('action',event.target.value)}><option value="">Select action</option>{selectedResource?.tags?.map(item=><option key={item}>{item}</option>)}</select></Field>
        <Field label="Scope"><select className="field" value={input.scope} disabled={!selectedApp} onChange={event=>set('scope',event.target.value)}><option value="">No scope</option>{scopes.data?.map(item=><option key={item.id}>{item.name}</option>)}</select></Field>
        <Field label="Request context" hint="Optional JSON attributes for conditional policies."><input className="field font-mono text-xs" value={input.context} onChange={event=>set('context',event.target.value)} placeholder='{"amount": 15000}'/></Field>
      </div>{!apps.data?.length&&<p className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs muted dark:border-slate-700 dark:bg-slate-800">Register an application before running a simulation.</p>}<Button variant="primary" type="submit" disabled={!ready||simulate.isPending} className="w-full"><Play size={15}/>{simulate.isPending?'Evaluating...':'Run simulation'}</Button></form>
    </section><section className="surface min-h-[480px] rounded-lg"><div className="border-b border-slate-100 px-5 py-4 dark:border-slate-700"><h2 className="text-sm font-bold">Decision analysis</h2><p className="mt-1 text-xs muted">Explanation and evaluation trace for the selected request.</p></div>{!simulate.data?<div className="flex h-[390px] flex-col items-center justify-center px-8 text-center"><div className="rounded-xl bg-blue-50 p-4 text-blue-600 dark:bg-blue-500/10"><ShieldCheck size={26}/></div><h3 className="mt-4 text-sm font-semibold">No decision yet</h3><p className="mt-1 max-w-xs text-xs leading-5 muted">Configure an application and run a simulation to see its decision trace.</p></div>:<div className="p-5"><div className={`rounded-lg border p-5 ${simulate.data.decision==='ALLOW'?'border-emerald-200 bg-emerald-50/60 dark:border-emerald-500/20 dark:bg-emerald-500/10':'border-red-200 bg-red-50/60 dark:border-red-500/20 dark:bg-red-500/10'}`}><div className="flex items-center gap-3">{simulate.data.decision==='ALLOW'?<CheckCircle2 size={24} className="text-emerald-600"/>:<XCircle size={24} className="text-red-600"/>}<div><p className="section-title">Decision</p><p className={`text-xl font-bold ${simulate.data.decision==='ALLOW'?'text-emerald-700':'text-red-700'}`}>{simulate.data.decision}</p></div></div><p className="mt-4 text-xs leading-5">{simulate.data.reason}</p></div><div className="mt-5"><p className="section-title">Matched policy</p><div className="mt-2"><Badge tone={simulate.data.decision==='ALLOW'?'success':'danger'}>{simulate.data.matchedPolicy}</Badge></div></div><div className="mt-6"><p className="section-title mb-3">Evaluation trace</p><div className="space-y-0">{simulate.data.trace.map((step,index)=><div key={step} className="flex gap-3 text-xs"><div className="flex flex-col items-center"><span className="flex h-5 w-5 items-center justify-center rounded-full border border-slate-200 bg-white text-[10px] font-bold dark:border-slate-700 dark:bg-slate-800">{index+1}</span>{index<simulate.data!.trace.length-1&&<span className="h-5 w-px bg-slate-200 dark:bg-slate-700"/>}</div><span className="pt-0.5 muted">{step}</span></div>)}</div></div></div>}</section></div>
  </>
}
