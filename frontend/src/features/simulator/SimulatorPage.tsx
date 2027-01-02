import { useState, type FormEvent } from 'react'
import { useMutation } from '@tanstack/react-query'
import { CheckCircle2, Play, ShieldCheck, XCircle } from 'lucide-react'
import { api } from '../../lib/api'
import type { RecordItem, SimulatorInput } from '../../lib/types'
import { Badge, Button, Field, PageHeading } from '../../components/ui'
import { SearchableSelect } from '../../components/SearchableSelect'
import { useUI } from '../../app/store'

export function SimulatorPage() {
  const { appId, showToast } = useUI()
  const activeAppId = appId && appId !== 'global' && appId !== 'primary' ? appId : ''
  const [mode, setMode] = useState<'resource'|'endpoint'>('resource')
  const [input, setInput] = useState<SimulatorInput>({ principal: '', application: activeAppId, resource: '', action: '', scope: '', context: '' })
  const [method, setMethod] = useState('GET')
  const [path, setPath] = useState('/v1/orders')

  const [selectedResource, setSelectedResource] = useState<RecordItem | undefined>()
  const simulateRes = useMutation({ mutationFn: api.simulate })
  const simulateEp = useMutation({ mutationFn: api.simulateEndpoint })
  const result = mode === 'resource' ? simulateRes.data : simulateEp.data
  const pending = mode === 'resource' ? simulateRes.isPending : simulateEp.isPending

  const ready = mode === 'resource' ? (!!input.principal && !!input.resource && !!input.action) : (!!input.principal && !!path.trim())

  function submit(event: FormEvent) {
    event.preventDefault()
    if (!ready) return
    if (!activeAppId) {
      showToast('Select an application workspace first')
      return
    }
    try {
      if (input.context) JSON.parse(input.context)
      if (mode === 'resource') simulateRes.mutate({ ...input, appId: activeAppId, application: activeAppId })
      else simulateEp.mutate({ principal: input.principal, method, path, scope: input.scope, context: input.context })
    } catch {
      showToast('Context must be valid JSON')
    }
  }

  return (
    <>
      <PageHeading eyebrow="Validation & testing" title="Policy Simulator" description="Simulate authorization decisions by Resource + Action or automatically resolved HTTP Method + Path." />
      <div className="mb-5 flex gap-2">
        <Button variant={mode === 'resource' ? 'primary' : 'secondary'} size="sm" onClick={() => setMode('resource')}>By Resource & Action</Button>
        <Button variant={mode === 'endpoint' ? 'primary' : 'secondary'} size="sm" onClick={() => setMode('endpoint')}>By HTTP Method & Path</Button>
      </div>
      <div className="grid gap-5 xl:grid-cols-[1fr_1.05fr]">
        <section className="surface rounded-lg">
          <div className="border-b border-slate-100 px-5 py-4 dark:border-slate-700">
            <h2 className="text-sm font-bold">Access request</h2>
            <p className="mt-1 text-xs muted">Trusted attributes (time, scope, user, resource) cannot be spoofed by client context.</p>
          </div>
          <form className="space-y-5 p-5" onSubmit={submit}>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Principal">
                <SearchableSelect
                  kind="users"
                  valueKey="name"
                  placeholder="Search user..."
                  value={input.principal}
                  onChange={val => setInput(c => ({ ...c, principal: val }))}
                />
              </Field>
              <Field label="Scope (optional)">
                <SearchableSelect
                  kind="scopes"
                  valueKey="name"
                  placeholder="Search scope..."
                  value={input.scope}
                  onChange={val => setInput(c => ({ ...c, scope: val }))}
                />
              </Field>
              {mode === 'resource' ? (
                <>
                  <Field label="Resource">
                    <SearchableSelect
                      kind="resources"
                      valueKey="name"
                      placeholder="Search resource..."
                      value={input.resource}
                      onChange={(val, item) => {
                        setSelectedResource(item)
                        setInput(c => ({ ...c, resource: val, action: '' }))
                      }}
                    />
                  </Field>
                  <Field label="Action">
                    <select className="field" value={input.action} disabled={!selectedResource} onChange={e => setInput(c => ({ ...c, action: e.target.value }))}>
                      <option value="">Select action</option>
                      {selectedResource?.tags?.map(item => <option key={item}>{item}</option>)}
                    </select>
                  </Field>
                </>
              ) : (
                <>
                  <Field label="HTTP Method">
                    <select className="field" value={method} onChange={e => setMethod(e.target.value)}>
                      {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map(m => <option key={m}>{m}</option>)}
                    </select>
                  </Field>
                  <Field label="API Path">
                    <input className="field font-mono text-xs" placeholder="/v1/invoices/123" value={path} onChange={e => setPath(e.target.value)} />
                  </Field>
                </>
              )}
            </div>
            <Field label="Request context (JSON, optional)" hint="Untrusted request attributes; cannot override server-computed trusted attributes.">
              <input className="field font-mono text-xs" value={input.context} onChange={e => setInput(c => ({ ...c, context: e.target.value }))} placeholder='{"amount": 15000}' />
            </Field>
            <Button variant="primary" type="submit" disabled={!ready || pending} className="w-full"><Play size={15} />{pending ? 'Evaluating...' : 'Run simulation'}</Button>
          </form>
        </section>

        <section className="surface min-h-[460px] rounded-lg">
          <div className="border-b border-slate-100 px-5 py-4 dark:border-slate-700">
            <h2 className="text-sm font-bold">Decision analysis</h2>
            <p className="mt-1 text-xs muted">Deterministic conflict resolution & deny-overrides trace.</p>
          </div>
          {!result ? (
            <div className="flex h-[370px] flex-col items-center justify-center px-8 text-center">
              <div className="rounded-xl bg-blue-50 p-4 text-blue-600 dark:bg-blue-500/10"><ShieldCheck size={26} /></div>
              <h3 className="mt-4 text-sm font-semibold">No decision yet</h3>
              <p className="mt-1 max-w-xs text-xs leading-5 muted">Run a simulation to inspect policy evaluation and scope inheritance.</p>
            </div>
          ) : (
            <div className="p-5">
              <div className={`rounded-lg border p-5 ${result.decision === 'ALLOW' ? 'border-emerald-200 bg-emerald-50/60 dark:border-emerald-500/20 dark:bg-emerald-500/10' : 'border-red-200 bg-red-50/60 dark:border-red-500/20 dark:bg-red-500/10'}`}>
                <div className="flex items-center gap-3">
                  {result.decision === 'ALLOW' ? <CheckCircle2 size={24} className="text-emerald-600" /> : <XCircle size={24} className="text-red-600" />}
                  <div><p className="section-title">Decision</p><p className={`text-xl font-bold ${result.decision === 'ALLOW' ? 'text-emerald-700' : 'text-red-700'}`}>{result.decision}</p></div>
                </div>
                <p className="mt-4 text-xs leading-5">{result.reason}</p>
              </div>
              <div className="mt-5"><p className="section-title">Matched policy</p><div className="mt-2"><Badge tone={result.decision === 'ALLOW' ? 'success' : 'danger'}>{result.matchedPolicy}</Badge></div></div>
              <div className="mt-6">
                <p className="section-title mb-3">Evaluation trace</p>
                <div className="space-y-0">
                  {result.trace.map((step, index) => (
                    <div key={`${step}-${index}`} className="flex gap-3 text-xs">
                      <div className="flex flex-col items-center">
                        <span className="flex h-5 w-5 items-center justify-center rounded-full border border-slate-200 bg-white text-[10px] font-bold dark:border-slate-700 dark:bg-slate-800">{index + 1}</span>
                        {index < result.trace.length - 1 && <span className="h-5 w-px bg-slate-200 dark:bg-slate-700" />}
                      </div>
                      <span className="pt-0.5 muted">{step}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </section>
      </div>
    </>
  )
}
