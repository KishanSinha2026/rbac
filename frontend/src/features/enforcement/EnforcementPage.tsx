import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, Shield, ShieldAlert, XCircle } from 'lucide-react'
import { api } from '../../lib/api'
import { Badge, Button, ErrorState, Loading, PageHeading } from '../../components/ui'
import { useUI } from '../../app/store'

export function EnforcementPage() {
  const { showToast } = useUI()
  const qc = useQueryClient()
  const query = useQuery({ queryKey: ['enforcement'], queryFn: api.getEnforcement })

  const updateMode = useMutation({
    mutationFn: ({ mode, confirm }: { mode: 'Disabled'|'Shadow'|'Enforced'; confirm?: boolean }) => api.setEnforcement(mode, confirm),
    onSuccess: res => {
      qc.invalidateQueries({ queryKey: ['enforcement'] })
      qc.invalidateQueries({ queryKey: ['primary-application'] })
      qc.invalidateQueries({ queryKey: ['setup-status'] })
      showToast(`Enforcement mode updated to ${res.mode}`)
    },
    onError: (err: Error) => showToast(err.message),
  })

  if (query.isLoading) return <Loading />
  if (query.isError) return <ErrorState message={query.error.message} retry={() => query.refetch()} />
  const data = query.data!

  const modes: { id: 'Disabled'|'Shadow'|'Enforced'; title: string; desc: string }[] = [
    { id: 'Disabled', title: 'Disabled', desc: 'Authorization checks are skipped. Use only during initial setup.' },
    { id: 'Shadow', title: 'Shadow (Observe)', desc: 'Evaluates and logs every decision without blocking traffic.' },
    { id: 'Enforced', title: 'Enforced', desc: 'Actively blocks unauthorized requests with fail-closed security.' },
  ]

  return (
    <>
      <PageHeading
        eyebrow="Authorization enforcement"
        title="Enforcement Activation"
        description="Validate readiness checks and transition your single application from observation to active RBAC enforcement."
        action={<Badge tone={data.mode === 'Enforced' ? 'success' : data.mode === 'Shadow' ? 'warning' : 'neutral'}>Current: {data.mode}</Badge>}
      />

      <div className="grid gap-4 md:grid-cols-3">
        {modes.map(m => {
          const active = data.mode === m.id
          return (
            <div key={m.id} className={`surface flex flex-col justify-between rounded-lg p-5 ${active ? 'ring-2 ring-blue-600' : ''}`}>
              <div>
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-bold">{m.title}</h3>
                  {active && <Badge tone="info">Active</Badge>}
                </div>
                <p className="mt-2 text-xs muted">{m.desc}</p>
              </div>
              <Button
                className="mt-4 w-full"
                variant={m.id === 'Enforced' ? 'primary' : 'secondary'}
                disabled={active || updateMode.isPending}
                onClick={() => updateMode.mutate({ mode: m.id, confirm: m.id === 'Enforced' && !data.readiness.ready })}
              >
                <Shield size={14} />{active ? 'Active mode' : `Switch to ${m.title}`}
              </Button>
            </div>
          )
        })}
      </div>

      <div className="mt-5 grid gap-5 xl:grid-cols-2">
        <section className="surface rounded-lg p-5">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="text-sm font-bold">Pre-Activation Readiness Checks</h3>
            <Badge tone={data.readiness.ready ? 'success' : 'warning'}>{data.readiness.ready ? 'Ready' : 'Review needed'}</Badge>
          </div>
          <div className="space-y-3">
            {data.readiness.checks.map(c => (
              <div key={c.id} className="flex items-center justify-between rounded-md border border-slate-100 px-3 py-2.5 text-xs dark:border-slate-700">
                <span>{c.label}</span>
                {c.passed ? <CheckCircle2 size={16} className="text-emerald-600" /> : <XCircle size={16} className="text-amber-500" />}
              </div>
            ))}
          </div>
          {!data.readiness.ready && (
            <p className="mt-4 flex items-center gap-2 text-xs text-amber-700 dark:text-amber-300"><ShieldAlert size={14} />Complete all readiness checks before activating Enforced mode in production.</p>
          )}
        </section>

        <section className="surface space-y-4 rounded-lg p-5">
          <h3 className="text-sm font-bold">Gateway & Middleware Enforcement</h3>
          <p className="text-xs muted">Choose backend middleware enforcement or optional Apache APISIX forward-auth at the gateway edge.</p>
          <pre className="overflow-x-auto rounded-md bg-[#0b1628] p-3 text-[11px] text-slate-200">{`# Optional Apache APISIX forward-auth plugin
{
  "plugins": {
    "forward-auth": {
      "uri": "http://nexyom-api:8000/api/v1/gateway/apisix/authorize",
      "request_headers": ["Authorization", "X-RBAC-Scope"],
      "upstream_headers": ["X-RBAC-Decision"]
    }
  }
}`}</pre>
          <div className="text-xs muted">Fail-closed behavior: if Redis, PostgreSQL, or JWKS is unreachable, enforcement returns <code>503 Service Unavailable</code> instead of allowing access.</div>
        </section>
      </div>
    </>
  )
}
