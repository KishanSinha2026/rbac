import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, Shield, ShieldAlert, XCircle } from 'lucide-react'
import { api } from '../../lib/api'
import { Badge, Button, Dialog, ErrorState, Loading, PageHeading } from '../../components/ui'
import { HelpTip } from '../../components/HelpTip'
import { useUI } from '../../app/store'

export function EnforcementPage() {
  const { appId, showToast } = useUI()
  const qc = useQueryClient()
  const targetApp = appId && appId !== 'global' && appId !== 'primary' ? appId : ''
  const [confirmDisable, setConfirmDisable] = useState<'Disabled'|'Shadow'|null>(null)
  const query = useQuery({ queryKey: ['enforcement', targetApp], queryFn: api.getEnforcement, enabled: Boolean(targetApp) })

  const updateMode = useMutation({
    mutationFn: ({ mode }: { mode: 'Disabled'|'Shadow'|'Enforced' }) => api.setEnforcement(mode, mode !== 'Enforced'),
    onSuccess: res => {
      qc.invalidateQueries({ queryKey: ['enforcement'] })
      qc.invalidateQueries({ queryKey: ['applications'] })
      qc.invalidateQueries({ queryKey: ['primary-application'] })
      qc.invalidateQueries({ queryKey: ['onboarding'] })
      setConfirmDisable(null)
      showToast(`Enforcement mode updated to ${res.mode}`)
    },
    onError: (err: Error) => showToast(err.message),
  })

  if (!targetApp) return <ErrorState message="Select or register an application workspace before configuring enforcement." retry={() => query.refetch()} />
  if (query.isLoading) return <Loading />
  if (query.isError || !query.data) return <ErrorState message={query.error?.message || 'Enforcement status could not be loaded.'} retry={() => query.refetch()} />
  const data = query.data

  const modes: { id: 'Disabled'|'Shadow'|'Enforced'; title: string; desc: string }[] = [
    { id: 'Disabled', title: 'Disabled', desc: 'Authorization checks are skipped. Use only during initial setup.' },
    { id: 'Shadow', title: 'Shadow (Observe)', desc: 'Evaluates and logs every decision without blocking traffic.' },
    { id: 'Enforced', title: 'Enforced', desc: 'Actively blocks unauthorized requests with fail-closed security.' },
  ]

  return (
    <>
      <PageHeading
        eyebrow={`Authorization enforcement · ${data.appName}`}
        title="Enforcement Activation"
        description="Validate readiness checks and transition the selected application from observation to active fail-closed RBAC enforcement."
        action={
          <div className="flex items-center gap-2">
            <HelpTip
              title="Enforcement modes"
              text="Control whether Nexyom only logs decisions or actively blocks unauthorized requests."
              steps={[
                'Disabled: records observational decisions only.',
                'Shadow: evaluates real policies and logs would-deny events without blocking traffic.',
                'Enforced: actively blocks unauthorized requests (fail-closed).',
              ]}
              example={'1. Start in Disabled while mapping endpoints\n2. Run Shadow for 24–72h to catch missing grants\n3. Activate Enforced once checks pass'}
              tip="In Enforced mode, a resolver or DB outage denies requests instead of bypassing security."
            />
            <Badge tone={data.mode === 'Enforced' ? 'success' : data.mode === 'Shadow' ? 'warning' : 'neutral'}>Current: {data.mode}</Badge>
          </div>
        }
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
                disabled={active || updateMode.isPending || (m.id === 'Enforced' && !data.readiness.ready)}
                onClick={() => {
                  if (data.mode === 'Enforced' && m.id !== 'Enforced') {
                    setConfirmDisable(m.id)
                  } else {
                    updateMode.mutate({ mode: m.id })
                  }
                }}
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
          <p className="text-xs muted">Strip untrusted inbound authorization headers at Apache APISIX and resolve resource ownership server-side (never trust caller <code>X-RBAC-Scope</code>).</p>
          <pre className="overflow-x-auto rounded-md bg-[#0b1628] p-3 text-[11px] text-slate-200">{`# Apache APISIX secure forward-auth (strips untrusted X-RBAC-Scope)
{
  "plugins": {
    "proxy-rewrite": {
      "headers": {
        "remove": ["X-RBAC-Scope", "X-RBAC-Decision", "X-RBAC-Principal", "X-User-Id"]
      }
    },
    "forward-auth": {
      "uri": "http://nexyom-api:8000/api/v1/gateway/apisix/authorize",
      "request_headers": ["Authorization", "X-Forwarded-Method", "X-Forwarded-Uri", "X-Nexyom-App-Id"],
      "upstream_headers": ["X-RBAC-Decision", "X-RBAC-Principal"],
      "allow_degradation": false,
      "status_on_error": 503
    }
  }
}`}</pre>
          <div className="text-xs muted">Fail-closed behavior: if Redis, PostgreSQL, or JWKS is unreachable, enforcement returns <code>503 Service Unavailable</code> instead of allowing access.</div>
        </section>
      </div>

      <Dialog
        open={!!confirmDisable}
        onOpenChange={() => setConfirmDisable(null)}
        title={`Downgrade enforcement to ${confirmDisable}?`}
        description="Reducing enforcement weakens runtime protection for this application."
        footer={
          <>
            <Button onClick={() => setConfirmDisable(null)}>Cancel</Button>
            <Button
              variant="danger"
              disabled={updateMode.isPending}
              onClick={() => confirmDisable && updateMode.mutate({ mode: confirmDisable })}
            >
              {updateMode.isPending ? 'Updating...' : `Confirm switch to ${confirmDisable}`}
            </Button>
          </>
        }
      >
        <p className="text-sm muted">
          {confirmDisable === 'Disabled'
            ? 'Requests will no longer be blocked by Nexyom Access until enforcement is re-enabled.'
            : 'Denied requests will be logged in Shadow mode but allowed through.'}
        </p>
      </Dialog>
    </>
  )
}
