import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { AlertCircle, ArrowRight, CheckCircle2, Clock, RefreshCw, ShieldCheck } from 'lucide-react'
import { api } from '../../lib/api'
import { Badge, Button, ErrorState, Loading, PageHeading } from '../../components/ui'

export function SetupPage() {
  const query = useQuery({ queryKey: ['setup-status'], queryFn: api.getSetupStatus })
  if (query.isLoading) return <Loading />
  if (query.isError) return <ErrorState message={query.error.message} retry={() => query.refetch()} />
  const data = query.data!

  const stepBadge = (status: string) => {
    if (status === 'Complete') return <Badge tone="success"><CheckCircle2 size={12} />Complete</Badge>
    if (status === 'In Progress') return <Badge tone="info"><Clock size={12} />In Progress</Badge>
    if (status === 'Attention') return <Badge tone="danger"><AlertCircle size={12} />Attention</Badge>
    return <Badge tone="neutral">Pending</Badge>
  }

  return (
    <>
      <PageHeading
        eyebrow="Enterprise configuration workflow"
        title="13-Step Setup Workflow"
        description="Guided end-to-end onboarding for your single-application RBAC and policy management platform. Continuous audit logging is active throughout."
        action={<Button onClick={() => query.refetch()}><RefreshCw size={15} />Refresh status</Button>}
      />
      <div className="mb-6 grid gap-4 md:grid-cols-4">
        <div className="surface rounded-lg p-5 md:col-span-2">
          <div className="flex items-center justify-between">
            <p className="section-title">Overall progress</p>
            <span className="text-sm font-bold text-blue-600">{data.progressPercent}%</span>
          </div>
          <div className="mt-3 h-2.5 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
            <div className="h-full rounded-full bg-blue-600 transition-all" style={{ width: `${data.progressPercent}%` }} />
          </div>
          <p className="mt-2 text-xs muted">{data.completedSteps} of {data.totalSteps} steps completed</p>
        </div>
        <div className="surface rounded-lg p-5">
          <p className="section-title">Deployment mode</p>
          <p className="mt-3 text-lg font-bold text-slate-900 dark:text-white">RBAC={data.deploymentMode}</p>
          <p className="mt-1 text-xs muted">{data.deploymentMode === 'on-premises' ? 'AD/LDAP & Enterprise IdP' : 'Local Keycloak / SaaS'}</p>
        </div>
        <div className="surface rounded-lg p-5">
          <p className="section-title">Continuous audit</p>
          <div className="mt-3 flex items-center gap-2">
            <ShieldCheck size={18} className="text-emerald-600" />
            <span className="text-lg font-bold text-slate-900 dark:text-white">{data.auditEventCount}</span>
          </div>
          <p className="mt-1 text-xs muted">Active across all workflow steps</p>
        </div>
      </div>

      <div className="surface divide-y divide-slate-100 overflow-hidden rounded-lg dark:divide-slate-700">
        {data.steps.map(step => (
          <div key={step.key} className="flex flex-col gap-4 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-4">
              <div className={`mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-full text-xs font-bold ${step.status === 'Complete' ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300' : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'}`}>
                {step.status === 'Complete' ? <CheckCircle2 size={15} /> : step.step}
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white">{step.title}</h3>
                  {stepBadge(step.status)}
                </div>
                <p className="mt-1 text-xs muted">{step.description}</p>
                <p className="mt-1 text-[11px] font-medium text-slate-500 dark:text-slate-400">{step.detail}</p>
              </div>
            </div>
            <Link to={step.route} className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 text-xs font-semibold text-slate-700 hover:border-blue-300 hover:text-blue-600 dark:border-slate-700 dark:bg-[#14233a] dark:text-slate-200">
              Open <ArrowRight size={13} />
            </Link>
          </div>
        ))}
      </div>
    </>
  )
}
