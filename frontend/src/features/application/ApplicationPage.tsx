import { useEffect, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, Plug, Save, ShieldCheck, XCircle } from 'lucide-react'
import { api } from '../../lib/api'
import { Badge, Button, ErrorState, Field, Loading, PageHeading } from '../../components/ui'
import { useUI } from '../../app/store'
import { ApplicationCredentialsPanel } from './ApplicationCredentialsPanel'

export function ApplicationPage() {
  const { showToast } = useUI()
  const qc = useQueryClient()
  const query = useQuery({ queryKey: ['primary-application'], queryFn: api.getApplication })

  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [type, setType] = useState('Internal')
  const [status, setStatus] = useState<'Active'|'Draft'|'Paused'>('Active')
  const [url, setUrl] = useState('')
  const [clientId, setClientId] = useState('')
  const [environment, setEnvironment] = useState<'Development'|'Staging'|'Production'>('Development')
  const [backendBaseUrl, setBackendBaseUrl] = useState('')
  const [backendFramework, setBackendFramework] = useState('FastAPI')
  const [integrationMethod, setIntegrationMethod] = useState<'SDK'|'Middleware'|'Gateway'>('Middleware')
  const [healthCheckEndpoint, setHealthCheckEndpoint] = useState('/health/live')
  const [checkResult, setCheckResult] = useState<{ success: boolean; message: string } | null>(null)

  useEffect(() => {
    if (query.data) {
      const a = query.data
      setName(a.name)
      setDescription(a.description)
      setType(a.type)
      setStatus(a.status)
      setUrl(a.config.url || '')
      setClientId(a.config.clientId || '')
      setEnvironment(a.config.environment || 'Development')
      setBackendBaseUrl(a.config.backendBaseUrl || '')
      setBackendFramework(a.config.backendFramework || 'FastAPI')
      setIntegrationMethod(a.config.integrationMethod || 'Middleware')
      setHealthCheckEndpoint(a.config.healthCheckEndpoint || '/health/live')
    }
  }, [query.data])

  const save = useMutation({
    mutationFn: () => api.saveApplication({
      name,
      description,
      type,
      status,
      config: { url, clientId, environment, backendBaseUrl, backendFramework, integrationMethod, healthCheckEndpoint },
    }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['primary-application'] })
      qc.invalidateQueries({ queryKey: ['setup-status'] })
      showToast('Application configuration saved')
    },
    onError: (err: Error) => showToast(err.message),
  })

  const validate = useMutation({
    mutationFn: api.validateApplication,
    onSuccess: result => {
      setCheckResult(result)
      qc.invalidateQueries({ queryKey: ['primary-application'] })
      qc.invalidateQueries({ queryKey: ['setup-status'] })
      showToast(result.success ? 'Application connectivity verified' : result.message)
    },
    onError: (err: Error) => showToast(err.message),
  })

  if (query.isLoading) return <Loading />
  if (query.isError) return <ErrorState message={query.error.message} retry={() => query.refetch()} />
  const app = query.data!

  function handleSubmit(event: FormEvent) {
    event.preventDefault()
    save.mutate()
  }

  return (
    <>
      <PageHeading
        eyebrow="Single-application architecture"
        title="Application Configuration"
        description="Configure the single protected application, validate backend connectivity, and integrate authorization enforcement."
        action={
          <div className="flex gap-2">
            <Button onClick={() => validate.mutate()} disabled={validate.isPending}><Plug size={15} />{validate.isPending ? 'Validating...' : 'Validate connection'}</Button>
            <Button variant="primary" onClick={handleSubmit} disabled={save.isPending}><Save size={15} />{save.isPending ? 'Saving...' : 'Save configuration'}</Button>
          </div>
        }
      />

      <div className="mb-5 grid gap-3 sm:grid-cols-4">
        <div className="surface rounded-lg p-4"><p className="section-title">Application ID</p><code className="mt-2 block truncate text-xs font-semibold">{app.id}</code></div>
        <div className="surface rounded-lg p-4"><p className="section-title">Deployment mode</p><p className="mt-2 text-sm font-bold">RBAC={app.deploymentMode}</p></div>
        <div className="surface rounded-lg p-4"><p className="section-title">Enforcement</p><div className="mt-2"><Badge tone={app.enforcementMode === 'Enforced' ? 'success' : app.enforcementMode === 'Shadow' ? 'warning' : 'neutral'}>{app.enforcementMode}</Badge></div></div>
        <div className="surface rounded-lg p-4"><p className="section-title">Dynamic DB provisioning</p><div className="mt-2"><Badge tone="info">{app.dynamicProvisioningEnabled ? 'Enabled' : 'Disabled (Single DB)'}</Badge></div></div>
      </div>

      {checkResult && (
        <div className={`mb-5 flex items-center gap-3 rounded-lg border px-4 py-3 text-sm ${checkResult.success ? 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-500/20 dark:bg-emerald-500/10 dark:text-emerald-200' : 'border-red-200 bg-red-50 text-red-800 dark:border-red-500/20 dark:bg-red-500/10 dark:text-red-200'}`}>
          {checkResult.success ? <CheckCircle2 size={18} /> : <XCircle size={18} />}
          <span>{checkResult.message}</span>
        </div>
      )}

      <div className="grid gap-5 xl:grid-cols-[1.4fr_1fr]">
        <form onSubmit={handleSubmit} className="surface space-y-5 rounded-lg p-6">
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Application name"><input className="field" required value={name} onChange={e => setName(e.target.value)} /></Field>
            <Field label="Application type">
              <select className="field" value={type} onChange={e => setType(e.target.value)}>
                <option>Internal</option><option>Customer-facing</option><option>Partner</option><option>Enterprise Suite</option>
              </select>
            </Field>
          </div>
          <Field label="Description"><textarea className="textarea" value={description} onChange={e => setDescription(e.target.value)} /></Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Environment">
              <select className="field" value={environment} onChange={e => setEnvironment(e.target.value as 'Development'|'Staging'|'Production')}>
                <option>Development</option><option>Staging</option><option>Production</option>
              </select>
            </Field>
            <Field label="Status">
              <select className="field" value={status} onChange={e => setStatus(e.target.value as 'Active'|'Draft'|'Paused')}>
                <option>Active</option><option>Draft</option><option>Paused</option>
              </select>
            </Field>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Frontend URL (optional)"><input className="field" placeholder="https://app.example.com" value={url} onChange={e => setUrl(e.target.value)} /></Field>
            <Field label="External Client ID / Reference"><input className="field" placeholder="my-app-client" value={clientId} onChange={e => setClientId(e.target.value)} /></Field>
          </div>
          <Field label="Backend Base URL" hint="Required. Production environments require HTTPS.">
            <input className="field" required placeholder="https://api.example.com" value={backendBaseUrl} onChange={e => setBackendBaseUrl(e.target.value)} />
          </Field>
          <div className="grid gap-4 sm:grid-cols-3">
            <Field label="Backend Framework"><input className="field" required value={backendFramework} onChange={e => setBackendFramework(e.target.value)} /></Field>
            <Field label="Integration Method">
              <select className="field" value={integrationMethod} onChange={e => setIntegrationMethod(e.target.value as 'SDK'|'Middleware'|'Gateway')}>
                <option>Middleware</option><option>SDK</option><option>Gateway</option>
              </select>
            </Field>
            <Field label="Health Check Path"><input className="field" placeholder="/health/live" value={healthCheckEndpoint} onChange={e => setHealthCheckEndpoint(e.target.value)} /></Field>
          </div>
          <div className="flex justify-end border-t border-slate-100 pt-4 dark:border-slate-700">
            <Button type="submit" variant="primary" disabled={save.isPending}><Save size={15} />{save.isPending ? 'Saving...' : 'Save configuration'}</Button>
          </div>
        </form>

        <div className="space-y-5">
          <div className="surface rounded-lg p-5">
            <div className="flex items-center gap-2 text-sm font-bold"><ShieldCheck size={17} className="text-blue-600" />Integration status</div>
            <p className="mt-2 text-xs muted">Last validation: {app.lastValidatedAt ? new Date(app.lastValidatedAt).toLocaleString() : 'Never validated'}</p>
            <p className="mt-1 text-xs font-medium">{app.lastValidationMessage || 'Run "Validate connection" to verify backend health.'}</p>
          </div>
          <div className="surface rounded-lg p-5">
            <p className="text-sm font-bold">FastAPI Middleware Snippet</p>
            <p className="mt-1 text-xs muted">Drop this middleware into your protected backend service.</p>
            <pre className="mt-3 overflow-x-auto rounded-md bg-[#0b1628] p-3 text-[11px] text-slate-200">{`from app.middleware.enforcement import NexyomEnforcementMiddleware

app.add_middleware(
    NexyomEnforcementMiddleware,
    rbac_api_url="http://localhost:8000",
    app_id="${app.id}",
    fail_closed=True,
)`}</pre>
          </div>
        </div>
      </div>

      <ApplicationCredentialsPanel />
    </>
  )
}
