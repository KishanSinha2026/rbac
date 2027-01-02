import { useEffect, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, Plug, Save, ShieldCheck, XCircle } from 'lucide-react'
import { api } from '../../lib/api'
import { Badge, Button, ErrorState, Field, Loading, PageHeading } from '../../components/ui'
import { HelpTip } from '../../components/HelpTip'
import { useUI } from '../../app/store'
import { ApplicationCredentialsPanel } from './ApplicationCredentialsPanel'
import { AuthenticationPanel, AuthorizationPanel, IntegrationKitPanel, IntegrationValidationPanel } from './ApplicationIntegrationPanels'

type Tab = 'general'|'authentication'|'authorization'|'credentials'|'kit'|'validation'

export function ApplicationPage() {
  const { appId, showToast } = useUI()
  const qc = useQueryClient()
  const activeAppId = appId && appId !== 'global' && appId !== 'primary' ? appId : ''
  const [tab, setTab] = useState<Tab>('general')
  const query = useQuery({ queryKey: ['primary-application', activeAppId], queryFn: api.getApplication, enabled: Boolean(activeAppId) })
  const authQ = useQuery({ queryKey: ['application-authentication', activeAppId], queryFn: api.getApplicationAuthentication, enabled: Boolean(activeAppId) })
  const authorizationQ = useQuery({ queryKey: ['application-authorization', activeAppId], queryFn: api.getApplicationAuthorization, enabled: Boolean(activeAppId) })
  const validationQ = useQuery({ queryKey: ['application-validation', activeAppId], queryFn: api.getIntegrationValidation, enabled: Boolean(activeAppId) })

  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [type, setType] = useState('Internal')
  const [status, setStatus] = useState<'Active'|'Draft'|'Paused'>('Active')
  const [url, setUrl] = useState('')
  const [clientId, setClientId] = useState('')
  const [environment, setEnvironment] = useState<'Development'|'Staging'|'Production'>('Development')
  const [backendBaseUrl, setBackendBaseUrl] = useState('')
  const [backendFramework, setBackendFramework] = useState('FastAPI')
  const [integrationMethod, setIntegrationMethod] = useState<'Middleware'|'Gateway'>('Middleware')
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

  if (!activeAppId) return <ErrorState message="Select or register an application workspace before configuring application settings." retry={() => query.refetch()} />
  if (query.isLoading) return <Loading />
  if (query.isError || !query.data) return <ErrorState message={query.error?.message || 'Application data could not be loaded.'} retry={() => query.refetch()} />
  const app = query.data
  const workflow: { label: string; tab: Tab; complete: boolean; helpTitle: string; helpText: string; helpSteps: string[]; helpExample: string; helpTip?: string }[] = [
    {
      label: 'App connection',
      tab: 'general',
      complete: Boolean(app.config.backendBaseUrl) && validationQ.data?.checks.find(check => check.id === 'backend')?.status === 'Passed',
      helpTitle: 'Step 1 · App connection',
      helpText: 'Register your protected backend URL and verify Nexyom can reach its health check.',
      helpSteps: ['Enter Backend Base URL (HTTPS in production).', 'Set Health Check Path (e.g. /health/live).', 'Click Save configuration, then Validate connection.'],
      helpExample: 'Name: provAI\nEnvironment: Staging\nBackend URL: https://api.provai.example\nHealth Path: /health/live',
      helpTip: 'A passing health check only proves reachability; complete Validation before activating Enforced mode.',
    },
    {
      label: 'Authentication',
      tab: 'authentication',
      complete: Boolean(authQ.data?.configured),
      helpTitle: 'Step 2 · Authentication',
      helpText: 'Bind this application to an active identity provider and OIDC client settings.',
      helpSteps: ['Select an active provider configured under Identity connections.', 'Enter Client ID, Issuer, Audience, JWKS URL, and Redirect URI.', 'Enable PKCE for public web/mobile clients.'],
      helpExample: 'Provider: Company Entra ID\nIssuer: https://login.microsoftonline.com/<tid>/v2.0\nClient ID: 12345678-abcd-...\nRedirect URI: https://app.example.com/callback',
      helpTip: 'Mobile apps in Production should use HTTPS Universal/App Links.',
    },
    {
      label: 'Credentials & kit',
      tab: 'credentials',
      complete: Boolean(app.credentials && (app.credentials.hasAccessKey || app.credentials.authMethod !== 'None')) && validationQ.data?.checks.find(check => check.id === 'kit')?.status === 'Passed',
      helpTitle: 'Step 3 · Credentials & kit',
      helpText: 'Create service credentials for your backend and download the integration kit.',
      helpSteps: ['Generate an access key under Credentials (stored hashed).', 'Open Integration Kit and download the files for your framework.', 'Place the key in your backend env variables.'],
      helpExample: 'NEXYOM_RBAC_URL=https://rbac.company.com\nNEXYOM_APP_ID=<your-app-id>\nNEXYOM_ACCESS_KEY=nx_app_xxxxxxxx',
      helpTip: 'Never embed nx_app_ keys in browser or mobile client code.',
    },
    {
      label: 'Authorization',
      tab: 'authorization',
      complete: Boolean(authorizationQ.data?.configured),
      helpTitle: 'Step 4 · Authorization',
      helpText: 'Tell Nexyom how your backend calls the decision API or API gateway.',
      helpSteps: ['Set your RBAC API URL and method (Middleware or Gateway).', 'Add a trusted resource resolver URL if using scoped resources.', 'Save configuration before running validation.'],
      helpExample: 'Method: Middleware\nRBAC API URL: http://rbac-api:8000\nResolver URL: https://api.provai.example/internal/resolve-scope',
      helpTip: 'Never trust client-supplied X-RBAC-Scope headers.',
    },
    {
      label: 'Validate & activate',
      tab: 'validation',
      complete: Boolean(validationQ.data?.ready) && app.enforcementMode === 'Enforced',
      helpTitle: 'Step 5 · Validate & activate',
      helpText: 'Verify allow, deny, cross-scope, and revocation checks before switching to Enforced.',
      helpSteps: ['Run each check on the Validation tab.', 'Start in Shadow mode to observe decisions without blocking traffic.', 'Switch to Enforced once all required checks pass.'],
      helpExample: 'Disabled → Shadow (log only) → Enforced (block unauthorized)',
      helpTip: 'Enforced mode fails closed if the resolver or DB is unreachable.',
    },
  ]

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
        action={tab === 'general' ?
          <div className="flex items-center gap-2">
            <HelpTip title="Application setup" text="Save your backend URL and health endpoint first, then run Validate connection to confirm reachability." steps={['Fill Application Name, Environment, Backend Base URL, and Framework.', 'Click Save configuration.', 'Click Validate connection to test reachability.']} />
            <Button onClick={() => validate.mutate()} disabled={validate.isPending}><Plug size={15} />{validate.isPending ? 'Validating...' : 'Validate connection'}</Button>
            <Button variant="primary" onClick={handleSubmit} disabled={save.isPending}><Save size={15} />{save.isPending ? 'Saving...' : 'Save configuration'}</Button>
          </div> : undefined
        }
      />

      <div className="mb-5 flex flex-wrap gap-2 border-b border-slate-200 dark:border-slate-700">
        {([['general', 'General'], ['authentication', 'Authentication'], ['authorization', 'Authorization'], ['credentials', 'Credentials'], ['kit', 'Integration Kit'], ['validation', 'Validation']] as [Tab, string][]).map(([id, label]) => <button key={id} onClick={() => setTab(id)} className={`border-b-2 px-4 py-2.5 text-xs font-semibold ${tab === id ? 'border-blue-600 text-blue-600' : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'}`}>{label}</button>)}
      </div>

      <div className="surface mb-5 rounded-lg p-4">
        <p className="mb-3 flex items-center gap-2 text-xs font-bold">
          Integration workflow · 5 steps
          <HelpTip align="left" title="How onboarding works" text="Complete these 5 steps in order to connect, verify, and enforce RBAC for this application." steps={['App connection (backend health)', 'Authentication (IdP & OIDC client)', 'Credentials & integration kit', 'Authorization settings', 'Validate checks & activate enforcement']} />
        </p>
        <div className="grid gap-2 sm:grid-cols-5">{workflow.map((step, index) => <div key={step.label} role="button" tabIndex={0} onClick={() => setTab(step.tab)} onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') setTab(step.tab) }} className="cursor-pointer rounded-md border border-slate-200 p-2.5 text-left text-xs hover:border-blue-300 dark:border-slate-700">
          <div className="flex items-start justify-between gap-1">
            <span><span className="muted">{index + 1}.</span> {step.label}</span>
            <HelpTip align={index >= 3 ? 'right' : 'left'} title={step.helpTitle} text={step.helpText} steps={step.helpSteps} example={step.helpExample} tip={step.helpTip} />
          </div>
          <span className={`mt-1 block ${step.complete ? 'text-emerald-600' : 'muted'}`}>{step.complete ? 'Complete' : 'Pending'}</span>
        </div>)}</div>
      </div>

      {tab === 'general' && <>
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
          </div>
          <Field label="Backend Base URL" hint="Required. Production environments require HTTPS.">
            <input className="field" required placeholder="https://api.example.com" value={backendBaseUrl} onChange={e => setBackendBaseUrl(e.target.value)} />
          </Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Backend Framework"><input className="field" required value={backendFramework} onChange={e => setBackendFramework(e.target.value)} /></Field>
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
          <div className="surface rounded-lg p-5 text-xs muted">A successful health check proves backend reachability only. Use Validation for SSO, JWT, provisioning, and authorization evidence.</div>
        </div>
      </div>
      </>}
      {tab === 'authentication' && <AuthenticationPanel />}
      {tab === 'authorization' && <AuthorizationPanel app={app} />}
      {tab === 'credentials' && <ApplicationCredentialsPanel />}
      {tab === 'kit' && <IntegrationKitPanel />}
      {tab === 'validation' && <IntegrationValidationPanel />}
    </>
  )
}
