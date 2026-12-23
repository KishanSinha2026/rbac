import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Download, RefreshCw, Save } from 'lucide-react'
import { api } from '../../lib/api'
import type { ApplicationAuthentication, ApplicationAuthorization, PrimaryApplication } from '../../lib/types'
import { Badge, Button, ErrorState, Field, Loading } from '../../components/ui'
import { useUI } from '../../app/store'

export function AuthenticationPanel() {
  const { showToast } = useUI()
  const qc = useQueryClient()
  const configQ = useQuery({ queryKey: ['application-authentication'], queryFn: api.getApplicationAuthentication })
  const providersQ = useQuery({ queryKey: ['application-authentication-providers'], queryFn: api.authenticationProviders })
  const [config, setConfig] = useState<ApplicationAuthentication | null>(null)
  const [clientSecret, setClientSecret] = useState('')
  useEffect(() => { if (configQ.data) setConfig(configQ.data) }, [configQ.data])
  const save = useMutation({
    mutationFn: () => api.saveApplicationAuthentication({ ...config, clientSecret }),
    onSuccess: () => {
      setClientSecret('')
      qc.invalidateQueries({ queryKey: ['application-authentication'] })
      qc.invalidateQueries({ queryKey: ['application-validation'] })
      showToast('Application SSO configuration saved; deployment is still required')
    },
    onError: (error: Error) => showToast(error.message),
  })
  if (configQ.isError) return <ErrorState message={configQ.error.message} retry={() => configQ.refetch()} />
  if (providersQ.isError) return <ErrorState message={providersQ.error.message} retry={() => providersQ.refetch()} />
  if (configQ.isLoading || providersQ.isLoading || !config) return <Loading />
  const update = (key: keyof ApplicationAuthentication, value: string | boolean) => setConfig(current => current ? { ...current, [key]: value } : current)
  return <section className="surface space-y-5 rounded-lg p-6">
    <h2 className="text-sm font-bold">Application SSO authentication</h2>
    <p className="text-xs muted">Select an existing identity provider. AD and SAML users sign in through Keycloak federation; directory bind credentials are not duplicated here.</p>
    <div className="grid gap-4 sm:grid-cols-2">
      <Field label="Identity provider"><select className="field" value={config.providerId} onChange={e => {
        const provider = providersQ.data?.find(item => item.id === e.target.value)
        setConfig(current => current ? { ...current, providerId: e.target.value, issuerUrl: provider?.issuerUrl || current.issuerUrl,
          jwtIssuer: provider?.issuerUrl || current.jwtIssuer } : current)
      }}>{providersQ.data?.map(item => <option key={item.id} value={item.id}>{item.name} ({item.protocol})</option>)}</select></Field>
      <Field label="Issuer URL"><input className="field" value={config.issuerUrl} onChange={e => update('issuerUrl', e.target.value)} /></Field>
      <Field label="Realm"><input className="field" value={config.realm} onChange={e => update('realm', e.target.value)} /></Field>
      <Field label="Client ID"><input className="field" value={config.clientId} onChange={e => update('clientId', e.target.value)} /></Field>
      <Field label="Client type"><select className="field" value={config.clientType} onChange={e => update('clientType', e.target.value)}><option value="public">Public browser client</option><option value="confidential">Confidential server client</option></select></Field>
      {config.clientType === 'confidential' && <Field label="Client secret (encrypted)" hint={config.hasClientSecret ? 'Saved; leave blank to keep' : undefined}><input className="field" type="password" autoComplete="new-password" value={clientSecret} onChange={e => setClientSecret(e.target.value)} /></Field>}
      <Field label="Redirect / authentication callback URI"><input className="field" value={config.redirectUri} onChange={e => update('redirectUri', e.target.value)} /></Field>
      <Field label="Post-logout URI"><input className="field" value={config.postLogoutUri} onChange={e => update('postLogoutUri', e.target.value)} /></Field>
      <Field label="Expected JWT issuer"><input className="field" value={config.jwtIssuer} onChange={e => update('jwtIssuer', e.target.value)} /></Field>
      <Field label="Expected JWT audience"><input className="field" value={config.jwtAudience} onChange={e => update('jwtAudience', e.target.value)} /></Field>
      <div className="sm:col-span-2"><Field label="JWKS URL"><input className="field" value={config.jwksUrl} onChange={e => update('jwksUrl', e.target.value)} /></Field></div>
    </div>
    <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={config.pkceEnabled} onChange={e => update('pkceEnabled', e.target.checked)} />Authorization Code Flow with PKCE (required for public clients)</label>
    <div className="flex justify-end"><Button variant="primary" onClick={() => save.mutate()} disabled={save.isPending}><Save size={14} />Save authentication</Button></div>
  </section>
}

export function AuthorizationPanel({ app }: { app: PrimaryApplication }) {
  const { showToast } = useUI()
  const qc = useQueryClient()
  const configQ = useQuery({ queryKey: ['application-authorization'], queryFn: api.getApplicationAuthorization })
  const enforcementQ = useQuery({ queryKey: ['enforcement'], queryFn: api.getEnforcement })
  const [config, setConfig] = useState<ApplicationAuthorization | null>(null)
  useEffect(() => { if (configQ.data) setConfig(configQ.data) }, [configQ.data])
  const save = useMutation({
    mutationFn: () => api.saveApplicationAuthorization(config as unknown as Record<string, unknown>),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['application-authorization'] }); qc.invalidateQueries({ queryKey: ['primary-application'] }); qc.invalidateQueries({ queryKey: ['application-validation'] }); showToast('Authorization configuration saved') },
    onError: (error: Error) => showToast(error.message),
  })
  const setMode = useMutation({
    mutationFn: (mode: 'Disabled'|'Shadow'|'Enforced') => api.setEnforcement(mode),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['enforcement'] }); qc.invalidateQueries({ queryKey: ['primary-application'] }); showToast('Enforcement mode updated') },
    onError: (error: Error) => showToast(error.message),
  })
  if (configQ.isError) return <ErrorState message={configQ.error.message} retry={() => configQ.refetch()} />
  if (configQ.isLoading || !config) return <Loading />
  const update = (key: keyof ApplicationAuthorization, value: string) => setConfig(current => current ? { ...current, [key]: value } : current)
  return <section className="surface space-y-5 rounded-lg p-6">
    <h2 className="text-sm font-bold">RBAC authorization</h2>
    <div className="grid gap-4 sm:grid-cols-2">
      <Field label="Application ID"><input className="field font-mono" readOnly value={app.id} /></Field>
      <Field label="Integration method"><select className="field" value={config.integrationMethod} onChange={e => update('integrationMethod', e.target.value)}><option>Middleware</option><option>SDK</option><option>Gateway</option></select></Field>
      <Field label="RBAC API URL reachable by connected backend" hint="Use service DNS on a shared Docker network or a reachable gateway URL, not container localhost"><input className="field" placeholder="https://rbac.example.com/api/v1" value={config.rbacApiUrl || ''} onChange={e => update('rbacApiUrl', e.target.value)} /></Field>
      <Field label="Decision endpoint"><input className="field font-mono" readOnly value={config.rbacApiUrl ? `${config.rbacApiUrl.replace(/\/$/, '')}/decisions` : ''} /></Field>
      <Field label="Trusted scope resolution"><select className="field" value={config.trustedScopeSource || 'server-context'} onChange={e => update('trustedScopeSource', e.target.value)}><option value="server-context">Connected backend context</option><option value="verified-token-claim">Verified JWT claim</option></select></Field>
      {config.trustedScopeSource === 'verified-token-claim' && <Field label="Scope claim name"><input className="field" value={config.scopeClaim || ''} onChange={e => update('scopeClaim', e.target.value)} /></Field>}
    </div>
    <p className="text-xs muted">Fail closed is mandatory. Resources, actions, roles, scopes and policies are managed in their existing modules.</p>
    <div className="flex justify-end"><Button variant="primary" onClick={() => save.mutate()} disabled={save.isPending}><Save size={14} />Save authorization</Button></div>
    <div className="border-t border-slate-200 pt-4 dark:border-slate-700">
      <div className="flex flex-wrap items-center gap-3"><strong className="text-xs">Enforcement</strong><Badge tone={app.enforcementMode === 'Enforced' ? 'success' : 'warning'}>{app.enforcementMode}</Badge>
        {(['Disabled', 'Shadow', 'Enforced'] as const).map(mode => <Button key={mode} size="sm" onClick={() => setMode.mutate(mode)} disabled={setMode.isPending || app.enforcementMode === mode || (mode === 'Enforced' && !enforcementQ.data?.readiness.ready)}>{mode}</Button>)}</div>
      {!enforcementQ.data?.readiness.ready && <p className="mt-2 text-xs muted">Enforced activation stays blocked until all mandatory validation checks pass. An already enforced app remains enforced during configuration changes.</p>}
    </div>
  </section>
}

export function IntegrationKitPanel() {
  const qc = useQueryClient()
  const [kit, setKit] = useState<Awaited<ReturnType<typeof api.generateIntegrationKit>> | null>(null)
  const generate = useMutation({ mutationFn: api.generateIntegrationKit,
    onSuccess: result => { setKit(result); qc.invalidateQueries({ queryKey: ['application-validation'] }) } })
  function download(name: string, content: string) {
    const url = URL.createObjectURL(new Blob([content], { type: 'text/plain' }))
    const link = document.createElement('a')
    link.href = url; link.download = name; link.click()
    URL.revokeObjectURL(url)
  }
  return <section className="surface space-y-4 rounded-lg p-6">
    <h2 className="text-sm font-bold">Application-specific integration kit</h2>
    <p className="text-xs muted">Generated from saved application, authentication and authorization settings. Files contain no stored secrets. Generating a kit does not deploy the connected application.</p>
    <Button onClick={() => generate.mutate()} disabled={generate.isPending}><RefreshCw size={14} />Generate kit</Button>
    {generate.isError && <p className="text-xs text-red-600">{generate.error.message}</p>}
    {kit && <><p className="text-xs muted">Framework: {kit.framework} · Deployment: {kit.deploymentState}</p>
      {kit.warnings.map(warning => <p key={warning} className="text-xs text-amber-700">{warning}</p>)}
      <div className="space-y-2">{Object.entries(kit.files).map(([name, content]) => <div key={name} className="flex items-center justify-between rounded-md border border-slate-200 p-3 text-xs dark:border-slate-700"><code>{name}</code><Button size="sm" onClick={() => download(name, content)}><Download size={13} />Download</Button></div>)}</div>
    </>}
  </section>
}

export function IntegrationValidationPanel() {
  const { showToast } = useUI()
  const qc = useQueryClient()
  const query = useQuery({ queryKey: ['application-validation'], queryFn: api.getIntegrationValidation })
  const [probeKind, setProbeKind] = useState<'authorized'|'unauthorized'|'cross_scope'|'revocation'>('authorized')
  const [probeToken, setProbeToken] = useState('')
  const [probePath, setProbePath] = useState('')
  const [deniedPath, setDeniedPath] = useState('')
  const run = useMutation({
    mutationFn: api.runIntegrationValidation,
    onSuccess: result => { qc.invalidateQueries({ queryKey: ['application-validation'] }); qc.invalidateQueries({ queryKey: ['enforcement'] }); showToast(result.reason) },
    onError: (error: Error) => showToast(error.message),
  })
  const probe = useMutation({
    mutationFn: () => api.probeApplicationRuntime({ checkId: probeKind, bearerToken: probeToken, path: probePath, deniedPath }),
    onSuccess: result => { setProbeToken(''); qc.invalidateQueries({ queryKey: ['application-validation'] }); qc.invalidateQueries({ queryKey: ['enforcement'] }); showToast(result.reason) },
    onError: (error: Error) => { setProbeToken(''); showToast(error.message) },
  })
  if (query.isLoading) return <Loading />
  if (query.isError) return <ErrorState message={query.error.message} retry={() => query.refetch()} />
  const data = query.data!
  return <section className="surface space-y-4 rounded-lg p-6">
    <div className="flex items-center justify-between"><h2 className="text-sm font-bold">Independent integration validation</h2><Badge tone={data.ready ? 'success' : 'warning'}>{data.ready ? 'Ready for enforcement' : 'Runtime evidence incomplete'}</Badge></div>
    <p className="text-xs muted">Configuration saved: {data.configurationComplete ? 'Yes' : 'No'} · Connected app deployment verified: {data.deployed ? 'Yes' : 'No'}. Backend health never counts as SSO or authorization success.</p>
    <div className="space-y-2">{data.checks.map(check => <div key={check.id} className="rounded-md border border-slate-200 p-3 text-xs dark:border-slate-700">
      <div className="flex items-center justify-between gap-3"><strong>{check.label}</strong><Badge tone={check.status === 'Passed' ? 'success' : check.status === 'Failed' ? 'danger' : 'neutral'}>{check.status}</Badge></div>
      <p className="mt-1 muted">{check.reason}</p><p className="mt-1">Next: {check.correctiveAction}</p>
      <div className="mt-2 flex items-center justify-between"><span className="muted">{check.checkedAt ? new Date(check.checkedAt).toLocaleString() : 'Not tested'}</span>
        {(['backend', 'idp', 'oidc_metadata', 'oidc_client'].includes(check.id)) && <Button size="sm" onClick={() => run.mutate(check.id)} disabled={run.isPending}>Run check</Button>}</div>
    </div>)}</div>
    <div className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-700">
      <h3 className="text-xs font-bold">Probe a real connected-application endpoint</h3>
      <p className="text-xs muted">Use a short-lived application-user token. It is sent only for this test, not stored in validation evidence. A cross-scope test requires one permitted path and one forbidden path for the same user.</p>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Check"><select className="field" value={probeKind} onChange={e => setProbeKind(e.target.value as typeof probeKind)}><option value="authorized">Authorized request</option><option value="unauthorized">Unauthorized request</option><option value="cross_scope">Cross-scope restriction</option><option value="revocation">Revoked-user request</option></select></Field>
        <Field label="Protected path"><input className="field" placeholder="/api/projects" value={probePath} onChange={e => setProbePath(e.target.value)} /></Field>
        {probeKind === 'cross_scope' && <Field label="Forbidden scope path"><input className="field" placeholder="/api/other-scope/projects" value={deniedPath} onChange={e => setDeniedPath(e.target.value)} /></Field>}
        <Field label="Application-user bearer token"><input className="field" type="password" autoComplete="off" value={probeToken} onChange={e => setProbeToken(e.target.value)} /></Field>
      </div>
      <Button onClick={() => probe.mutate()} disabled={probe.isPending || !probeToken || !probePath}>Run runtime probe</Button>
    </div>
  </section>
}
