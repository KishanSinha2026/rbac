import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, Copy, KeyRound, Lock, RefreshCw, Save, ShieldCheck, Trash2, XCircle, Zap } from 'lucide-react'
import { api } from '../../lib/api'
import type { ApplicationCredentials } from '../../lib/types'
import { Badge, Button, Dialog, Field } from '../../components/ui'
import { useUI } from '../../app/store'

export function ApplicationCredentialsPanel() {
  const { appId, showToast } = useUI()
  const activeAppId = appId && appId !== 'global' && appId !== 'primary' ? appId : ''
  const qc = useQueryClient()
  const credsQ = useQuery({ queryKey: ['application-credentials', activeAppId], queryFn: api.getApplicationCredentials, enabled: Boolean(activeAppId) })

  const [authMethod, setAuthMethod] = useState<ApplicationCredentials['authMethod']>('None')
  const [headerName, setHeaderName] = useState('X-API-Key')
  const [secretKey, setSecretKey] = useState('')
  const [bearerToken, setBearerToken] = useState('')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [tokenUrl, setTokenUrl] = useState('')
  const [clientId, setClientId] = useState('')
  const [clientSecret, setClientSecret] = useState('')
  const [scopes, setScopes] = useState('')

  const [vaultUrl, setVaultUrl] = useState('')
  const [vaultMount, setVaultMount] = useState('secret')
  const [vaultSecretPath, setVaultSecretPath] = useState('')
  const [vaultNamespace, setVaultNamespace] = useState('')
  const [vaultAuthMethod, setVaultAuthMethod] = useState<'Token'|'AppRole'>('Token')
  const [vaultVerifyTls, setVaultVerifyTls] = useState(true)
  const [vaultToken, setVaultToken] = useState('')
  const [vaultRoleId, setVaultRoleId] = useState('')
  const [vaultSecretId, setVaultSecretId] = useState('')
  const [vaultSecretKeyField, setVaultSecretKeyField] = useState('api_key')
  const [vaultHeaderName, setVaultHeaderName] = useState('X-API-Key')
  const [vaultTest, setVaultTest] = useState<{ success: boolean; message: string; availableKeys?: string[] } | null>(null)
  const [revealedKey, setRevealedKey] = useState<string | null>(null)

  useEffect(() => {
    if (credsQ.data) {
      const c = credsQ.data
      setAuthMethod(c.authMethod || 'None')
      setHeaderName(c.headerName || 'X-API-Key')
      setUsername(c.username || '')
      setTokenUrl(c.tokenUrl || '')
      setClientId(c.clientId || '')
      setScopes(c.scopes || '')
      setVaultUrl(c.vaultUrl || '')
      setVaultMount(c.vaultMount || 'secret')
      setVaultSecretPath(c.vaultSecretPath || '')
      setVaultNamespace(c.vaultNamespace || '')
      setVaultAuthMethod(c.vaultAuthMethod || 'Token')
      setVaultVerifyTls(c.vaultVerifyTls)
      setVaultRoleId(c.vaultRoleId || '')
      setVaultSecretKeyField(c.vaultSecretKeyField || 'api_key')
      setVaultHeaderName(c.vaultHeaderName || 'X-API-Key')
    }
  }, [credsQ.data])

  const save = useMutation({
    mutationFn: () => api.saveApplicationCredentials({
      authMethod,
      headerName,
      secretKey,
      bearerToken,
      username,
      password,
      tokenUrl,
      clientId,
      clientSecret,
      scopes,
      vaultEnabled: authMethod === 'Vault',
      vaultUrl,
      vaultMount,
      vaultSecretPath,
      vaultNamespace,
      vaultAuthMethod,
      vaultVerifyTls,
      vaultToken,
      vaultRoleId,
      vaultSecretId,
      vaultSecretKeyField,
      vaultHeaderName,
    }),
    onSuccess: () => {
      setSecretKey(''); setBearerToken(''); setPassword(''); setClientSecret(''); setVaultToken(''); setVaultSecretId('')
      qc.invalidateQueries({ queryKey: ['application-credentials'] })
      qc.invalidateQueries({ queryKey: ['primary-application'] })
      showToast('Credentials & Vault settings saved (encrypted at rest)')
    },
    onError: (err: Error) => showToast(err.message),
  })

  const testVault = useMutation({
    mutationFn: api.testApplicationVault,
    onSuccess: res => { setVaultTest(res); showToast(res.success ? 'Vault connection verified' : res.message) },
    onError: (err: Error) => showToast(err.message),
  })

  const rotateKey = useMutation({
    mutationFn: api.rotateApplicationAccessKey,
    onSuccess: res => {
      setRevealedKey(res.accessKey)
      qc.invalidateQueries({ queryKey: ['application-credentials'] })
      showToast('New application access key generated')
    },
    onError: (err: Error) => showToast(err.message),
  })

  const revokeKey = useMutation({
    mutationFn: api.revokeApplicationAccessKey,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['application-credentials'] })
      showToast('Application access key revoked')
    },
    onError: (err: Error) => showToast(err.message),
  })

  const saved = credsQ.data

  return (
    <div className="mt-5 grid gap-5 xl:grid-cols-[1.4fr_1fr]">
      <section className="surface space-y-5 rounded-lg p-6">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="flex items-center gap-2 text-sm font-bold"><Lock size={16} className="text-blue-600" />Application Credentials &amp; Vault Access</h2>
            <p className="mt-1 text-xs muted">Backend-to-backend credentials used when Nexyom connects to your application or Vault. User sign-in is configured in the Authentication tab.</p>
          </div>
          <Badge tone={authMethod === 'None' ? 'neutral' : 'success'}>{authMethod}</Badge>
        </div>

        <Field label="Authentication / Credential Method">
          <select className="field" value={authMethod} onChange={e => setAuthMethod(e.target.value as ApplicationCredentials['authMethod'])}>
            <option value="None">None (unauthenticated health check)</option>
            <option value="API Key">API Key / Secret Key</option>
            <option value="Bearer Token">Bearer Token / Service Token</option>
            <option value="Basic Auth">Basic Auth (Username &amp; Password)</option>
            <option value="Client Credentials">OAuth2 Client Credentials</option>
            <option value="Vault">HashiCorp Vault (KV v2)</option>
          </select>
        </Field>

        {authMethod === 'API Key' && (
          <div className="grid gap-4 rounded-md border border-slate-200 p-4 sm:grid-cols-2 dark:border-slate-700">
            <Field label="Header Name"><input className="field font-mono text-xs" value={headerName} onChange={e => setHeaderName(e.target.value)} placeholder="X-API-Key" /></Field>
            <Field label="Secret Key (encrypted)" hint={saved?.hasSecretKey ? 'Saved — leave blank to keep' : 'Encrypted with Fernet at rest'}>
              <input type="password" autoComplete="new-password" className="field" value={secretKey} onChange={e => setSecretKey(e.target.value)} placeholder={saved?.hasSecretKey ? '••••••••' : 'Enter secret key'} />
            </Field>
          </div>
        )}

        {authMethod === 'Bearer Token' && (
          <div className="rounded-md border border-slate-200 p-4 dark:border-slate-700">
            <Field label="Service Bearer Token (encrypted)" hint={saved?.hasBearerToken ? 'Saved — leave blank to keep' : 'Sent as Authorization: Bearer <token>'}>
              <input type="password" autoComplete="new-password" className="field" value={bearerToken} onChange={e => setBearerToken(e.target.value)} placeholder={saved?.hasBearerToken ? '••••••••' : 'Paste bearer token'} />
            </Field>
          </div>
        )}

        {authMethod === 'Basic Auth' && (
          <div className="grid gap-4 rounded-md border border-slate-200 p-4 sm:grid-cols-2 dark:border-slate-700">
            <Field label="Username"><input className="field" value={username} onChange={e => setUsername(e.target.value)} /></Field>
            <Field label="Password (encrypted)" hint={saved?.hasPassword ? 'Saved — leave blank to keep' : undefined}>
              <input type="password" autoComplete="new-password" className="field" value={password} onChange={e => setPassword(e.target.value)} placeholder={saved?.hasPassword ? '••••••••' : 'Enter password'} />
            </Field>
          </div>
        )}

        {authMethod === 'Client Credentials' && (
          <div className="grid gap-4 rounded-md border border-slate-200 p-4 sm:grid-cols-2 dark:border-slate-700">
            <div className="sm:col-span-2"><Field label="OAuth2 Token URL"><input className="field" value={tokenUrl} onChange={e => setTokenUrl(e.target.value)} placeholder="http://host.docker.internal:8080/realms/nexyom/protocol/openid-connect/token" /></Field></div>
            <Field label="Client ID"><input className="field" value={clientId} onChange={e => setClientId(e.target.value)} /></Field>
            <Field label="Client Secret (encrypted)" hint={saved?.hasClientSecret ? 'Saved — leave blank to keep' : undefined}>
              <input type="password" autoComplete="new-password" className="field" value={clientSecret} onChange={e => setClientSecret(e.target.value)} placeholder={saved?.hasClientSecret ? '••••••••' : 'Enter client secret'} />
            </Field>
            <div className="sm:col-span-2"><Field label="Scopes (optional)"><input className="field" value={scopes} onChange={e => setScopes(e.target.value)} placeholder="openid profile" /></Field></div>
          </div>
        )}

        {authMethod === 'Vault' && (
          <div className="space-y-4 rounded-md border border-blue-200 bg-blue-50/30 p-4 dark:border-blue-500/20 dark:bg-blue-500/5">
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="sm:col-span-2"><Field label="Vault Server URL"><input className="field" value={vaultUrl} onChange={e => setVaultUrl(e.target.value)} placeholder="http://host.docker.internal:8200" /></Field></div>
              <Field label="KV Mount"><input className="field font-mono text-xs" value={vaultMount} onChange={e => setVaultMount(e.target.value)} placeholder="secret" /></Field>
              <Field label="Secret Path"><input className="field font-mono text-xs" value={vaultSecretPath} onChange={e => setVaultSecretPath(e.target.value)} placeholder="apps/nexyom-backend" /></Field>
              <Field label="Namespace (Enterprise, optional)"><input className="field" value={vaultNamespace} onChange={e => setVaultNamespace(e.target.value)} /></Field>
              <Field label="Vault Auth Method">
                <select className="field" value={vaultAuthMethod} onChange={e => setVaultAuthMethod(e.target.value as 'Token'|'AppRole')}>
                  <option value="Token">Token</option><option value="AppRole">AppRole</option>
                </select>
              </Field>
              {vaultAuthMethod === 'Token' ? (
                <div className="sm:col-span-2"><Field label="Vault Token (encrypted)" hint={saved?.hasVaultToken ? 'Saved — leave blank to keep' : undefined}>
                  <input type="password" autoComplete="new-password" className="field" value={vaultToken} onChange={e => setVaultToken(e.target.value)} placeholder={saved?.hasVaultToken ? '••••••••' : 'hvs.xxxxx'} />
                </Field></div>
              ) : (
                <>
                  <Field label="AppRole Role ID"><input className="field font-mono text-xs" value={vaultRoleId} onChange={e => setVaultRoleId(e.target.value)} /></Field>
                  <Field label="AppRole Secret ID (encrypted)" hint={saved?.hasVaultSecretId ? 'Saved — leave blank to keep' : undefined}>
                    <input type="password" autoComplete="new-password" className="field" value={vaultSecretId} onChange={e => setVaultSecretId(e.target.value)} placeholder={saved?.hasVaultSecretId ? '••••••••' : 'Enter Secret ID'} />
                  </Field>
                </>
              )}
              <Field label="Secret Key Field in Vault"><input className="field font-mono text-xs" value={vaultSecretKeyField} onChange={e => setVaultSecretKeyField(e.target.value)} placeholder="api_key" /></Field>
              <Field label="Target HTTP Header"><input className="field font-mono text-xs" value={vaultHeaderName} onChange={e => setVaultHeaderName(e.target.value)} placeholder="X-API-Key" /></Field>
            </div>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" className="accent-blue-600" checked={vaultVerifyTls} onChange={e => setVaultVerifyTls(e.target.checked)} />Verify TLS certificates</label>
            {vaultTest && (
              <div className={`flex items-center gap-2 rounded-md px-3 py-2 text-xs ${vaultTest.success ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-300' : 'bg-red-50 text-red-700 dark:bg-red-500/10 dark:text-red-300'}`}>
                {vaultTest.success ? <CheckCircle2 size={14} /> : <XCircle size={14} />}
                <span>{vaultTest.message}{vaultTest.availableKeys?.length ? ` · Keys: ${vaultTest.availableKeys.join(', ')}` : ''}</span>
              </div>
            )}
            <Button size="sm" onClick={() => testVault.mutate()} disabled={testVault.isPending}><Zap size={13} />{testVault.isPending ? 'Testing Vault...' : 'Test Vault Connection (save first)'}</Button>
          </div>
        )}

        <div className="flex justify-end border-t border-slate-100 pt-4 dark:border-slate-700">
          <Button variant="primary" onClick={() => save.mutate()} disabled={save.isPending}><Save size={15} />{save.isPending ? 'Saving...' : 'Save credentials'}</Button>
        </div>
      </section>

      <section className="surface space-y-4 rounded-lg p-6">
        <div className="flex items-center gap-2 text-sm font-bold"><KeyRound size={16} className="text-blue-600" />Application Access Secret Key</div>
        <p className="text-xs muted">Issue a unique application service secret. Only its SHA-256 hash is stored and the plaintext is displayed once. RBAC decision calls still require a verified Keycloak bearer token; this key is not a user password or JWT substitute.</p>
        <div className="rounded-md border border-slate-200 p-4 text-xs dark:border-slate-700">
          {saved?.hasAccessKey ? (
            <div className="space-y-1">
              <div className="flex items-center gap-2"><ShieldCheck size={14} className="text-emerald-600" /><span className="font-semibold">Active Key</span></div>
              <code className="block font-mono">{saved.accessKeyPrefix}••••••••••••••••••••</code>
              {saved.accessKeyCreatedAt && <p className="muted">Created: {new Date(saved.accessKeyCreatedAt).toLocaleString()}</p>}
            </div>
          ) : (
            <p className="muted">No application access key generated yet.</p>
          )}
        </div>
        <div className="flex flex-wrap gap-2">
          <Button variant="primary" size="sm" onClick={() => rotateKey.mutate()} disabled={rotateKey.isPending}>
            <RefreshCw size={13} className={rotateKey.isPending ? 'animate-spin' : ''} />{saved?.hasAccessKey ? 'Rotate Secret Key' : 'Generate Secret Key'}
          </Button>
          {saved?.hasAccessKey && (
            <Button variant="danger" size="sm" onClick={() => revokeKey.mutate()} disabled={revokeKey.isPending}><Trash2 size={13} />Revoke Key</Button>
          )}
        </div>
      </section>

      <Dialog open={!!revealedKey} onOpenChange={() => setRevealedKey(null)} title="Copy Application Secret Key" description="Store this key securely (e.g. in HashiCorp Vault or your app's .env). It will NOT be shown again.">
        <div className="space-y-4">
          <code className="block select-all break-all rounded-md bg-[#0b1628] p-3 font-mono text-xs text-cyan-300">{revealedKey}</code>
          <div className="flex justify-end gap-2">
            <Button onClick={() => { if (revealedKey) { navigator.clipboard.writeText(revealedKey); showToast('Secret key copied') } }}><Copy size={14} />Copy</Button>
            <Button variant="primary" onClick={() => setRevealedKey(null)}>Done</Button>
          </div>
        </div>
      </Dialog>
    </div>
  )
}
