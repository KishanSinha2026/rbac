import React, { useEffect, useState } from 'react'
import ReactDOM from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ShieldCheck } from 'lucide-react'
import { App } from './app/App'
import { auth, type DiscoveredAuthProvider } from './lib/auth'
import './index.css'

const queryClient = new QueryClient({ defaultOptions: { queries: { staleTime: 30_000, retry: 1 } } })

type AuthTab = 'login' | 'signup'

function LoginScreen({ initialError }: { initialError: string }) {
  const initialInvite = new URLSearchParams(location.search).get('invite') || sessionStorage.getItem('nexyom-pending-invite') || ''
  const [tab, setTab] = useState<AuthTab>(initialInvite ? 'signup' : 'login')
  const [providers, setProviders] = useState<DiscoveredAuthProvider[]>([])
  const [selectedProviderId, setSelectedProviderId] = useState<string>('')
  const [bootstrapRequired, setBootstrapRequired] = useState(false)
  const [breakGlassConfigured, setBreakGlassConfigured] = useState(false)
  const [showBreakGlassLogin, setShowBreakGlassLogin] = useState(false)
  const [firstName, setFirstName] = useState('')
  const [lastName, setLastName] = useState('')
  const [bgEmail, setBgEmail] = useState('')
  const [bgPassword, setBgPassword] = useState('')
  const [bgSubmitting, setBgSubmitting] = useState(false)
  const [day0Mode, setDay0Mode] = useState<'admin' | 'idp'>('admin')
  const [inviteCode, setInviteCode] = useState(initialInvite)
  const [displayName, setDisplayName] = useState('')
  const [bootstrapCredential, setBootstrapCredential] = useState('')
  const [idpType, setIdpType] = useState('Microsoft Entra ID')
  const [idpName, setIdpName] = useState('')
  const [idpIssuer, setIdpIssuer] = useState('')
  const [idpClientId, setIdpClientId] = useState('')
  const [idpClientSecret, setIdpClientSecret] = useState('')
  const [idpAuthEp, setIdpAuthEp] = useState('')
  const [idpTokenEp, setIdpTokenEp] = useState('')
  const [idpJwksUri, setIdpJwksUri] = useState('')
  const [setupSubmitting, setSetupSubmitting] = useState(false)
  const [setupSuccess, setSetupSuccess] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(initialError)

  useEffect(() => {
    auth.discoverProviders()
      .then(res => {
        const list = res.providers || []
        setProviders(list)
        const preferred = list.find(p => p.isDefault) || list[0]
        if (preferred) setSelectedProviderId(preferred.id)
        setBootstrapRequired(Boolean(res.bootstrapRequired))
        setBreakGlassConfigured(Boolean(res.breakGlassConfigured))
        if (res.bootstrapRequired && list.length === 0) setTab('signup')
        if (res.breakGlassConfigured && list.length === 0) setShowBreakGlassLogin(true)
      })
      .catch(err => setError(err instanceof Error ? err.message : 'Unable to discover authentication providers'))
      .finally(() => setLoading(false))
  }, [])

  const urlInvite = new URLSearchParams(location.search).get('invite')
  if (urlInvite) {
    sessionStorage.setItem('nexyom-pending-invite', urlInvite)
  }

  const chosenProvider = providers.find(p => p.id === selectedProviderId) || providers.find(p => p.isDefault) || providers[0]

  function handleInviteSignup(event: React.FormEvent) {
    event.preventDefault()
    const clean = inviteCode.trim()
    if (clean.length < 16) {
      setError('Enter a valid invitation token (at least 16 characters).')
      return
    }
    if (!chosenProvider) {
      setError('No authentication provider is currently available.')
      return
    }
    setError('')
    sessionStorage.setItem('nexyom-pending-invite', clean)
    sessionStorage.removeItem('nexyom-pending-bootstrap')
    sessionStorage.removeItem('nexyom-pending-bootstrap-name')
    auth.login(true, chosenProvider)
  }

  function handleBootstrapSetup(event: React.FormEvent) {
    event.preventDefault()
    if (!chosenProvider) {
      setError('No authentication provider is currently available.')
      return
    }
    setError('')
    sessionStorage.setItem('nexyom-pending-bootstrap', bootstrapCredential.trim())
    sessionStorage.setItem('nexyom-pending-bootstrap-name', displayName.trim())
    sessionStorage.removeItem('nexyom-pending-invite')
    auth.login(true, chosenProvider)
  }

  async function handleBreakGlassSetup(event: React.FormEvent) {
    event.preventDefault()
    if (!bootstrapCredential.trim()) {
      setError('Enter the one-time bootstrap credential generated from your server CLI.')
      return
    }
    if (bgPassword.length < 12) {
      setError('Password must be at least 12 characters long.')
      return
    }
    setBgSubmitting(true)
    setError('')
    try {
      const apiBase = import.meta.env.VITE_API_BASE_URL || '/api/v1'
      const resp = await fetch(`${apiBase}/auth/break-glass/setup`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Nexyom-Bootstrap-Token': bootstrapCredential.trim(),
        },
        body: JSON.stringify({
          firstName: firstName.trim(),
          lastName: lastName.trim(),
          email: bgEmail.trim(),
          password: bgPassword,
        }),
      })
      if (!resp.ok) {
        const body = (await resp.json().catch(() => ({}))) as { detail?: string }
        throw new Error(body.detail || 'Unable to create initial administrator account')
      }
      const data = (await resp.json()) as { access_token: string; expires_in: number }
      auth.setLocalSession(data.access_token, data.expires_in)
      location.assign('/identity')
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : 'Unable to create initial administrator account')
    } finally {
      setBgSubmitting(false)
    }
  }

  async function handleBreakGlassLogin(event: React.FormEvent) {
    event.preventDefault()
    setBgSubmitting(true)
    setError('')
    try {
      const apiBase = import.meta.env.VITE_API_BASE_URL || '/api/v1'
      const resp = await fetch(`${apiBase}/auth/break-glass/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: bgEmail.trim(), password: bgPassword }),
      })
      if (!resp.ok) {
        const body = (await resp.json().catch(() => ({}))) as { detail?: string }
        throw new Error(body.detail || 'Invalid email or password')
      }
      const data = (await resp.json()) as { access_token: string; expires_in: number }
      auth.setLocalSession(data.access_token, data.expires_in)
      location.assign(providers.length === 0 ? '/identity' : '/')
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : 'Sign in failed')
    } finally {
      setBgSubmitting(false)
    }
  }

  async function handleDay0IdpSetup(event: React.FormEvent) {
    event.preventDefault()
    if (!bootstrapCredential.trim()) {
      setError('Enter the one-time bootstrap credential generated from your server CLI.')
      return
    }
    setSetupSubmitting(true)
    setError('')
    setSetupSuccess('')
    try {
      const apiBase = import.meta.env.VITE_API_BASE_URL || '/api/v1'
      const resp = await fetch(`${apiBase}/auth/setup/idp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Nexyom-Bootstrap-Token': bootstrapCredential.trim(),
        },
        body: JSON.stringify({
          name: idpName.trim(),
          type: idpType,
          protocol: 'OIDC',
          issuerUrl: idpIssuer.trim(),
          clientId: idpClientId.trim(),
          clientSecret: idpClientSecret.trim() || undefined,
          authorizationEndpoint: idpAuthEp.trim() || undefined,
          tokenEndpoint: idpTokenEp.trim() || undefined,
          jwksUri: idpJwksUri.trim() || undefined,
        }),
      })
      if (!resp.ok) {
        const body = (await resp.json().catch(() => ({}))) as { detail?: string }
        throw new Error(body.detail || 'Unable to save initial identity provider')
      }
      sessionStorage.setItem('nexyom-pending-bootstrap', bootstrapCredential.trim())
      sessionStorage.setItem('nexyom-pending-bootstrap-name', displayName.trim())
      auth.clearDiscoveryCache()
      const fresh = await auth.discoverProviders(true)
      const list = fresh.providers || []
      setProviders(list)
      const preferred = list.find(p => p.isDefault) || list[0]
      if (preferred) setSelectedProviderId(preferred.id)
      setBootstrapRequired(Boolean(fresh.bootstrapRequired))
      setSetupSuccess(`Connected ${idpName.trim()}. Sign in below to verify your identity and finish initial admin setup.`)
      setTab('login')
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : 'Unable to save initial identity provider')
    } finally {
      setSetupSubmitting(false)
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#f8fafc] p-6 dark:bg-[#0b1628]">
      <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-8 shadow-sm dark:border-slate-700 dark:bg-[#101d31]">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-blue-600 text-white">
            <ShieldCheck size={22} />
          </div>
          <div>
            <h1 className="text-xl font-extrabold tracking-tight text-[#10233F] dark:text-white">
              nexyom<span className="text-cyan-500">.</span> Access
            </h1>
            <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-slate-400">
              Enterprise Multi-App RBAC
            </p>
          </div>
        </div>

        <div role="tablist" aria-label="Authentication mode" className="mt-6 grid grid-cols-2 rounded-lg bg-slate-100 p-1 text-xs font-semibold dark:bg-slate-800">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'login'}
            onClick={() => { setTab('login'); setError('') }}
            className={`rounded-md py-2 transition ${tab === 'login' ? 'bg-white text-[#10233F] shadow-sm dark:bg-[#101d31] dark:text-white' : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'}`}
          >
            Sign in
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'signup'}
            onClick={() => { setTab('signup'); setError('') }}
            className={`rounded-md py-2 transition ${tab === 'signup' ? 'bg-white text-[#10233F] shadow-sm dark:bg-[#101d31] dark:text-white' : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'}`}
          >
            Sign up
          </button>
        </div>

        {error && (
          <p role="alert" className="mt-4 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:border-red-900 dark:bg-red-950/40 dark:text-red-300">
            {error}
          </p>
        )}

        {setupSuccess && (
          <p role="status" className="mt-4 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-300">
            {setupSuccess}
          </p>
        )}

        {loading ? (
          <p className="mt-6 text-center text-xs text-slate-400">Discovering enabled sign-in providers…</p>
        ) : providers.length === 0 && bootstrapRequired && tab === 'signup' ? (
          <div className="mt-5 space-y-3">
            <div className="grid grid-cols-2 gap-1.5 rounded-lg bg-slate-100 p-1 text-[11px] font-semibold dark:bg-slate-800">
              <button
                type="button"
                onClick={() => { setDay0Mode('admin'); setError('') }}
                className={`rounded-md py-1.5 transition ${day0Mode === 'admin' ? 'bg-white text-[#10233F] shadow-sm dark:bg-[#101d31] dark:text-white' : 'text-slate-500'}`}
              >
                Create admin account
              </button>
              <button
                type="button"
                onClick={() => { setDay0Mode('idp'); setError('') }}
                className={`rounded-md py-1.5 transition ${day0Mode === 'idp' ? 'bg-white text-[#10233F] shadow-sm dark:bg-[#101d31] dark:text-white' : 'text-slate-500'}`}
              >
                Connect IdP first
              </button>
            </div>

            {day0Mode === 'admin' ? (
              <form onSubmit={handleBreakGlassSetup} className="space-y-3">
                <p className="rounded-lg border border-blue-200 bg-blue-50 px-3 py-2 text-xs text-blue-800 dark:border-blue-900 dark:bg-blue-950/40 dark:text-blue-200">
                  <strong>First-time setup:</strong> create the single break-glass administrator account using your one-time bootstrap credential. You can configure your company IdP inside the console right after signing in.
                </p>
                <input
                  type="password"
                  required
                  autoComplete="new-password"
                  placeholder="One-time bootstrap credential (nx_boot_...)"
                  value={bootstrapCredential}
                  onChange={e => setBootstrapCredential(e.target.value)}
                  className="h-10 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-800 placeholder:text-slate-400 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                />
                <div className="grid grid-cols-2 gap-2.5">
                  <input
                    type="text"
                    required
                    placeholder="First name"
                    value={firstName}
                    onChange={e => setFirstName(e.target.value)}
                    className="h-10 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-800 placeholder:text-slate-400 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                  />
                  <input
                    type="text"
                    placeholder="Last name"
                    value={lastName}
                    onChange={e => setLastName(e.target.value)}
                    className="h-10 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-800 placeholder:text-slate-400 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                  />
                </div>
                <input
                  type="email"
                  required
                  autoComplete="email"
                  placeholder="Work email"
                  value={bgEmail}
                  onChange={e => setBgEmail(e.target.value)}
                  className="h-10 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-800 placeholder:text-slate-400 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                />
                <input
                  type="password"
                  required
                  minLength={12}
                  autoComplete="new-password"
                  placeholder="Strong password (min 12 characters)"
                  value={bgPassword}
                  onChange={e => setBgPassword(e.target.value)}
                  className="h-10 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-800 placeholder:text-slate-400 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                />
                <button
                  type="submit"
                  disabled={bgSubmitting}
                  className="flex h-10 w-full items-center justify-center rounded-lg bg-[#2563EB] px-4 text-sm font-semibold text-white transition hover:bg-blue-700 disabled:opacity-60"
                >
                  {bgSubmitting ? 'Creating account…' : 'Create admin & open console'}
                </button>
              </form>
            ) : (
              <form onSubmit={handleDay0IdpSetup} className="space-y-3">
                <p className="rounded-lg border border-blue-200 bg-blue-50 px-3 py-2 text-xs text-blue-800 dark:border-blue-900 dark:bg-blue-950/40 dark:text-blue-200">
                  <strong>Optional IdP-first setup:</strong> connect your enterprise identity provider now if you already have its details.
                </p>
                <input
                  type="password"
                  required
                  autoComplete="new-password"
                  placeholder="One-time bootstrap credential (nx_boot_...)"
                  value={bootstrapCredential}
                  onChange={e => setBootstrapCredential(e.target.value)}
                  className="h-10 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-800 placeholder:text-slate-400 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                />
                <select
                  value={idpType}
                  onChange={e => setIdpType(e.target.value)}
                  className="h-10 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-800 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                >
                  <option>Microsoft Entra ID</option>
                  <option>Okta</option>
                  <option>Google Workspace</option>
                  <option>Other OIDC</option>
                </select>
                <input
                  type="text"
                  required
                  placeholder="Provider display name (e.g. Company Entra ID)"
                  value={idpName}
                  onChange={e => setIdpName(e.target.value)}
                  className="h-10 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-800 placeholder:text-slate-400 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                />
                <input
                  type="url"
                  required
                  placeholder="Issuer URL (e.g. https://login.microsoftonline.com/<tenant>/v2.0)"
                  value={idpIssuer}
                  onChange={e => setIdpIssuer(e.target.value)}
                  className="h-10 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-800 placeholder:text-slate-400 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                />
                <input
                  type="text"
                  required
                  placeholder="OIDC Client ID"
                  value={idpClientId}
                  onChange={e => setIdpClientId(e.target.value)}
                  className="h-10 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-800 placeholder:text-slate-400 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                />
                <input
                  type="password"
                  autoComplete="new-password"
                  placeholder="Client secret (optional for public PKCE clients)"
                  value={idpClientSecret}
                  onChange={e => setIdpClientSecret(e.target.value)}
                  className="h-10 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-800 placeholder:text-slate-400 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                />
                {idpType === 'Other OIDC' && (
                  <div className="space-y-2 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
                    <input type="url" required placeholder="Authorization endpoint" value={idpAuthEp} onChange={e => setIdpAuthEp(e.target.value)} className="h-9 w-full rounded-md border border-slate-200 bg-white px-3 text-xs text-slate-800 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100" />
                    <input type="url" required placeholder="Token endpoint" value={idpTokenEp} onChange={e => setIdpTokenEp(e.target.value)} className="h-9 w-full rounded-md border border-slate-200 bg-white px-3 text-xs text-slate-800 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100" />
                    <input type="url" required placeholder="JWKS URI" value={idpJwksUri} onChange={e => setIdpJwksUri(e.target.value)} className="h-9 w-full rounded-md border border-slate-200 bg-white px-3 text-xs text-slate-800 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100" />
                  </div>
                )}
                <button type="submit" disabled={setupSubmitting} className="flex h-10 w-full items-center justify-center rounded-lg bg-[#2563EB] px-4 text-sm font-semibold text-white transition hover:bg-blue-700 disabled:opacity-60">
                  {setupSubmitting ? 'Saving provider…' : 'Configure IdP & continue to sign in'}
                </button>
              </form>
            )}
          </div>
        ) : tab === 'login' && (providers.length > 0 || breakGlassConfigured) ? (
          <div className="mt-5 space-y-4">
            {providers.length > 0 && (
              <div>
                <p className="text-sm text-slate-600 dark:text-slate-300">
                  Sign in with your organization’s configured identity provider.
                </p>
                <div className="mt-4 space-y-2.5">
                  {providers.map(provider => (
                    <button
                      key={provider.id}
                      type="button"
                      className={`flex h-10 w-full items-center justify-center gap-2 rounded-lg px-4 text-sm font-semibold transition ${
                        provider.isDefault
                          ? 'bg-[#2563EB] text-white hover:bg-blue-700'
                          : 'border border-slate-200 bg-white text-slate-800 hover:bg-slate-50 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100'
                      }`}
                      onClick={() => {
                        sessionStorage.removeItem('nexyom-pending-invite')
                        sessionStorage.removeItem('nexyom-pending-bootstrap')
                        sessionStorage.removeItem('nexyom-pending-bootstrap-name')
                        auth.login(true, provider)
                      }}
                    >
                      Continue with {provider.name}
                      {provider.protocol === 'SAML' && <span className="text-[10px] opacity-80">(SAML 2.0)</span>}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {breakGlassConfigured && (
              <div className={providers.length > 0 ? 'border-t border-slate-200 pt-4 dark:border-slate-700' : ''}>
                {providers.length > 0 && !showBreakGlassLogin ? (
                  <button
                    type="button"
                    onClick={() => setShowBreakGlassLogin(true)}
                    className="w-full text-center text-xs font-semibold text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
                  >
                    Break-glass administrator sign in
                  </button>
                ) : (
                  <form onSubmit={handleBreakGlassLogin} className="space-y-3">
                    <p className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                      Break-glass administrator sign in
                    </p>
                    <input
                      type="email"
                      required
                      autoComplete="email"
                      placeholder="Administrator email"
                      value={bgEmail}
                      onChange={e => setBgEmail(e.target.value)}
                      className="h-10 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-800 placeholder:text-slate-400 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                    />
                    <input
                      type="password"
                      required
                      autoComplete="current-password"
                      placeholder="Password"
                      value={bgPassword}
                      onChange={e => setBgPassword(e.target.value)}
                      className="h-10 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-800 placeholder:text-slate-400 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                    />
                    <button
                      type="submit"
                      disabled={bgSubmitting}
                      className="flex h-10 w-full items-center justify-center rounded-lg bg-[#2563EB] px-4 text-sm font-semibold text-white transition hover:bg-blue-700 disabled:opacity-60"
                    >
                      {bgSubmitting ? 'Signing in…' : 'Sign in as administrator'}
                    </button>
                  </form>
                )}
              </div>
            )}

            <p className="text-center text-xs text-slate-500 dark:text-slate-400">
              New to Nexyom Access?{' '}
              <button type="button" onClick={() => { setTab('signup'); setError('') }} className="font-semibold text-blue-600 hover:underline dark:text-cyan-400">
                Sign up with an invite
              </button>
            </p>
          </div>
        ) : providers.length === 0 ? (
          <div className="mt-5 space-y-3">
            <p className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-800">
              No identity providers are configured yet.
              {bootstrapRequired && (
                <> Switch to <strong>Sign up</strong> to create the initial break-glass administrator account and configure your IdP inside the console.</>
              )}
            </p>
            {bootstrapRequired && (
              <button
                type="button"
                onClick={() => { setTab('signup'); setError('') }}
                className="flex h-10 w-full items-center justify-center rounded-lg bg-[#2563EB] px-4 text-sm font-semibold text-white transition hover:bg-blue-700"
              >
                Start first-time admin setup
              </button>
            )}
          </div>
        ) : (
          <div className="mt-5 space-y-5">
            {providers.length > 1 && (
              <div>
                <label className="block text-xs font-semibold text-slate-700 dark:text-slate-200">Identity provider</label>
                <select
                  className="mt-1.5 h-10 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-800 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                  value={selectedProviderId}
                  onChange={e => setSelectedProviderId(e.target.value)}
                >
                  {providers.map(provider => (
                    <option key={provider.id} value={provider.id}>{provider.name}</option>
                  ))}
                </select>
              </div>
            )}

            <form onSubmit={handleInviteSignup} className="space-y-3">
              <div>
                <label htmlFor="invite-token-input" className="block text-xs font-semibold text-slate-700 dark:text-slate-200">
                  Invitation token
                </label>
                <input
                  id="invite-token-input"
                  type="text"
                  autoComplete="off"
                  placeholder="Paste your invitation token"
                  value={inviteCode}
                  onChange={e => setInviteCode(e.target.value)}
                  className="mt-1.5 h-10 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-800 placeholder:text-slate-400 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <button
                type="submit"
                className="flex h-10 w-full items-center justify-center rounded-lg bg-[#2563EB] px-4 text-sm font-semibold text-white transition hover:bg-blue-700"
              >
                Continue to accept invitation
              </button>
            </form>

            {bootstrapRequired && (
              <form onSubmit={handleBootstrapSetup} className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-700">
                <p className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                  Initial platform administrator setup
                </p>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  Authenticate with a trusted enterprise admin group, or provide the one-time bootstrap credential.
                </p>
                <input
                  type="text"
                  placeholder="Display name (optional)"
                  value={displayName}
                  onChange={e => setDisplayName(e.target.value)}
                  className="h-10 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-800 placeholder:text-slate-400 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                />
                <input
                  type="password"
                  autoComplete="new-password"
                  placeholder="Bootstrap credential (optional for group bootstrap)"
                  value={bootstrapCredential}
                  onChange={e => setBootstrapCredential(e.target.value)}
                  className="h-10 w-full rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-800 placeholder:text-slate-400 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                />
                <button
                  type="submit"
                  className="flex h-10 w-full items-center justify-center rounded-lg border border-slate-200 bg-white px-4 text-sm font-semibold text-slate-800 transition hover:bg-slate-50 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100"
                >
                  Verify identity &amp; set up admin
                </button>
              </form>
            )}

            <p className="text-center text-[11px] text-slate-500 dark:text-slate-400">
              Accounts are verified through your enterprise identity provider — Nexyom never collects separate external passwords.{' '}
              <button type="button" onClick={() => { setTab('login'); setError('') }} className="font-semibold text-blue-600 hover:underline dark:text-cyan-400">
                Back to sign in
              </button>
            </p>
          </div>
        )}

        <p className="mt-6 text-center text-[11px] text-slate-400">
          Authorization Code Flow with PKCE, state, and nonce verification.
        </p>
      </div>
    </div>
  )
}

async function start() {
  if (!auth.live) {
    const { worker } = await import('./mocks/browser')
    await worker.start({ onUnhandledRequest: 'bypass' })
  } else if ('serviceWorker' in navigator) {
    const registrations = await navigator.serviceWorker.getRegistrations()
    await Promise.all(
      registrations
        .filter(registration => registration.active?.scriptURL.endsWith('/mockServiceWorker.js'))
        .map(registration => registration.unregister()),
    )
    if (navigator.serviceWorker.controller?.scriptURL.endsWith('/mockServiceWorker.js')) {
      location.reload()
      return
    }
  }
  let error = ''
  try {
    await auth.initialize()
  } catch (exc) {
    error = exc instanceof Error ? exc.message : 'Sign-in failed'
  }
  ReactDOM.createRoot(document.getElementById('root')!).render(
    <React.StrictMode>
      <QueryClientProvider client={queryClient}>
        {auth.authenticated ? <App /> : <LoginScreen initialError={error} />}
      </QueryClientProvider>
    </React.StrictMode>,
  )
}
start()
