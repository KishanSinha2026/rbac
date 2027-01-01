import React, { useEffect, useState } from 'react'
import ReactDOM from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ShieldCheck } from 'lucide-react'
import { App } from './app/App'
import { auth, type DiscoveredAuthProvider } from './lib/auth'
import './index.css'

const queryClient = new QueryClient({ defaultOptions: { queries: { staleTime: 30_000, retry: 1 } } })

function LoginScreen({ initialError }: { initialError: string }) {
  const [providers, setProviders] = useState<DiscoveredAuthProvider[]>([])
  const [bootstrapRequired, setBootstrapRequired] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(initialError)

  useEffect(() => {
    auth.discoverProviders()
      .then(res => {
        setProviders(res.providers || [])
        setBootstrapRequired(Boolean(res.bootstrapRequired))
      })
      .catch(err => setError(err instanceof Error ? err.message : 'Unable to discover authentication providers'))
      .finally(() => setLoading(false))
  }, [])

  const inviteToken = new URLSearchParams(location.search).get('invite')
  if (inviteToken) {
    sessionStorage.setItem('nexyom-pending-invite', inviteToken)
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

        <p className="mt-5 text-sm text-slate-600 dark:text-slate-300">
          {inviteToken
            ? 'You have been invited to join Nexyom Access. Authenticate with your enterprise identity provider to accept your invitation.'
            : bootstrapRequired
              ? 'Initial setup detected. Sign in with an authorized administrator identity (trusted issuer and group, or one-time bootstrap credential).'
              : 'Sign in with your organization’s configured identity provider.'}
        </p>

        {error && (
          <p role="alert" className="mt-4 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:border-red-900 dark:bg-red-950/40 dark:text-red-300">
            {error}
          </p>
        )}

        <div className="mt-6 space-y-2.5">
          {loading ? (
            <p className="text-center text-xs text-slate-400">Discovering enabled sign-in providers…</p>
          ) : providers.length === 0 ? (
            <p className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-800">
              No authentication providers are currently enabled. Configure an OIDC provider or Keycloak broker in backend settings.
            </p>
          ) : (
            providers.map(provider => (
              <button
                key={provider.id}
                type="button"
                className={`flex h-10 w-full items-center justify-center gap-2 rounded-lg px-4 text-sm font-semibold transition ${
                  provider.isDefault
                    ? 'bg-[#2563EB] text-white hover:bg-blue-700'
                    : 'border border-slate-200 bg-white text-slate-800 hover:bg-slate-50 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100'
                }`}
                onClick={() => auth.login(true, provider)}
              >
                Continue with {provider.name}
                {provider.protocol === 'SAML' && <span className="text-[10px] opacity-80">(SAML 2.0)</span>}
              </button>
            ))
          )}
        </div>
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
