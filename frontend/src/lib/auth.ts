const live = import.meta.env.VITE_USE_MOCK_API === 'false'
const apiBase = live ? (import.meta.env.VITE_API_BASE_URL || '/api/v1') : '/api'

// Optional build-time fallback ONLY when runtime discovery is unreachable in legacy dev setups
const fallbackIssuer = (import.meta.env.VITE_KEYCLOAK_URL || 'http://localhost:8080').replace(/\/$/, '')
const fallbackRealm = import.meta.env.VITE_KEYCLOAK_REALM || 'nexyom'
const fallbackClientId = import.meta.env.VITE_KEYCLOAK_CLIENT_ID || 'nexyom-access-ui'
const fallbackAuthority = `${fallbackIssuer}/realms/${fallbackRealm}/protocol/openid-connect`

const redirectUri = () => `${location.origin}/`

export interface DiscoveredAuthProvider {
  id: string
  alias: string
  name: string
  type: string
  protocol: 'OIDC' | 'SAML'
  mode: 'broker' | 'direct'
  isDefault: boolean
  idpHint?: string
  issuerUrl: string
  clientId: string
  scopes: string
  authorizationEndpoint: string
  tokenEndpoint: string
  logoutEndpoint: string
  pkceRequired: boolean
  capabilities: {
    authentication: boolean
    directorySync: boolean
    provisioning: boolean
  }
}

export interface AuthDiscoveryResponse {
  deploymentMode: string
  bootstrapRequired: boolean
  breakGlassConfigured?: boolean
  providers: DiscoveredAuthProvider[]
}

function base64url(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '')
}
function randomString() {
  return base64url(crypto.getRandomValues(new Uint8Array(32)))
}

function parseJwtPayload(token: string): Record<string, unknown> | null {
  try {
    const part = token.split('.')[1]
    if (!part) return null
    const padded = part.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (part.length % 4)) % 4)
    return JSON.parse(atob(padded)) as Record<string, unknown>
  } catch {
    return null
  }
}

function fallbackProvider(): DiscoveredAuthProvider {
  return {
    id: 'local-keycloak',
    alias: 'local-keycloak',
    name: 'Keycloak SSO',
    type: 'Keycloak',
    protocol: 'OIDC',
    mode: 'broker',
    isDefault: true,
    issuerUrl: `${fallbackIssuer}/realms/${fallbackRealm}`,
    clientId: fallbackClientId,
    scopes: 'openid profile email',
    authorizationEndpoint: `${fallbackAuthority}/auth`,
    tokenEndpoint: `${fallbackAuthority}/token`,
    logoutEndpoint: `${fallbackAuthority}/logout`,
    pkceRequired: true,
    capabilities: { authentication: true, directorySync: false, provisioning: false },
  }
}

let cachedDiscovery: AuthDiscoveryResponse | null = null

export const auth = {
  live,
  get token() {
    const expiry = Number(sessionStorage.getItem('nexyom-token-expiry') || 0)
    if (expiry && Date.now() > expiry - 30_000) {
      sessionStorage.removeItem('nexyom-access-token')
      return null
    }
    return sessionStorage.getItem('nexyom-access-token')
  },
  get authenticated() {
    return !live || !!this.token
  },
  get claims(): Record<string, unknown> | null {
    const tok = this.token
    return tok ? parseJwtPayload(tok) : null
  },
  get activeProvider(): DiscoveredAuthProvider | null {
    try {
      const raw = sessionStorage.getItem('nexyom-auth-provider')
      return raw ? (JSON.parse(raw) as DiscoveredAuthProvider) : null
    } catch {
      return null
    }
  },
  clearDiscoveryCache() {
    cachedDiscovery = null
  },
  async discoverProviders(force = false): Promise<AuthDiscoveryResponse> {
    if (!live) {
      return { deploymentMode: 'local', bootstrapRequired: false, providers: [fallbackProvider()] }
    }
    if (!force && cachedDiscovery) return cachedDiscovery
    try {
      const resp = await fetch(`${apiBase}/auth/providers`)
      if (resp.ok) {
        const data = (await resp.json()) as AuthDiscoveryResponse
        cachedDiscovery = data
        return data
      }
    } catch {
      // Do not silently inject a Keycloak fallback in live mode.
    }
    return { deploymentMode: 'on-premises', bootstrapRequired: false, providers: [] }
  },
  async login(forcePrompt = true, provider?: DiscoveredAuthProvider) {
    let selected = provider || this.activeProvider
    if (!selected) {
      const disc = await this.discoverProviders()
      selected = disc.providers.find(p => p.isDefault) || disc.providers[0] || (!live ? fallbackProvider() : null)
    }
    if (!selected) {
      throw new Error('No authentication provider is currently enabled')
    }
    const verifier = randomString()
    const state = randomString()
    const nonce = randomString()
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))
    sessionStorage.setItem('nexyom-pkce-verifier', verifier)
    sessionStorage.setItem('nexyom-oidc-state', state)
    sessionStorage.setItem('nexyom-oidc-nonce', nonce)
    sessionStorage.setItem('nexyom-auth-provider', JSON.stringify(selected))

    const url = new URL(selected.authorizationEndpoint)
    const params: Record<string, string> = {
      client_id: selected.clientId,
      redirect_uri: redirectUri(),
      response_type: 'code',
      scope: selected.scopes || 'openid profile email',
      code_challenge: base64url(new Uint8Array(digest)),
      code_challenge_method: 'S256',
      state,
      nonce,
    }
    if (selected.idpHint) params.kc_idp_hint = selected.idpHint
    if (forcePrompt) params.prompt = 'login'
    url.search = new URLSearchParams(params).toString()
    location.assign(url.toString())
  },
  async initialize() {
    if (!live) return
    const url = new URL(location.href)
    const code = url.searchParams.get('code')
    const state = url.searchParams.get('state')
    if (!code) return
    if (state !== sessionStorage.getItem('nexyom-oidc-state')) {
      throw new Error('Invalid sign-in state parameter')
    }
    const verifier = sessionStorage.getItem('nexyom-pkce-verifier')
    const expectedNonce = sessionStorage.getItem('nexyom-oidc-nonce')
    if (!verifier) throw new Error('Missing PKCE sign-in verifier')

    const selected = this.activeProvider || fallbackProvider()
    const response = await fetch(selected.tokenEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: selected.clientId,
        redirect_uri: redirectUri(),
        code,
        code_verifier: verifier,
      }),
    })
    if (!response.ok) {
      throw new Error(`Unable to complete sign-in with ${selected.name}`)
    }
    const tokens = (await response.json()) as {
      access_token: string
      id_token?: string
      refresh_token?: string
      expires_in: number
    }
    if (tokens.id_token && expectedNonce) {
      const idClaims = parseJwtPayload(tokens.id_token)
      if (idClaims && idClaims.nonce && idClaims.nonce !== expectedNonce) {
        throw new Error('Invalid sign-in nonce claim')
      }
    }
    sessionStorage.setItem('nexyom-access-token', tokens.access_token)
    if (tokens.id_token) sessionStorage.setItem('nexyom-id-token', tokens.id_token)
    if (tokens.refresh_token) sessionStorage.setItem('nexyom-refresh-token', tokens.refresh_token)
    sessionStorage.setItem('nexyom-token-expiry', String(Date.now() + tokens.expires_in * 1000))
    sessionStorage.removeItem('nexyom-pkce-verifier')
    sessionStorage.removeItem('nexyom-oidc-state')
    sessionStorage.removeItem('nexyom-oidc-nonce')
    history.replaceState({}, '', url.pathname)

    const pendingInvite = sessionStorage.getItem('nexyom-pending-invite')
    if (pendingInvite) {
      sessionStorage.removeItem('nexyom-pending-invite')
      const inviteResp = await fetch(`${apiBase}/auth/invitations/accept`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tokens.access_token}`,
        },
        body: JSON.stringify({ token: pendingInvite }),
      })
      if (!inviteResp.ok) {
        sessionStorage.removeItem('nexyom-access-token')
        sessionStorage.removeItem('nexyom-id-token')
        sessionStorage.removeItem('nexyom-refresh-token')
        sessionStorage.removeItem('nexyom-token-expiry')
        const body = (await inviteResp.json().catch(() => ({}))) as { detail?: string }
        throw new Error(body.detail || 'Unable to accept invitation')
      }
    }

    const pendingBootstrap = sessionStorage.getItem('nexyom-pending-bootstrap')
    const pendingBootstrapName = sessionStorage.getItem('nexyom-pending-bootstrap-name') || ''
    if (pendingBootstrap !== null) {
      sessionStorage.removeItem('nexyom-pending-bootstrap')
      sessionStorage.removeItem('nexyom-pending-bootstrap-name')
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tokens.access_token}`,
      }
      if (pendingBootstrap) headers['X-Nexyom-Bootstrap-Token'] = pendingBootstrap
      const bootResp = await fetch(`${apiBase}/auth/bootstrap-admin`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ displayName: pendingBootstrapName }),
      })
      if (!bootResp.ok) {
        sessionStorage.removeItem('nexyom-access-token')
        sessionStorage.removeItem('nexyom-id-token')
        sessionStorage.removeItem('nexyom-refresh-token')
        sessionStorage.removeItem('nexyom-token-expiry')
        const body = (await bootResp.json().catch(() => ({}))) as { detail?: string }
        throw new Error(body.detail || 'Initial administrator setup was denied')
      }
    }
  },
  async refresh(): Promise<boolean> {
    if (!live) return true
    const refreshToken = sessionStorage.getItem('nexyom-refresh-token')
    const selected = this.activeProvider
    if (!refreshToken || !selected) return false
    try {
      const resp = await fetch(selected.tokenEndpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          client_id: selected.clientId,
          refresh_token: refreshToken,
        }),
      })
      if (!resp.ok) return false
      const tokens = (await resp.json()) as { access_token: string; id_token?: string; refresh_token?: string; expires_in: number }
      sessionStorage.setItem('nexyom-access-token', tokens.access_token)
      if (tokens.id_token) sessionStorage.setItem('nexyom-id-token', tokens.id_token)
      if (tokens.refresh_token) sessionStorage.setItem('nexyom-refresh-token', tokens.refresh_token)
      sessionStorage.setItem('nexyom-token-expiry', String(Date.now() + tokens.expires_in * 1000))
      return true
    } catch {
      return false
    }
  },
  setLocalSession(accessToken: string, expiresIn: number) {
    sessionStorage.setItem('nexyom-access-token', accessToken)
    sessionStorage.setItem('nexyom-token-expiry', String(Date.now() + expiresIn * 1000))
    sessionStorage.setItem('nexyom-auth-mode', 'break-glass')
    sessionStorage.removeItem('nexyom-auth-provider')
    sessionStorage.removeItem('nexyom-id-token')
    sessionStorage.removeItem('nexyom-refresh-token')
  },
  logout() {
    const authMode = sessionStorage.getItem('nexyom-auth-mode')
    const idToken = sessionStorage.getItem('nexyom-id-token')
    const selected = this.activeProvider
    sessionStorage.removeItem('nexyom-access-token')
    sessionStorage.removeItem('nexyom-id-token')
    sessionStorage.removeItem('nexyom-refresh-token')
    sessionStorage.removeItem('nexyom-token-expiry')
    sessionStorage.removeItem('nexyom-auth-mode')
    if (authMode !== 'break-glass' && selected?.logoutEndpoint) {
      const params: Record<string, string> = {
        client_id: selected.clientId,
        post_logout_redirect_uri: redirectUri(),
      }
      if (idToken) params.id_token_hint = idToken
      location.assign(`${selected.logoutEndpoint}?${new URLSearchParams(params)}`)
    } else {
      location.assign('/')
    }
  },
}
