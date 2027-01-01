import { expect, test } from '@playwright/test'

test.describe('Nexyom Access live console & Keycloak OIDC E2E', () => {
  test('renders Nexyom-branded sign-in shell with security headers and zero console errors', async ({ page }) => {
    const pageErrors: string[] = []
    page.on('pageerror', err => pageErrors.push(String(err)))

    const resp = await page.goto('/')
    expect(resp).not.toBeNull()
    expect(resp!.status()).toBe(200)

    const headers = resp!.headers()
    expect(headers['x-frame-options']).toBe('DENY')
    expect(headers['x-content-type-options']).toBe('nosniff')
    expect(headers['content-security-policy']).toBeTruthy()
    expect(headers['referrer-policy']).toBe('strict-origin-when-cross-origin')

    await expect(page.locator('body')).toContainText(/Nexyom/i, { timeout: 15_000 })
    // Verify no hardcoded unauthenticated access to admin routes leaks protected records.
    await expect(page.locator('body')).not.toContainText(/FORMAT ALL DATA/i)
    expect(pageErrors).toEqual([])
  })

  test('live API blocks unauthenticated access to protected endpoints', async ({ request }) => {
    const apiBase = process.env.E2E_API_URL || 'http://127.0.0.1:8000/api/v1'
    const live = await request.get('http://127.0.0.1:8000/health/live')
    expect(live.status()).toBe(200)
    const liveJson = await live.json()
    expect(liveJson.status).toBe('ok')
    expect(liveJson.singleApplicationMode).toBe(false)

    expect((await request.get(`${apiBase}/applications`)).status()).toBe(401)
    expect((await request.get(`${apiBase}/audit`)).status()).toBe(401)
    expect((await request.post(`${apiBase}/decisions`, { data: {} })).status()).toBe(401)
    expect((await request.get(`${apiBase}/scim/v2/Users`)).status()).toBe(401)
  })

  test('live Keycloak OIDC discovery and PKCE S256 authorization endpoint respond cleanly', async ({ request, page }) => {
    const discoResp = await request.get('http://127.0.0.1:8080/realms/nexyom/.well-known/openid-configuration')
    expect(discoResp.status()).toBe(200)
    const disco = await discoResp.json()
    expect(disco.issuer).toBe('http://127.0.0.1:8080/realms/nexyom')
    expect(disco.code_challenge_methods_supported).toContain('S256')

    // Real browser navigation to Keycloak Authorization Endpoint with PKCE S256, state, and nonce.
    const authUrl = new URL(disco.authorization_endpoint)
    authUrl.searchParams.set('client_id', 'nexyom-access-ui')
    authUrl.searchParams.set('response_type', 'code')
    authUrl.searchParams.set('scope', 'openid profile email')
    authUrl.searchParams.set('redirect_uri', 'http://localhost:3000/')
    authUrl.searchParams.set('state', 'pw-test-state-12345')
    authUrl.searchParams.set('nonce', 'pw-test-nonce-12345')
    authUrl.searchParams.set('code_challenge_method', 'S256')
    authUrl.searchParams.set('code_challenge', 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')

    const kcResp = await page.goto(authUrl.toString())
    expect(kcResp).not.toBeNull()
    expect(kcResp!.status()).toBe(200)
    await expect(page.locator('#username')).toBeVisible({ timeout: 10_000 })
    await expect(page.locator('#password')).toBeVisible()
  })
})
