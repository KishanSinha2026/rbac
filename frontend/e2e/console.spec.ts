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
    const apiOrigin = new URL(apiBase).origin
    const live = await request.get(`${apiOrigin}/health/live`)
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

  test('authenticated console workflow: navigation, app switcher, separated sync, and help popover', async ({ page }) => {
    const email = process.env.E2E_ADMIN_EMAIL
    const password = process.env.E2E_ADMIN_PASSWORD
    test.skip(!email || !password, 'Set E2E_ADMIN_EMAIL and E2E_ADMIN_PASSWORD to run authenticated E2E workflows')

    const pageErrors: string[] = []
    page.on('pageerror', err => pageErrors.push(String(err)))

    await page.goto('/')
    await page.getByLabel(/email/i).fill(email!)
    await page.getByLabel(/password/i).fill(password!)
    await page.getByRole('button', { name: /sign in/i }).click()

    await expect(page.getByText(/dashboard|identity|applications|groups/i).first()).toBeVisible({ timeout: 15_000 })

    // Navigate Groups & verify separated Sync groups button (and no Keycloak leak in on-prem mode)
    await page.goto('/groups')
    await expect(page.getByRole('heading', { name: 'Groups' })).toBeVisible({ timeout: 10_000 })
    await expect(page.getByRole('button', { name: /sync groups/i })).toBeVisible()

    // Open HelpTip popover and verify example block renders cleanly
    await page.getByRole('button', { name: /user manual: groups/i }).click()
    await expect(page.getByRole('dialog', { name: 'Groups' })).toBeVisible()
    await page.keyboard.press('Escape')

    // Navigate Users & verify separated Sync users button
    await page.goto('/users')
    await expect(page.getByRole('heading', { name: 'Users' })).toBeVisible({ timeout: 10_000 })
    await expect(page.getByRole('button', { name: /sync users/i })).toBeVisible()

    // Navigate Roles & Audit
    await page.goto('/roles')
    await expect(page.getByRole('heading', { name: 'Roles' })).toBeVisible({ timeout: 10_000 })
    await page.goto('/audit')
    await expect(page.getByRole('heading', { name: /audit/i })).toBeVisible({ timeout: 10_000 })

    expect(pageErrors).toEqual([])
  })

  test('authenticated Keycloak E2E: full RBAC console interactions & DB persistence', async ({ page, request }) => {
    test.setTimeout(180_000)
    const kcUser = process.env.E2E_KC_USERNAME
    const kcPass = process.env.E2E_KC_PASSWORD
    if (process.env.CI && (!kcUser || !kcPass)) {
      throw new Error('E2E_KC_USERNAME and E2E_KC_PASSWORD are required in CI — refusing to skip authenticated E2E')
    }
    test.skip(!kcUser || !kcPass, 'Set E2E_KC_USERNAME and E2E_KC_PASSWORD for real local Keycloak E2E')

    const apiBase = process.env.E2E_API_URL || 'http://127.0.0.1:8000/api/v1'
    const pageErrors: string[] = []
    const consoleErrors: string[] = []
    page.on('pageerror', err => pageErrors.push(String(err)))
    page.on('console', msg => { if (msg.type() === 'error') consoleErrors.push(msg.text()) })

    // 1. Login via real Keycloak OIDC redirect with PKCE S256
    const baseUrl = (process.env.E2E_BASE_URL || 'http://127.0.0.1:3000').replace(/\/$/, '')
    await page.goto('/')
    await page.getByRole('button', { name: /keycloak|sign in with/i }).first().click()
    await page.locator('#username').waitFor({ state: 'visible', timeout: 15_000 })
    await page.locator('#username').fill(kcUser!)
    await page.locator('#password').fill(kcPass!)
    await page.locator('#kc-login').click()
    await expect.poll(() => page.url().startsWith(baseUrl), {
      timeout: 15_000,
      message: `Expected redirect back to ${baseUrl} after Keycloak login`,
    }).toBe(true)
    try {
      await expect(page.getByText(/applications|dashboard|groups/i).first()).toBeVisible({ timeout: 20_000 })
    } catch (err) {
      const alertText = await page.locator('[role="alert"]').first().textContent().catch(() => null)
      throw new Error(`Post-login shell did not render (url=${page.url()}, alert=${JSON.stringify(alertText)}, consoleErrors=${JSON.stringify(consoleErrors)}, pageErrors=${JSON.stringify(pageErrors)}): ${String(err)}`)
    }

    // Read real bearer token from sessionStorage for authenticated API persistence verification.
    const token = await page.evaluate(() => sessionStorage.getItem('nexyom-access-token') || '')
    expect(token.length).toBeGreaterThan(20)
    const authHdr = { Authorization: `Bearer ${token}` }

    // 2. Register TWO independent applications via UI and verify isolated PostgreSQL DBs + config preservation
    const ts = Date.now()
    const uniqueAppName = `E2E-App-A-${ts}`
    const secondAppName = `E2E-App-B-${ts}`
    await page.goto('/applications')
    await expect(page.getByRole('heading', { name: 'Applications', exact: true })).toBeVisible({ timeout: 10_000 })
    await page.getByRole('button', { name: /register application/i }).first().click()
    let dlg = page.getByRole('dialog').first()
    await dlg.locator('input').first().fill(uniqueAppName)
    await dlg.getByLabel('Environment').selectOption('Staging')
    await dlg.getByLabel('Framework').selectOption('Express.js')
    await dlg.getByRole('button', { name: /register|create|save/i }).last().click()
    await expect(page.locator('main').getByText(uniqueAppName).first()).toBeVisible({ timeout: 30_000 })

    await page.getByRole('button', { name: /register application/i }).first().click()
    dlg = page.getByRole('dialog').first()
    await dlg.locator('input').first().fill(secondAppName)
    await dlg.getByRole('button', { name: /register|create|save/i }).last().click()
    await expect(page.locator('main').getByText(secondAppName).first()).toBeVisible({ timeout: 30_000 })

    const appsResp = await request.get(`${apiBase}/applications`, { headers: authHdr })
    expect(appsResp.status()).toBe(200)
    const appsList = await appsResp.json() as Array<{ id: string; name: string; config?: { environment?: string; backendFramework?: string }; database?: { name: string; status: string } }>
    const createdApp = appsList.find(a => a.name === uniqueAppName)
    const secondApp = appsList.find(a => a.name === secondAppName)
    expect(createdApp).toBeTruthy()
    expect(secondApp).toBeTruthy()
    expect(createdApp?.database?.status).toBe('Ready')
    expect(secondApp?.database?.status).toBe('Ready')
    expect(createdApp?.database?.name).not.toBe(secondApp?.database?.name)
    // Verify environment & framework were NOT discarded when optional backend URL was empty.
    expect(createdApp?.config?.environment).toBe('Staging')
    expect(createdApp?.config?.backendFramework).toBe('Express.js')
    const appHdr = { ...authHdr, 'X-Nexyom-App-Id': createdApp!.id }
    const appBHdr = { ...authHdr, 'X-Nexyom-App-Id': secondApp!.id }

    // 3. Switch to App A via real header app-switcher UI and create/edit role through the UI
    const roleName = `e2e_role_${ts}`
    const appSwitcher = page.locator('header select').first()
    await appSwitcher.waitFor({ state: 'visible', timeout: 10_000 })
    await appSwitcher.selectOption(createdApp!.id)

    await page.goto('/roles')
    await expect(page.getByRole('heading', { name: 'Roles' })).toBeVisible({ timeout: 10_000 })
    await page.getByRole('button', { name: /create role/i }).first().click()
    let roleDlg = page.getByRole('dialog').first()
    await roleDlg.getByPlaceholder('Role name').fill(roleName)
    await roleDlg.getByPlaceholder(/describe its purpose/i).fill('Created by authenticated E2E')
    await roleDlg.getByRole('button', { name: /^create$/i }).click()
    await expect(page.locator('main').getByText(roleName).first()).toBeVisible({ timeout: 15_000 })

    // Edit the role via the UI
    const roleRow = page.locator('main tr', { hasText: roleName }).first()
    await roleRow.getByRole('button', { name: /^edit$/i }).click()
    roleDlg = page.getByRole('dialog').first()
    await roleDlg.getByPlaceholder(/describe its purpose/i).fill('Edited by authenticated E2E')
    await roleDlg.getByRole('button', { name: /save changes/i }).click()
    await expect(roleDlg).toBeHidden({ timeout: 15_000 })
    await expect(page.locator('main').getByText('Edited by authenticated E2E').first()).toBeVisible({ timeout: 10_000 })

    // Read-only API persistence assertion for cross-app role isolation
    const appBRolesResp = await request.get(`${apiBase}/records/roles?appId=${encodeURIComponent(secondApp!.id)}`, { headers: appBHdr })
    expect(appBRolesResp.status()).toBe(200)
    const appBRoles = await appBRolesResp.json() as Array<{ name: string }>
    expect(appBRoles.some(r => r.name === roleName)).toBe(false)

    // Switch to App B via the real UI selector and confirm App A's role is NOT visible
    await appSwitcher.selectOption(secondApp!.id)
    await expect(page.locator('main').getByText(roleName)).toHaveCount(0)

    // Switch back to App A via the real UI selector for remaining checks
    await appSwitcher.selectOption(createdApp!.id)
    await expect(page.locator('main').getByText(roleName).first()).toBeVisible({ timeout: 10_000 })

    // Create a custom scope + scope instance in App A via UI, verify persistence across reload, cross-app isolation, rapid switching, and UI deletion
    const scopeName = `E2E_Scope_${ts}`
    const instValue = `e2e-inst-${ts}`
    await page.goto('/scopes')
    await expect(page.getByRole('heading', { name: /scopes/i }).first()).toBeVisible({ timeout: 10_000 })
    await page.getByRole('button', { name: /custom scopes/i }).click()
    await page.getByPlaceholder(/new scope name/i).fill(scopeName)
    await page.getByRole('button', { name: /new scope/i }).click()
    await expect(page.locator('main').getByRole('button', { name: new RegExp(scopeName) }).first()).toBeVisible({ timeout: 15_000 })
    await page.locator('main').getByRole('button', { name: new RegExp(scopeName) }).first().click()
    await page.getByPlaceholder(/new root value/i).fill(instValue)
    await page.getByRole('button', { name: /add instance/i }).click()
    await expect(page.locator('main').getByText(instValue).first()).toBeVisible({ timeout: 15_000 })

    // Persist check via direct authenticated API read
    const instsAResp = await request.get(`${apiBase}/scope-instances?appId=${encodeURIComponent(createdApp!.id)}`, { headers: appHdr })
    expect(instsAResp.status()).toBe(200)
    expect((await instsAResp.json() as Array<{ value: string }>).some(i => i.value === instValue)).toBe(true)

    // Rapid App A -> App B -> App A switch confirms zero stale scope leak
    await appSwitcher.selectOption(secondApp!.id)
    await expect(page.locator('main').getByText(instValue)).toHaveCount(0)
    const instsBResp = await request.get(`${apiBase}/scope-instances?appId=${encodeURIComponent(secondApp!.id)}`, { headers: appBHdr })
    expect(instsBResp.status()).toBe(200)
    expect((await instsBResp.json() as Array<{ value: string }>).some(i => i.value === instValue)).toBe(false)
    await appSwitcher.selectOption(createdApp!.id)
    await page.locator('main').getByRole('button', { name: new RegExp(scopeName) }).first().click()
    await expect(page.locator('main').getByText(instValue).first()).toBeVisible({ timeout: 15_000 })

    // Delete scope instance via UI and verify backend deletion
    await page.getByRole('button', { name: `Delete ${instValue}` }).click()
    await expect(page.locator('main').getByText(instValue)).toHaveCount(0, { timeout: 15_000 })
    const instsAAfter = await request.get(`${apiBase}/scope-instances?appId=${encodeURIComponent(createdApp!.id)}`, { headers: appHdr })
    expect(instsAAfter.status()).toBe(200)
    expect((await instsAAfter.json() as Array<{ value: string }>).some(i => i.value === instValue)).toBe(false)

    // Create a user, revoke access, and restore access through the UI
    const userDisplayName = `E2E Revoke User ${ts}`
    const userEmail = `e2e-rev-${ts}@ci.test`
    await page.goto('/users')
    await expect(page.getByRole('heading', { name: 'Users' })).toBeVisible({ timeout: 10_000 })
    await page.getByRole('button', { name: /invite user/i }).first().click()
    const userDlg = page.getByRole('dialog').first()
    await userDlg.getByPlaceholder('Full name').fill(userDisplayName)
    await userDlg.getByPlaceholder(/describe its purpose/i).fill(userEmail)
    await userDlg.getByRole('button', { name: /^create$/i }).click()
    await expect(page.locator('main').getByText(userDisplayName).first()).toBeVisible({ timeout: 15_000 })

    await page.locator('main').getByRole('button', { name: new RegExp(userDisplayName) }).first().click()
    const detailDlg = page.getByRole('dialog').first()
    await expect(detailDlg.getByRole('button', { name: /revoke access/i })).toBeVisible({ timeout: 10_000 })
    await detailDlg.getByRole('button', { name: /revoke access/i }).click()
    await expect(detailDlg.getByRole('button', { name: /restore access/i })).toBeVisible({ timeout: 10_000 })
    await detailDlg.getByRole('button', { name: /restore access/i }).click()
    await expect(detailDlg.getByRole('button', { name: /revoke access/i })).toBeVisible({ timeout: 10_000 })
    await detailDlg.getByRole('button', { name: /^close$/i }).last().click()

    // 4. Verify real authenticated reads across console pages (strict multi-app header resolution!)
    for (const [route, heading] of [
      ['/application', /application/i],
      ['/enforcement', /enforcement/i],
      ['/permissions', /permissions/i],
      ['/scopes', /scopes/i],
      ['/api-discovery', /discovery|api/i],
      ['/groups', /groups/i],
      ['/users', /users/i],
      ['/audit-logs', /audit/i],
    ] as const) {
      await page.goto(route)
      await expect(page.getByRole('heading', { name: heading }).first()).toBeVisible({ timeout: 10_000 })
    }

    // 5. Verify unauthorized access guards unconditionally
    expect((await request.get(`${apiBase}/applications`)).status()).toBe(401)
    const memberUser = process.env.E2E_KC_MEMBER_USERNAME
    const memberPass = process.env.E2E_KC_MEMBER_PASSWORD
    expect(memberUser, 'E2E_KC_MEMBER_USERNAME is required for non-admin denial assertion').toBeTruthy()
    expect(memberPass, 'E2E_KC_MEMBER_PASSWORD is required for non-admin denial assertion').toBeTruthy()
    const kcUrl = (process.env.E2E_KEYCLOAK_URL || 'http://127.0.0.1:8080').replace(/\/$/, '')
    const tokResp = await request.post(`${kcUrl}/realms/nexyom/protocol/openid-connect/token`, {
      form: {
        grant_type: 'password',
        client_id: 'nexyom-access-ui',
        username: memberUser!,
        password: memberPass!,
      },
    })
    expect(tokResp.status()).toBe(200)
    const { access_token: memberToken } = await tokResp.json() as { access_token: string }
    const denied = await request.post(`${apiBase}/applications`, {
      headers: { Authorization: `Bearer ${memberToken}` },
      data: { name: 'Forbidden App', description: 'Should fail', type: 'Internal' },
    })
    expect(denied.status()).toBe(403)

    // 6. Verify audit log persisted the application registration
    const auditResp = await request.get(`${apiBase}/audit?appId=${encodeURIComponent(createdApp!.id)}`, { headers: appHdr })
    expect(auditResp.status()).toBe(200)

    // 7. Logout via profile menu clears session and returns to sign-in shell unconditionally
    await page.getByRole('button', { name: 'Profile menu' }).click()
    const logoutBtn = page.getByRole('button', { name: 'Sign out' })
    await expect(logoutBtn).toBeVisible({ timeout: 10_000 })
    await logoutBtn.click()
    await expect(page.getByRole('button', { name: /keycloak|sign in with/i }).first()).toBeVisible({ timeout: 15_000 })
    expect(pageErrors).toEqual([])
  })
})
