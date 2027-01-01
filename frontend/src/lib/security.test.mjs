import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

test('auth.ts uses dynamic discovery, PKCE S256, state, and nonce without hardcoded login button', () => {
  const src = readFileSync(resolve('src/lib/auth.ts'), 'utf8')
  assert.match(src, /\/auth\/providers/)
  assert.match(src, /code_challenge_method:\s*'S256'/)
  assert.match(src, /nexyom-oidc-state/)
  assert.match(src, /nexyom-oidc-nonce/)
  assert.match(src, /Invalid sign-in nonce claim/)
  assert.match(src, /Invalid sign-in state parameter/)
})

test('main.tsx renders dynamic Nexyom-branded providers rather than hardcoded Keycloak button', () => {
  const src = readFileSync(resolve('src/main.tsx'), 'utf8')
  assert.doesNotMatch(src, /Continue with Keycloak/)
  assert.match(src, /Continue with \{provider\.name\}/)
  assert.match(src, /discoverProviders/)
})

test('EnforcementPage does not forward untrusted X-RBAC-Scope header and confirms downgrades', () => {
  const src = readFileSync(resolve('src/features/enforcement/EnforcementPage.tsx'), 'utf8')
  assert.match(src, /"remove": \["X-RBAC-Scope"/)
  assert.match(src, /Downgrade enforcement/)
  assert.match(src, /request_headers.*Authorization/)
  assert.doesNotMatch(src, /request_headers.*X-RBAC-Scope/)
})

test('ScopesPage includes assignment expiration input and destructive confirmation dialogs', () => {
  const src = readFileSync(resolve('src/features/scopes/ScopesPage.tsx'), 'utf8')
  assert.match(src, /type="date"/)
  assert.match(src, /expiresAt/)
  assert.match(src, /Revoke role assignment\?/)
  assert.match(src, /Remove group member\?/)
})

test('AuditPage uses server-side pagination and full CSV exports', () => {
  const src = readFileSync(resolve('src/features/operations/AuditPage.tsx'), 'utf8')
  assert.match(src, /auditPage/)
  assert.match(src, /exportAuditCsv/)
  assert.match(src, /exportAccessReviewCsv/)
})

test('nginx.conf includes security headers and strips untrusted authorization headers', () => {
  const conf = readFileSync(resolve('nginx.conf'), 'utf8')
  assert.match(conf, /server_tokens off/)
  assert.match(conf, /X-Frame-Options "DENY"/)
  assert.match(conf, /X-Content-Type-Options "nosniff"/)
  assert.match(conf, /Content-Security-Policy/)
  assert.match(conf, /proxy_set_header X-RBAC-Scope ""/)
})
