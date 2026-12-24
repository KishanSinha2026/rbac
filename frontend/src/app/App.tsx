import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AppLayout } from './layout'
import { OverviewPage } from '../features/overview/OverviewPage'
import { CatalogPage } from '../features/catalog/CatalogPage'
import { DiscoveryPage } from '../features/discovery/DiscoveryPage'
import { SimulatorPage } from '../features/simulator/SimulatorPage'
import { AuditPage } from '../features/operations/AuditPage'
import { MonitoringPage } from '../features/operations/MonitoringPage'
import { SettingsPage } from '../features/settings/SettingsPage'
import { SetupPage } from '../features/setup/SetupPage'
import { ApplicationPage } from '../features/application/ApplicationPage'
import { IdentityPage } from '../features/identity/IdentityPage'
import { AuthzDiscoveryPage } from '../features/authz-discovery/AuthzDiscoveryPage'
import { ScopesPage } from '../features/scopes/ScopesPage'
import { RoleSettingsPage } from '../features/roles/RoleSettingsPage'
import { EnforcementPage } from '../features/enforcement/EnforcementPage'
import { ExternalGrantsPage } from '../features/external-grants/ExternalGrantsPage'
import { GovernancePage } from '../features/governance/GovernancePage'
import type { EntityKind } from '../lib/types'

const catalogRoutes: { path: string; kind: EntityKind }[] = [
  { path: 'users', kind: 'users' },
  { path: 'groups', kind: 'groups' },
  { path: 'roles', kind: 'roles' },
  { path: 'permissions', kind: 'permissions' },
  { path: 'resources', kind: 'resources' },
  { path: 'policies', kind: 'policies' },
]

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<AppLayout />}>
          <Route index element={<OverviewPage />} />
          <Route path="setup" element={<SetupPage />} />
          <Route path="application" element={<ApplicationPage />} />
          <Route path="applications" element={<Navigate to="/application" replace />} />
          <Route path="identity" element={<IdentityPage />} />
          <Route path="identity-providers" element={<Navigate to="/identity" replace />} />
          {catalogRoutes.map(route => (
            <Route key={route.path} path={route.path} element={<CatalogPage kind={route.kind} />} />
          ))}
          <Route path="scopes" element={<ScopesPage />} />
          <Route path="role-settings" element={<RoleSettingsPage />} />
          <Route path="api-discovery" element={<DiscoveryPage />} />
          <Route path="authz-discovery" element={<AuthzDiscoveryPage />} />
          <Route path="enforcement" element={<EnforcementPage />} />
          <Route path="external-grants" element={<ExternalGrantsPage />} />
          <Route path="governance" element={<GovernancePage />} />
          <Route path="simulator" element={<SimulatorPage />} />
          <Route path="audit-logs" element={<AuditPage />} />
          <Route path="monitoring" element={<MonitoringPage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  )
}
