import { useState } from 'react'
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  AppWindow,
  Bell,
  ChevronRight,
  Compass,
  Database,
  FileClock,
  Fingerprint,
  Gauge,
  GitBranch,
  KeyRound,
  Layers3,
  ListChecks,
  LockKeyhole,
  Menu,
  Moon,
  PanelLeftClose,
  Search,
  Settings2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Trash2,
  Users,
  UsersRound,
  Workflow,
  X,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { api } from '../lib/api'
import { cn } from '../lib/utils'
import { Badge, Button, Dialog } from '../components/ui'
import { useUI } from './store'
import { auth } from '../lib/auth'

type NavItem = { label: string; path: string; icon: LucideIcon }
const groups: { label: string; items: NavItem[] }[] = [
  {
    label: 'Workspace',
    items: [
      { label: 'Overview', path: '/', icon: Gauge },
      { label: 'Setup Workflow', path: '/setup', icon: ListChecks },
      { label: 'Application Config', path: '/application', icon: AppWindow },
      { label: 'Identity & Auth', path: '/identity', icon: Fingerprint },
    ],
  },
  {
    label: 'Access control',
    items: [
      { label: 'Users', path: '/users', icon: Users },
      { label: 'Groups', path: '/groups', icon: UsersRound },
      { label: 'Roles', path: '/roles', icon: ShieldCheck },
      { label: 'Role Settings', path: '/role-settings', icon: Settings2 },
      { label: 'Permissions', path: '/permissions', icon: KeyRound },
      { label: 'Resources & Actions', path: '/resources', icon: Layers3 },
      { label: 'Scopes & Hierarchy', path: '/scopes', icon: GitBranch },
      { label: 'Access Policies', path: '/policies', icon: LockKeyhole },
    ],
  },
  {
    label: 'Discovery & enforcement',
    items: [
      { label: 'API Discovery', path: '/api-discovery', icon: Database },
      { label: 'Authz Discovery', path: '/authz-discovery', icon: Compass },
      { label: 'Enforcement', path: '/enforcement', icon: Shield },
      { label: 'Governance', path: '/governance', icon: ShieldAlert },
      { label: 'Policy Simulator', path: '/simulator', icon: Workflow },
    ],
  },
  {
    label: 'Operations',
    items: [
      { label: 'Audit Logs', path: '/audit-logs', icon: FileClock },
      { label: 'Monitoring', path: '/monitoring', icon: Activity },
      { label: 'Platform Settings', path: '/settings', icon: Settings2 },
    ],
  },
]
const allItems = groups.flatMap(group => group.items)

export function AppLayout() {
  const { collapsed, toggleCollapsed, mobileNav, setMobileNav, theme, toggleTheme, toast, showToast, clearToast } = useUI()
  const queryClient = useQueryClient()
  const location = useLocation()
  const navigate = useNavigate()
  const [searchOpen, setSearchOpen] = useState(false)
  const [term, setTerm] = useState('')
  const [notificationsOpen, setNotificationsOpen] = useState(false)
  const [profileOpen, setProfileOpen] = useState(false)
  const [formatOpen, setFormatOpen] = useState(false)
  const [confirmation, setConfirmation] = useState('')
  const [formatPending, setFormatPending] = useState(false)
  const [formatError, setFormatError] = useState('')

  const appInfo = useQuery({ queryKey: ['primary-application'], queryFn: api.getApplication, enabled: auth.live })
  const endpoints = useQuery({ queryKey: ['endpoints', 'primary'], queryFn: () => api.endpoints('primary'), enabled: auth.live })
  const unmapped = endpoints.data?.filter(item => item.status === 'Unmapped').length || 0
  const appName = appInfo.data?.name || 'Primary Application'
  const enfMode = appInfo.data?.enforcementMode || 'Disabled'
  const deployMode = appInfo.data?.deploymentMode || 'local'
  const current = allItems.find(item => item.path === location.pathname)
  const filtered = allItems.filter(item => item.label.toLowerCase().includes(term.toLowerCase()))

  async function formatAllData() {
    if (confirmation !== 'FORMAT ALL DATA') return
    setFormatPending(true)
    setFormatError('')
    try {
      const result = await api.resetPlatform()
      await queryClient.invalidateQueries()
      setFormatOpen(false)
      setConfirmation('')
      navigate('/application')
      showToast(`Formatted platform data: ${result.applicationsRemoved} application record(s) removed`)
    } catch (error) {
      setFormatError(error instanceof Error ? error.message : 'Platform reset failed')
    } finally {
      setFormatPending(false)
    }
  }

  const enfTone = enfMode === 'Enforced' ? 'success' : enfMode === 'Shadow' ? 'warning' : 'neutral'

  return (
    <div className="min-h-screen bg-[#f8fafc] text-slate-800 dark:bg-[#0b1628] dark:text-slate-200">
      {mobileNav && <button aria-label="Close navigation" className="fixed inset-0 z-30 bg-navy/50 lg:hidden" onClick={() => setMobileNav(false)} />}
      <aside className={cn('fixed inset-y-0 left-0 z-40 flex flex-col border-r border-[#1d3555] bg-navy text-slate-300 transition-all duration-200', collapsed ? 'w-[72px]' : 'w-[250px]', mobileNav ? 'translate-x-0' : '-translate-x-full lg:translate-x-0')}>
        <Link to="/" className={cn('flex h-16 items-center border-b border-white/10', collapsed ? 'justify-center' : 'gap-3 px-5')} onClick={() => setMobileNav(false)}>
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-blue-600 text-white"><ShieldCheck size={19} /></div>
          {!collapsed && (
            <div className="leading-none">
              <span className="block text-[17px] font-extrabold tracking-tight text-white">nexyom<span className="text-cyan-400">.</span></span>
              <span className="mt-1 block text-[9px] font-bold uppercase tracking-[.19em] text-slate-400">Enterprise RBAC</span>
            </div>
          )}
        </Link>
        <div className="overflow-y-auto px-2.5 py-5">
          {groups.map(group => (
            <div key={group.label} className="mb-5">
              {!collapsed && <p className="mb-2 px-3 text-[10px] font-bold uppercase tracking-[.15em] text-slate-500">{group.label}</p>}
              <div className="space-y-0.5">
                {group.items.map(item => (
                  <NavLink key={item.path} to={item.path} end={item.path === '/'} title={collapsed ? item.label : undefined} onClick={() => setMobileNav(false)} className={({ isActive }) => cn('group flex h-9 items-center gap-3 rounded-md px-3 text-[13px] font-medium transition-colors', isActive ? 'bg-white/10 text-white' : 'hover:bg-white/5 hover:text-white', collapsed && 'justify-center px-0')}>
                    <item.icon size={17} strokeWidth={1.8} />
                    {!collapsed && item.label}
                  </NavLink>
                ))}
              </div>
            </div>
          ))}
        </div>
        <div className="mt-auto border-t border-white/10 p-3">
          <button className={cn('flex w-full items-center gap-3 rounded-md px-3 py-2 text-left text-xs text-slate-400 hover:bg-white/5 hover:text-white', collapsed && 'justify-center px-0')} onClick={toggleCollapsed}>
            <PanelLeftClose size={16} />
            {!collapsed && 'Collapse sidebar'}
          </button>
        </div>
      </aside>
      <div className={cn('transition-[margin] duration-200', collapsed ? 'lg:ml-[72px]' : 'lg:ml-[250px]')}>
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-slate-200 bg-white/95 px-4 backdrop-blur dark:border-slate-700 dark:bg-[#101d31]/95 sm:px-7">
          <div className="flex min-w-0 items-center gap-3">
            <Button size="icon" variant="ghost" className="lg:hidden" onClick={() => setMobileNav(true)} aria-label="Open navigation"><Menu size={20} /></Button>
            <Link to="/application" className="flex items-center gap-2 rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-semibold text-slate-800 hover:border-blue-300 dark:border-slate-700 dark:bg-[#14233a] dark:text-white">
              <AppWindow size={14} className="text-blue-600" />
              <span className="max-w-[180px] truncate">{appName}</span>
            </Link>
            <Link to="/enforcement" className="hidden sm:inline-flex">
              <Badge tone={enfTone}>{enfMode}</Badge>
            </Link>
            <Badge tone="info">{deployMode === 'on-premises' ? 'On-Premises' : 'Local / SaaS'}</Badge>
          </div>
          <div className="flex items-center gap-1.5">
            <button onClick={() => setSearchOpen(true)} className="mr-2 hidden h-9 w-56 items-center gap-2 rounded-md border border-slate-200 px-3 text-xs text-slate-400 hover:border-blue-300 dark:border-slate-700 md:flex">
              <Search size={15} />Search anything <kbd className="ml-auto rounded border border-slate-200 px-1 text-[10px] dark:border-slate-700">⌘ K</kbd>
            </button>
            <Button size="icon" variant="ghost" className="md:hidden" onClick={() => setSearchOpen(true)} aria-label="Search"><Search size={18} /></Button>
            {auth.live && (
              <Button size="sm" variant="danger" onClick={() => { setConfirmation(''); setFormatError(''); setFormatOpen(true) }} aria-label="Format all data">
                <Trash2 size={15} /><span className="hidden lg:inline">Format all data</span>
              </Button>
            )}
            <Button size="icon" variant="ghost" onClick={toggleTheme} aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}>{theme === 'dark' ? <Sun size={18} /> : <Moon size={18} />}</Button>
            <div className="relative">
              <Button size="icon" variant="ghost" onClick={() => setNotificationsOpen(!notificationsOpen)} aria-label="Notifications">
                <Bell size={18} />
                {unmapped > 0 && <span className="absolute right-1 top-1 h-1.5 w-1.5 rounded-full bg-cyan-500" />}
              </Button>
              {notificationsOpen && (
                <div className="surface absolute right-0 top-11 w-72 rounded-lg p-4 shadow-lg">
                  <p className="text-sm font-bold">Notifications</p>
                  <p className="mt-3 border-t border-slate-100 pt-3 text-xs muted dark:border-slate-700">{unmapped > 0 ? `${unmapped} API endpoints are waiting to be mapped.` : 'No new notifications'}</p>
                  <button onClick={() => { navigate('/api-discovery'); setNotificationsOpen(false) }} className="mt-3 text-xs font-semibold text-blue-600">Review endpoints →</button>
                </div>
              )}
            </div>
            <div className="relative">
              <button onClick={() => setProfileOpen(!profileOpen)} className="ml-1 flex h-8 w-8 items-center justify-center rounded-full bg-navy text-xs font-bold text-white" aria-label="Profile menu">NX</button>
              {profileOpen && (
                <div className="surface absolute right-0 top-11 w-56 rounded-lg p-2 shadow-lg">
                  <div className="border-b border-slate-100 px-3 py-2 dark:border-slate-700">
                    <p className="text-xs font-bold">{auth.live ? 'Platform administrator' : 'Local preview'}</p>
                    <p className="text-xs muted">Mode: RBAC={deployMode}</p>
                  </div>
                  <button className="w-full rounded px-3 py-2 text-left text-xs hover:bg-slate-50 dark:hover:bg-slate-800" onClick={() => { navigate('/settings'); setProfileOpen(false) }}>Platform settings</button>
                  <button className="w-full rounded px-3 py-2 text-left text-xs hover:bg-slate-50 dark:hover:bg-slate-800" onClick={() => { toggleTheme(); setProfileOpen(false) }}>Toggle appearance</button>
                  {auth.live && <button className="w-full rounded px-3 py-2 text-left text-xs hover:bg-slate-50 dark:hover:bg-slate-800" onClick={() => { setProfileOpen(false); auth.login(true) }}>Switch account (login)</button>}
                  {auth.live && <button className="w-full rounded px-3 py-2 text-left text-xs text-red-600 hover:bg-slate-50 dark:hover:bg-slate-800" onClick={() => auth.logout()}>Sign out</button>}
                </div>
              )}
            </div>
          </div>
        </header>
        <main className="mx-auto max-w-[1480px] px-4 py-7 sm:px-7 lg:px-9">
          <div className="mb-6 flex items-center gap-2 text-xs muted">
            <Link to="/" className="hover:text-blue-600">{appName}</Link>
            <ChevronRight size={13} />
            <span className="font-medium text-slate-700 dark:text-slate-200">{current?.label || 'Overview'}</span>
          </div>
          <Outlet />
        </main>
      </div>
      {toast && (
        <div role="status" className="fixed bottom-5 right-5 z-[60] flex items-center gap-3 rounded-lg bg-navy px-4 py-3 text-sm font-medium text-white shadow-xl">
          <ShieldCheck size={17} className="text-cyan-400" />{toast}
          <button onClick={clearToast} aria-label="Dismiss notification"><X size={15} /></button>
        </div>
      )}
      <Dialog open={formatOpen} onOpenChange={open => { if (formatPending) return; setFormatOpen(open); if (!open) { setConfirmation(''); setFormatError('') } }} title="Format all platform data" description="This permanently removes all RBAC records and resets configuration." footer={<><Button type="button" onClick={() => { setFormatOpen(false); setConfirmation(''); setFormatError('') }} disabled={formatPending}>Cancel</Button><Button type="button" variant="danger" onClick={formatAllData} disabled={formatPending || confirmation !== 'FORMAT ALL DATA'}>{formatPending ? 'Formatting...' : 'Format all data'}</Button></>}>
        <p className="text-sm muted">Users, roles, permissions, policies, settings, and audit records will be erased. The database schema and external identity accounts remain. A Keycloak bootstrap-admin role is required.</p>
        <label className="mt-4 block text-xs font-semibold">Type FORMAT ALL DATA to confirm<input className="field mt-2 w-full" value={confirmation} onChange={event => setConfirmation(event.target.value)} autoComplete="off" /></label>
        {formatError && <p role="alert" className="mt-3 text-xs font-medium text-red-700 dark:text-red-400">{formatError}</p>}
      </Dialog>
      <Dialog open={searchOpen} onOpenChange={setSearchOpen} title="Search the platform" description="Jump to a module or configuration area.">
        <div className="relative"><Search size={17} className="absolute left-3 top-2.5 text-slate-400" /><input autoFocus className="field pl-10" placeholder="Search modules..." value={term} onChange={event => setTerm(event.target.value)} /></div>
        <div className="mt-3 max-h-80 overflow-y-auto">
          {filtered.length ? filtered.map(item => (
            <button key={item.path} className="flex w-full items-center gap-3 rounded-md px-3 py-2 text-left text-sm hover:bg-slate-50 dark:hover:bg-slate-800" onClick={() => { navigate(item.path); setSearchOpen(false); setTerm('') }}>
              <item.icon size={16} className="text-slate-400" />{item.label}<ChevronRight size={14} className="ml-auto text-slate-300" />
            </button>
          )) : <p className="p-4 text-center text-sm muted">No matching modules</p>}
        </div>
      </Dialog>
    </div>
  )
}
