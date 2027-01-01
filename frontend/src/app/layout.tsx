import { useEffect, useState } from 'react'
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  Bell,
  ChevronDown,
  ChevronRight,
  Database,
  LayoutGrid,
  Layers,
  Menu,
  Moon,
  PanelLeftClose,
  Plug,
  Search,
  Settings,
  Shield,
  ShieldCheck,
  Sun,
  Trash2,
  Users,
  X,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { api } from '../lib/api'
import { cn } from '../lib/utils'
import { Badge, Button, Dialog } from '../components/ui'
import { useUI } from './store'
import { auth } from '../lib/auth'

type NavChild = { label: string; path: string }
type NavSection = {
  id: string
  label: string
  icon: LucideIcon
  path?: string
  children?: NavChild[]
}

const navSections: NavSection[] = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutGrid, path: '/' },
  {
    id: 'integration',
    label: 'Integration Management',
    icon: Plug,
    children: [
      { label: 'Identity connections', path: '/identity' },
      { label: 'Applications', path: '/applications' },
      { label: 'Application settings', path: '/application' },
      { label: 'API discovery', path: '/api-discovery' },
      { label: 'Authz discovery', path: '/authz-discovery' },
      { label: 'Onboarding wizard', path: '/setup' },
    ],
  },
  { id: 'scopes', label: 'Scope Management', icon: Layers, path: '/scopes' },
  { id: 'resources', label: 'Resource & Action Management', icon: Database, path: '/resources' },
  {
    id: 'roles',
    label: 'Roles & Permissions',
    icon: Shield,
    children: [
      { label: 'Roles', path: '/roles' },
      { label: 'Role settings', path: '/role-settings' },
      { label: 'Permissions', path: '/permissions' },
      { label: 'Access policies', path: '/policies' },
    ],
  },
  {
    id: 'users',
    label: 'User & Group Management',
    icon: Users,
    children: [
      { label: 'Users', path: '/users' },
      { label: 'Groups', path: '/groups' },
    ],
  },
  {
    id: 'monitoring',
    label: 'Monitoring & Audit',
    icon: Activity,
    children: [
      { label: 'Audit logs', path: '/audit-logs' },
      { label: 'Monitoring', path: '/monitoring' },
      { label: 'Enforcement', path: '/enforcement' },
      { label: 'Governance', path: '/governance' },
      { label: 'Policy simulator', path: '/simulator' },
    ],
  },
  { id: 'settings', label: 'Settings', icon: Settings, path: '/settings' },
]

const allItems = navSections.flatMap(section =>
  section.children
    ? section.children.map(child => ({ label: child.label, path: child.path, icon: section.icon, sectionLabel: section.label }))
    : [{ label: section.label, path: section.path!, icon: section.icon, sectionLabel: section.label }],
)

function activeSectionId(pathname: string): string | null {
  for (const section of navSections) {
    if (section.path === pathname) return section.id
    if (section.children?.some(child => child.path === pathname)) return section.id
  }
  return null
}

export function AppLayout() {
  const { appId, setApp, collapsed, toggleCollapsed, mobileNav, setMobileNav, theme, toggleTheme, toast, showToast, clearToast } = useUI()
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
  const [expanded, setExpanded] = useState<string>(() => activeSectionId(location.pathname) || 'integration')

  useEffect(() => {
    const id = activeSectionId(location.pathname)
    if (id && navSections.some(s => s.id === id && s.children)) {
      setExpanded(id)
    }
  }, [location.pathname])

  const appsQ = useQuery({ queryKey: ['applications'], queryFn: api.listApplications, enabled: auth.live })
  const appInfo = useQuery({ queryKey: ['primary-application'], queryFn: api.getApplication, enabled: auth.live })
  const endpoints = useQuery({ queryKey: ['endpoints', appId], queryFn: () => api.endpoints(appId || 'primary'), enabled: auth.live })
  const unmapped = endpoints.data?.filter(item => item.status === 'Unmapped').length || 0
  const allApps = appsQ.data || []
  const selectedApp = allApps.find(a => a.id === appId || (appId === 'primary' && a.isPrimary))
  const appName = selectedApp?.name || appInfo.data?.name || 'Primary Application'
  const enfMode = selectedApp?.enforcementMode || appInfo.data?.enforcementMode || 'Disabled'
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
      <aside className={cn('fixed inset-y-0 left-0 z-40 flex flex-col border-r border-[#1d3555] bg-navy text-slate-300 transition-all duration-200', collapsed ? 'w-[72px]' : 'w-[276px]', mobileNav ? 'translate-x-0' : '-translate-x-full lg:translate-x-0')}>
        <Link to="/" className={cn('flex h-16 items-center border-b border-white/10', collapsed ? 'justify-center' : 'gap-3 px-5')} onClick={() => setMobileNav(false)}>
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-blue-600 text-white"><ShieldCheck size={19} /></div>
          {!collapsed && (
            <div className="leading-none">
              <span className="block text-[17px] font-extrabold tracking-tight text-white">nexyom<span className="text-cyan-400">.</span></span>
              <span className="mt-1 block text-[9px] font-bold uppercase tracking-[.19em] text-slate-400">Enterprise RBAC</span>
            </div>
          )}
        </Link>
        <div className="flex-1 overflow-y-auto px-3 py-5">
          <nav aria-label="Primary navigation" className="space-y-1.5">
            {navSections.map(section => {
              const Icon = section.icon
              if (!section.children) {
                return (
                  <NavLink
                    key={section.id}
                    to={section.path!}
                    end={section.path === '/'}
                    title={collapsed ? section.label : undefined}
                    onClick={() => setMobileNav(false)}
                    className={({ isActive }) =>
                      cn(
                        'flex h-10 items-center gap-3 rounded-xl px-3.5 text-[14px] font-medium transition-colors',
                        isActive
                          ? 'bg-white/10 text-white'
                          : 'text-slate-300 hover:bg-white/5 hover:text-white',
                        collapsed && 'justify-center px-0',
                      )
                    }
                  >
                    <Icon size={18} strokeWidth={1.75} className="shrink-0" />
                    {!collapsed && <span className="truncate">{section.label}</span>}
                  </NavLink>
                )
              }

              const isOpen = expanded === section.id
              const hasActiveChild = section.children.some(child => child.path === location.pathname)

              return (
                <div
                  key={section.id}
                  className={cn(
                    'rounded-xl transition-colors',
                    isOpen && !collapsed ? 'border border-white/10 bg-black/25 pb-2.5' : '',
                  )}
                >
                  <button
                    type="button"
                    aria-expanded={isOpen}
                    title={collapsed ? section.label : undefined}
                    onClick={() => {
                      if (collapsed) {
                        navigate(section.children![0].path)
                        setMobileNav(false)
                        return
                      }
                      setExpanded(prev => (prev === section.id ? '' : section.id))
                    }}
                    className={cn(
                      'flex h-10 w-full items-center gap-3 rounded-xl px-3.5 text-left text-[14px] transition-colors',
                      isOpen || hasActiveChild
                        ? 'font-semibold text-white'
                        : 'font-medium text-slate-300 hover:bg-white/5 hover:text-white',
                      collapsed && 'justify-center px-0',
                    )}
                  >
                    <Icon size={18} strokeWidth={1.75} className="shrink-0" />
                    {!collapsed && (
                      <>
                        <span className="flex-1 truncate">{section.label}</span>
                        <ChevronDown
                          size={16}
                          className={cn('shrink-0 text-slate-400 transition-transform duration-200', isOpen ? 'rotate-0 text-white' : '-rotate-90')}
                        />
                      </>
                    )}
                  </button>
                  {isOpen && !collapsed && (
                    <div className="mt-1 space-y-0.5 px-2">
                      {section.children.map(child => (
                        <NavLink
                          key={child.path}
                          to={child.path}
                          onClick={() => setMobileNav(false)}
                          className={({ isActive }) =>
                            cn(
                              'flex h-9 items-center rounded-lg pl-9 pr-3 text-[13.5px] transition-colors',
                              isActive
                                ? 'bg-white/10 font-medium text-white'
                                : 'text-slate-300 hover:bg-white/5 hover:text-white',
                            )
                          }
                        >
                          <span className="truncate">{child.label}</span>
                        </NavLink>
                      ))}
                    </div>
                  )}
                </div>
              )
            })}
          </nav>
        </div>
        <div className="mt-auto border-t border-white/10 p-3">
          <button className={cn('flex w-full items-center gap-3 rounded-md px-3 py-2 text-left text-xs text-slate-400 hover:bg-white/5 hover:text-white', collapsed && 'justify-center px-0')} onClick={toggleCollapsed}>
            <PanelLeftClose size={16} />
            {!collapsed && 'Collapse sidebar'}
          </button>
        </div>
      </aside>
      <div className={cn('transition-[margin] duration-200', collapsed ? 'lg:ml-[72px]' : 'lg:ml-[276px]')}>
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-slate-200 bg-white/95 px-4 backdrop-blur dark:border-slate-700 dark:bg-[#101d31]/95 sm:px-7">
          <div className="flex min-w-0 items-center gap-3">
            <Button size="icon" variant="ghost" className="lg:hidden" onClick={() => setMobileNav(true)} aria-label="Open navigation"><Menu size={20} /></Button>
            {auth.live && allApps.length > 0 ? (
              <div className="flex items-center gap-1.5 rounded-md border border-slate-200 bg-slate-50 px-2 py-1 dark:border-slate-700 dark:bg-[#14233a]">
                <LayoutGrid size={14} className="shrink-0 text-blue-600" />
                <select
                  aria-label="Switch active application"
                  className="max-w-[190px] bg-transparent text-xs font-semibold text-slate-800 outline-none dark:text-white"
                  value={selectedApp?.id || appId}
                  onChange={e => {
                    const nextId = e.target.value
                    setApp(nextId)
                    queryClient.cancelQueries({ predicate: q => q.queryKey[0] !== 'applications' && q.queryKey[0] !== 'identity-mode' })
                    queryClient.removeQueries({ predicate: q => q.queryKey[0] !== 'applications' && q.queryKey[0] !== 'identity-mode' })
                    queryClient.invalidateQueries()
                    const nextApp = allApps.find(a => a.id === nextId)
                    if (nextApp) showToast(`Switched application to ${nextApp.name}`)
                  }}
                >
                  {allApps.map(a => (
                    <option key={a.id} value={a.id} className="text-slate-900">
                      {a.name} ({a.status})
                    </option>
                  ))}
                </select>
              </div>
            ) : (
              <Link to="/applications" className="flex items-center gap-2 rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-semibold text-slate-800 hover:border-blue-300 dark:border-slate-700 dark:bg-[#14233a] dark:text-white">
                <LayoutGrid size={14} className="text-blue-600" />
                <span className="max-w-[180px] truncate">{appName}</span>
              </Link>
            )}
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
        <p className="text-sm muted">Users, roles, permissions, policies, and settings will be erased. Append-only audit records, the database schema, and external identity accounts are preserved. A Keycloak bootstrap-admin role is required.</p>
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
