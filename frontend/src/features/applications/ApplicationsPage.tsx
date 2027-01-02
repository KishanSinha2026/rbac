import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { Database, Layers, Plus, Power, RefreshCw, ShieldCheck } from 'lucide-react'
import { api } from '../../lib/api'
import { useUI } from '../../app/store'
import { Badge, Button, Dialog, EmptyState, ErrorState, Field, Loading, PageHeading, statusTone } from '../../components/ui'

export function ApplicationsPage() {
  const { appId, setApp, showToast } = useUI()
  const qc = useQueryClient()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const [deactivating, setDeactivating] = useState<{ id: string; name: string } | null>(null)
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [description, setDescription] = useState('')
  const [environment, setEnvironment] = useState<'Development' | 'Staging' | 'Production'>('Development')
  const [backendBaseUrl, setBackendBaseUrl] = useState('')
  const [backendFramework, setBackendFramework] = useState('FastAPI')
  const [integrationMethod, setIntegrationMethod] = useState<'Middleware' | 'Gateway'>('Middleware')
  const [isolatedDatabase, setIsolatedDatabase] = useState(true)

  const appsQ = useQuery({
    queryKey: ['applications'],
    queryFn: api.listApplications,
    refetchInterval: query => {
      const list = query.state.data || []
      return list.some(a => a.database?.status === 'Pending' || a.database?.status === 'Provisioning') ? 1500 : false
    },
  })

  const createApp = useMutation({
    mutationFn: () =>
      api.createApplication({
        name: name.trim(),
        slug: slug.trim() || undefined,
        description: description.trim(),
        type: 'Internal',
        isolatedDatabase,
        config: {
          url: '',
          clientId: '',
          environment,
          backendBaseUrl: backendBaseUrl.trim(),
          backendFramework,
          integrationMethod,
          healthCheckEndpoint: '/health/live',
        },
      }),
    onSuccess: created => {
      qc.invalidateQueries({ queryKey: ['applications'] })
      setOpen(false)
      setName('')
      setSlug('')
      setDescription('')
      setBackendBaseUrl('')
      setApp(created.id)
      qc.invalidateQueries()
      const dbStatus = created.database?.status || 'Pending'
      if (dbStatus === 'Ready') {
        showToast(`Registered '${created.name}' (${created.database?.isolated ? 'isolated PostgreSQL DB Ready' : 'shared DB Ready'})`)
      } else {
        showToast(`Registered '${created.name}' · database status: ${dbStatus}`)
      }
    },
    onError: (err: Error) => showToast(err.message),
  })

  const migrateAll = useMutation({
    mutationFn: api.migrateAllApplications,
    onSuccess: res => {
      qc.invalidateQueries({ queryKey: ['applications'] })
      const statuses = res.results.map(r => String((r as { status?: string }).status || 'Unknown'))
      const readyCount = statuses.filter(s => s === 'Ready').length
      const pendingCount = statuses.filter(s => s === 'Pending' || s === 'Provisioning').length
      const failedCount = statuses.filter(s => s === 'Failed').length
      if (failedCount > 0) {
        showToast(`Migration status: ${readyCount} Ready, ${pendingCount} queued, ${failedCount} Failed`)
      } else if (pendingCount > 0) {
        showToast(`Queued ${pendingCount} migration(s) for provisioning worker (${readyCount} already Ready)`)
      } else {
        showToast(`Verified ${readyCount} application database(s) Ready at head`)
      }
    },
    onError: (err: Error) => showToast(err.message),
  })

  const deactivate = useMutation({
    mutationFn: (id: string) => api.deactivateApplication(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['applications'] })
      setDeactivating(null)
      showToast('Application deactivated and authz cache invalidated')
    },
    onError: (err: Error) => showToast(err.message),
  })

  const activate = useMutation({
    mutationFn: (id: string) => api.activateApplication(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['applications'] })
      showToast('Application reactivated')
    },
    onError: (err: Error) => showToast(err.message),
  })

  const apps = appsQ.data || []

  return (
    <>
      <PageHeading
        eyebrow="Multi-application control plane"
        title="Applications"
        description="Register, isolate, migrate, and manage multiple applications (such as provAI and nexyomAI). Each application maintains its own roles, permissions, scopes, policies, and PostgreSQL database."
        action={
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => migrateAll.mutate()} disabled={migrateAll.isPending}>
              <RefreshCw size={15} className={migrateAll.isPending ? 'animate-spin' : ''} />
              {migrateAll.isPending ? 'Migrating...' : 'Migrate all DBs'}
            </Button>
            <Button variant="primary" onClick={() => setOpen(true)}>
              <Plus size={16} /> Register application
            </Button>
          </div>
        }
      />

      {appsQ.isLoading ? (
        <Loading />
      ) : appsQ.isError ? (
        <ErrorState message={appsQ.error.message} retry={() => appsQ.refetch()} />
      ) : apps.length === 0 ? (
        <EmptyState
          icon={Layers}
          title="No applications registered"
          description="Register your first application to provision its isolated RBAC database."
          action={<Button variant="primary" onClick={() => setOpen(true)}><Plus size={15} /> Register application</Button>}
        />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {apps.map(app => {
            const isSelected = app.id === appId || (appId === 'primary' && app.isPrimary)
            return (
              <div
                key={app.id}
                className={`surface rounded-xl p-5 transition ${isSelected ? 'ring-2 ring-blue-500' : ''}`}
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="truncate text-base font-bold text-slate-900 dark:text-white">{app.name}</h3>
                      <Badge tone={statusTone(app.status)}>{app.status}</Badge>
                      <Badge tone={app.enforcementMode === 'Enforced' ? 'success' : app.enforcementMode === 'Shadow' ? 'warning' : 'neutral'}>
                        {app.enforcementMode}
                      </Badge>
                    </div>
                    <p className="mt-1 text-xs font-mono muted">slug: {app.slug} · id: {app.id.slice(0, 8)}</p>
                    {app.description && <p className="mt-2 text-xs muted">{app.description}</p>}
                  </div>
                  {isSelected && <Badge tone="info">Active</Badge>}
                </div>

                <div className="mt-4 grid grid-cols-4 gap-2 rounded-lg bg-slate-50 p-3 text-center text-xs dark:bg-[#14233a]">
                  <div><span className="block font-bold tabular-nums">{app.counts?.users ?? 0}</span><span className="muted">Users</span></div>
                  <div><span className="block font-bold tabular-nums">{app.counts?.roles ?? 0}</span><span className="muted">Roles</span></div>
                  <div><span className="block font-bold tabular-nums">{app.counts?.endpointsMapped ?? 0}/{app.counts?.endpoints ?? 0}</span><span className="muted">APIs</span></div>
                  <div><span className="block font-bold tabular-nums">{app.counts?.policies ?? 0}</span><span className="muted">Policies</span></div>
                </div>

                <div className="mt-3 flex flex-wrap items-center gap-3 text-[11px] muted">
                  <span className="inline-flex items-center gap-1"><Database size={12} /> {app.database?.name || 'Pending'} ({app.database?.status})</span>
                  <span>rev: <code>{app.database?.migrationRevision || '—'}</code></span>
                  {app.database?.isolated && <Badge tone="success">Isolated DB</Badge>}
                  <span className="inline-flex items-center gap-1"><ShieldCheck size={12} /> {app.linkedIdentityProviderCount} IdP(s)</span>
                </div>

                <div className="mt-4 flex flex-wrap justify-between gap-2 border-t border-slate-100 pt-3 dark:border-slate-700">
                  <div className="flex gap-2">
                    <Button
                      size="sm"
                      variant={isSelected ? 'primary' : 'secondary'}
                      onClick={() => {
                        setApp(app.id)
                        qc.invalidateQueries()
                        showToast(`Switched workspace to ${app.name}`)
                      }}
                    >
                      {isSelected ? 'Selected' : 'Switch to app'}
                    </Button>
                    <Button
                      size="sm"
                      onClick={() => {
                        setApp(app.id)
                        qc.invalidateQueries()
                        navigate('/setup')
                      }}
                    >
                      Onboarding
                    </Button>
                  </div>
                  {app.status === 'Paused' ? (
                    <Button size="sm" onClick={() => activate.mutate(app.id)} disabled={activate.isPending}>
                      <Power size={13} /> Activate
                    </Button>
                  ) : (
                    <Button size="sm" variant="danger" onClick={() => setDeactivating({ id: app.id, name: app.name })}>
                      <Power size={13} /> Deactivate
                    </Button>
                  )}
                </div>
              </div>
            )
          })}
        </div>
      )}

      <Dialog
        open={open}
        onOpenChange={setOpen}
        title="Register new application"
        description="Creates a dedicated RBAC workspace and provisions an isolated PostgreSQL database."
        footer={
          <>
            <Button onClick={() => setOpen(false)}>Cancel</Button>
            <Button
              variant="primary"
              disabled={createApp.isPending || name.trim().length < 2}
              onClick={() => createApp.mutate()}
            >
              {createApp.isPending ? 'Provisioning...' : 'Register & Provision DB'}
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Application name">
              <input className="field" placeholder="e.g. provAI" value={name} onChange={e => setName(e.target.value)} />
            </Field>
            <Field label="Slug (optional)">
              <input className="field" placeholder="provai" value={slug} onChange={e => setSlug(e.target.value)} />
            </Field>
          </div>
          <Field label="Description">
            <textarea className="textarea" placeholder="Purpose and isolation boundary" value={description} onChange={e => setDescription(e.target.value)} />
          </Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Environment">
              <select className="field" value={environment} onChange={e => setEnvironment(e.target.value as 'Development' | 'Staging' | 'Production')}>
                <option>Development</option><option>Staging</option><option>Production</option>
              </select>
            </Field>
            <Field label="Framework">
              <select className="field" value={backendFramework} onChange={e => setBackendFramework(e.target.value)}>
                <option>FastAPI</option><option>Express.js</option><option>Django</option><option>Flask</option><option>Spring Boot</option><option>ASP.NET Core</option>
              </select>
            </Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Backend Base URL (optional)">
              <input className="field" placeholder="http://localhost:9000" value={backendBaseUrl} onChange={e => setBackendBaseUrl(e.target.value)} />
            </Field>
            <Field label="Integration method">
              <select className="field" value={integrationMethod} onChange={e => setIntegrationMethod(e.target.value as 'Middleware' | 'Gateway')}>
                <option>Middleware</option><option>Gateway</option>
              </select>
            </Field>
          </div>
          <label className="flex items-center gap-2 text-xs">
            <input type="checkbox" checked={isolatedDatabase} onChange={e => setIsolatedDatabase(e.target.checked)} className="accent-blue-600" />
            Provision a dedicated isolated PostgreSQL database (recommended)
          </label>
        </div>
      </Dialog>

      <Dialog
        open={!!deactivating}
        onOpenChange={() => setDeactivating(null)}
        title={`Deactivate ${deactivating?.name || 'application'}?`}
        description="Enforcement will be disabled and cached decisions invalidated immediately."
        footer={
          <>
            <Button onClick={() => setDeactivating(null)}>Cancel</Button>
            <Button variant="danger" disabled={deactivate.isPending} onClick={() => deactivating && deactivate.mutate(deactivating.id)}>
              {deactivate.isPending ? 'Deactivating...' : 'Confirm deactivate'}
            </Button>
          </>
        }
      >
        <p className="text-sm muted">Historical append-only audit logs and database records are preserved. You can reactivate this application later.</p>
      </Dialog>
    </>
  )
}
