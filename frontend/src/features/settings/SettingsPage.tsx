import { useEffect, useState } from 'react'
import {
  Bell,
  BookOpen,
  Cloud,
  GitBranch,
  Layers,
  LockKeyhole,
  RefreshCw,
  Save,
  ShieldCheck,
  SlidersHorizontal,
} from 'lucide-react'
import { Badge, Button, Field, PageHeading } from '../../components/ui'
import { useUI } from '../../app/store'
import { api } from '../../lib/api'
import { auth } from '../../lib/auth'
import { ExternalConnectionsSection } from './ExternalConnectionsSection'

type Settings = {
  organization: string
  region: string
  defaultDecision: string
  sessionMinutes: string
  syncFrequency: string
  emailAlerts: boolean
  auditRetention: string
}

const defaults: Settings = {
  organization: 'Nexyom',
  region: 'US East',
  defaultDecision: 'Deny',
  sessionMinutes: '60',
  syncFrequency: 'Hourly',
  emailAlerts: true,
  auditRetention: '90 days',
}

function readSettings(): Settings {
  try {
    return { ...defaults, ...JSON.parse(localStorage.getItem('nexyom-settings') || '{}') }
  } catch {
    return defaults
  }
}

const platformNav = [
  { icon: SlidersHorizontal, label: 'General', id: 'general' },
  { icon: LockKeyhole, label: 'Security', id: 'security' },
  { icon: RefreshCw, label: 'Synchronization', id: 'sync' },
  { icon: Bell, label: 'Notifications', id: 'notifications' },
]

const integrationNav = [
  { icon: GitBranch, label: 'GitHub', id: 'github' },
  { icon: Layers, label: 'Jira', id: 'jira' },
  { icon: BookOpen, label: 'Confluence', id: 'confluence' },
  { icon: Cloud, label: 'AWS Access', id: 'aws' },
]

export function SettingsPage() {
  const { showToast } = useUI()
  const [settings, setSettings] = useState<Settings>(readSettings)
  const [saved, setSaved] = useState(true)

  useEffect(() => {
    if (auth.live) {
      api
        .settings()
        .then(value => setSettings({ ...defaults, ...value, sessionMinutes: String(value.sessionMinutes || 60) } as Settings))
        .catch((error: Error) => showToast(error.message))
    }
  }, [showToast])

  const update = <K extends keyof Settings>(key: K, value: Settings[K]) => {
    setSettings(current => ({ ...current, [key]: value }))
    setSaved(false)
  }

  async function save() {
    try {
      if (auth.live) await api.saveSettings({ ...settings, sessionMinutes: Number(settings.sessionMinutes) })
      else localStorage.setItem('nexyom-settings', JSON.stringify(settings))
      setSaved(true)
      showToast('Platform settings saved')
    } catch (error) {
      showToast(error instanceof Error ? error.message : 'Unable to save settings')
    }
  }

  return (
    <>
      <PageHeading
        eyebrow="Operations"
        title="Platform Settings"
        description="Set platform defaults for governance, synchronization, notifications, and external integrations."
        action={
          <Button variant="primary" onClick={save} disabled={saved}>
            <Save size={15} />
            Save changes
          </Button>
        }
      />
      <div className="grid gap-5 xl:grid-cols-[220px_1fr]">
        <aside className="surface h-fit rounded-lg p-3 xl:sticky xl:top-6">
          <div className="space-y-1">
            {platformNav.map(item => (
              <a
                key={item.id}
                href={`#${item.id}`}
                className="flex items-center gap-3 rounded-md px-3 py-2 text-xs font-semibold text-slate-600 hover:bg-slate-50 hover:text-blue-600 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                <item.icon size={16} />
                {item.label}
              </a>
            ))}
          </div>
          <div className="my-3 border-t border-slate-100 pt-3 dark:border-slate-800">
            <p className="mb-1.5 px-3 text-[10px] font-bold uppercase tracking-wider muted">Integrations</p>
            <div className="space-y-1">
              {integrationNav.map(item => (
                <a
                  key={item.id}
                  href={`#${item.id}`}
                  className="flex items-center gap-3 rounded-md px-3 py-2 text-xs font-semibold text-slate-600 hover:bg-slate-50 hover:text-blue-600 dark:text-slate-300 dark:hover:bg-slate-800"
                >
                  <item.icon size={16} />
                  {item.label}
                </a>
              ))}
            </div>
          </div>
        </aside>

        <div className="space-y-5">
          <section id="general" className="surface rounded-lg p-6">
            <div className="mb-5 flex items-center gap-3">
              <SlidersHorizontal size={18} className="text-blue-600" />
              <div>
                <h2 className="text-sm font-bold">General</h2>
                <p className="text-xs muted">Organization and deployment preferences</p>
              </div>
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Organization name">
                <input className="field" value={settings.organization} onChange={event => update('organization', event.target.value)} />
              </Field>
              <Field label="Primary region">
                <select className="field" value={settings.region} onChange={event => update('region', event.target.value)}>
                  <option>US East</option>
                  <option>US West</option>
                  <option>EU West</option>
                  <option>Asia Pacific</option>
                </select>
              </Field>
            </div>
          </section>

          <section id="security" className="surface rounded-lg p-6">
            <div className="mb-5 flex items-center gap-3">
              <LockKeyhole size={18} className="text-blue-600" />
              <div>
                <h2 className="text-sm font-bold">Security</h2>
                <p className="text-xs muted">Authorization defaults and audit retention</p>
              </div>
            </div>
            <div className="grid gap-4 sm:grid-cols-3">
              <Field label="Default decision" hint="Applied when no policy matches">
                <select className="field" value={settings.defaultDecision} onChange={event => update('defaultDecision', event.target.value)}>
                  <option>Deny</option>
                </select>
              </Field>
              <Field label="Admin session (minutes)">
                <input
                  type="number"
                  min="5"
                  max="1440"
                  className="field"
                  value={settings.sessionMinutes}
                  onChange={event => update('sessionMinutes', event.target.value)}
                />
              </Field>
              <Field label="Audit retention">
                <select className="field" value={settings.auditRetention} onChange={event => update('auditRetention', event.target.value)}>
                  <option>30 days</option>
                  <option>90 days</option>
                  <option>180 days</option>
                  <option>365 days</option>
                </select>
              </Field>
            </div>
          </section>

          <section id="sync" className="surface rounded-lg p-6">
            <div className="mb-5 flex items-center gap-3">
              <RefreshCw size={18} className="text-blue-600" />
              <div>
                <h2 className="text-sm font-bold">Directory synchronization</h2>
                <p className="text-xs muted">Default schedule for connected identity sources</p>
              </div>
            </div>
            <div className="max-w-xs">
              <Field label="Sync frequency">
                <select className="field" value={settings.syncFrequency} onChange={event => update('syncFrequency', event.target.value)}>
                  <option>Every 15 minutes</option>
                  <option>Hourly</option>
                  <option>Daily</option>
                  <option>Manual</option>
                </select>
              </Field>
            </div>
          </section>

          <section id="notifications" className="surface rounded-lg p-6">
            <div className="mb-5 flex items-center gap-3">
              <Bell size={18} className="text-blue-600" />
              <div>
                <h2 className="text-sm font-bold">Notifications</h2>
                <p className="text-xs muted">Operational alert preferences</p>
              </div>
            </div>
            <label className="flex cursor-pointer items-center justify-between gap-3">
              <span>
                <span className="block text-xs font-semibold">Email security alerts</span>
                <span className="mt-1 block text-xs muted">Notify platform administrators about unusual deny rates and sync errors.</span>
              </span>
              <input
                type="checkbox"
                className="h-4 w-4 accent-blue-600"
                checked={settings.emailAlerts}
                onChange={event => update('emailAlerts', event.target.checked)}
              />
            </label>
          </section>

          <div className="flex items-center justify-between text-xs muted">
            <span>
              <ShieldCheck size={14} className="mr-1 inline text-blue-600" />
              Settings are saved through the selected API mode.
            </span>
            <Badge tone={saved ? 'success' : 'warning'}>{saved ? 'Saved' : 'Unsaved changes'}</Badge>
          </div>

          <ExternalConnectionsSection />
        </div>
      </div>
    </>
  )
}
