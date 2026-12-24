import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  BookOpen,
  Check,
  CheckCircle2,
  ChevronDown,
  Cloud,
  GitBranch,
  KeyRound,
  Layers,
  Loader2,
  Save,
  Search,
  Trash2,
  XCircle,
  Zap,
} from 'lucide-react'
import { Badge, Button, Dialog, Field } from '../../components/ui'
import { useUI } from '../../app/store'
import { api } from '../../lib/api'
import type { ExternalConnectionProvider, ExternalConnectionRecord } from '../../lib/types'

interface AwsRegionOption {
  code: string
  label: string
  group: string
}

const AWS_REGIONS: AwsRegionOption[] = [
  // North America
  { code: 'us-east-1', label: 'US East (N. Virginia)', group: 'North America' },
  { code: 'us-east-2', label: 'US East (Ohio)', group: 'North America' },
  { code: 'us-west-1', label: 'US West (N. California)', group: 'North America' },
  { code: 'us-west-2', label: 'US West (Oregon)', group: 'North America' },
  { code: 'ca-central-1', label: 'Canada (Central)', group: 'North America' },
  { code: 'ca-west-1', label: 'Canada West (Calgary)', group: 'North America' },
  { code: 'mx-central-1', label: 'Mexico (Central)', group: 'North America' },
  // South America
  { code: 'sa-east-1', label: 'South America (São Paulo)', group: 'South America' },
  // Europe
  { code: 'eu-central-1', label: 'Europe (Frankfurt)', group: 'Europe' },
  { code: 'eu-central-2', label: 'Europe (Zurich)', group: 'Europe' },
  { code: 'eu-west-1', label: 'Europe (Ireland)', group: 'Europe' },
  { code: 'eu-west-2', label: 'Europe (London)', group: 'Europe' },
  { code: 'eu-west-3', label: 'Europe (Paris)', group: 'Europe' },
  { code: 'eu-south-1', label: 'Europe (Milan)', group: 'Europe' },
  { code: 'eu-south-2', label: 'Europe (Spain)', group: 'Europe' },
  { code: 'eu-north-1', label: 'Europe (Stockholm)', group: 'Europe' },
  // Middle East & Africa
  { code: 'il-central-1', label: 'Israel (Tel Aviv)', group: 'Middle East & Africa' },
  { code: 'me-south-1', label: 'Middle East (Bahrain)', group: 'Middle East & Africa' },
  { code: 'me-central-1', label: 'Middle East (UAE)', group: 'Middle East & Africa' },
  { code: 'af-south-1', label: 'Africa (Cape Town)', group: 'Middle East & Africa' },
  // Asia Pacific
  { code: 'ap-south-1', label: 'Asia Pacific (Mumbai, India)', group: 'Asia Pacific' },
  { code: 'ap-south-2', label: 'Asia Pacific (Hyderabad, India)', group: 'Asia Pacific' },
  { code: 'ap-southeast-1', label: 'Asia Pacific (Singapore)', group: 'Asia Pacific' },
  { code: 'ap-southeast-2', label: 'Asia Pacific (Sydney)', group: 'Asia Pacific' },
  { code: 'ap-southeast-3', label: 'Asia Pacific (Jakarta)', group: 'Asia Pacific' },
  { code: 'ap-southeast-4', label: 'Asia Pacific (Melbourne)', group: 'Asia Pacific' },
  { code: 'ap-southeast-5', label: 'Asia Pacific (Malaysia)', group: 'Asia Pacific' },
  { code: 'ap-southeast-6', label: 'Asia Pacific (New Zealand)', group: 'Asia Pacific' },
  { code: 'ap-southeast-7', label: 'Asia Pacific (Thailand)', group: 'Asia Pacific' },
  { code: 'ap-northeast-1', label: 'Asia Pacific (Tokyo)', group: 'Asia Pacific' },
  { code: 'ap-northeast-2', label: 'Asia Pacific (Seoul)', group: 'Asia Pacific' },
  { code: 'ap-northeast-3', label: 'Asia Pacific (Osaka)', group: 'Asia Pacific' },
  { code: 'ap-east-1', label: 'Asia Pacific (Hong Kong)', group: 'Asia Pacific' },
  { code: 'ap-east-2', label: 'Asia Pacific (Taipei)', group: 'Asia Pacific' },
  // GovCloud
  { code: 'us-gov-east-1', label: 'AWS GovCloud (US-East)', group: 'GovCloud' },
  { code: 'us-gov-west-1', label: 'AWS GovCloud (US-West)', group: 'GovCloud' },
  // China
  { code: 'cn-north-1', label: 'China (Beijing)', group: 'China' },
  { code: 'cn-northwest-1', label: 'China (Ningxia)', group: 'China' },
]

function AwsRegionPicker({ value, onChange }: { value: string; onChange: (code: string) => void }) {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const containerRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    if (!open) return
    const handleClickOutside = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false)
      }
    }
    const handleEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setOpen(false)
    }
    document.addEventListener('mousedown', handleClickOutside)
    document.addEventListener('keydown', handleEscape)
    inputRef.current?.focus()
    return () => {
      document.removeEventListener('mousedown', handleClickOutside)
      document.removeEventListener('keydown', handleEscape)
    }
  }, [open])

  const selected = AWS_REGIONS.find(r => r.code === value)
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return AWS_REGIONS
    return AWS_REGIONS.filter(r =>
      r.code.toLowerCase().includes(q) ||
      r.label.toLowerCase().includes(q) ||
      r.group.toLowerCase().includes(q),
    )
  }, [query])

  return (
    <div ref={containerRef} className="relative">
      <button
        type="button"
        onClick={() => { setOpen(curr => !curr); setQuery('') }}
        className="field flex w-full items-center justify-between gap-2 text-left"
        aria-haspopup="listbox"
        aria-expanded={open}
      >
        <span className="truncate text-xs">
          <span className="font-mono font-semibold">{value}</span>
          {selected && <span className="ml-2 muted">— {selected.label}</span>}
        </span>
        <ChevronDown size={14} className={`shrink-0 text-slate-400 transition ${open ? 'rotate-180' : ''}`} />
      </button>

      {open && (
        <div className="absolute left-0 right-0 z-50 mt-1 overflow-hidden rounded-lg border border-slate-200 bg-white shadow-xl dark:border-slate-700 dark:bg-[#0f1d32]">
          <div className="flex items-center gap-2 border-b border-slate-200 px-3 py-2 dark:border-slate-700">
            <Search size={14} className="shrink-0 text-slate-400" />
            <input
              ref={inputRef}
              type="text"
              className="w-full bg-transparent text-xs outline-none placeholder:text-slate-400"
              placeholder="Search code or location (e.g. mumbai, eu-, gov)..."
              value={query}
              onChange={e => setQuery(e.target.value)}
            />
            <span className="shrink-0 text-[10px] font-medium muted">{filtered.length}/{AWS_REGIONS.length}</span>
          </div>
          <div role="listbox" className="max-h-64 overflow-y-auto p-1">
            {filtered.length === 0 ? (
              <p className="px-3 py-4 text-center text-xs muted">No matching AWS region found.</p>
            ) : (
              filtered.map(region => {
                const active = region.code === value
                return (
                  <button
                    key={region.code}
                    type="button"
                    role="option"
                    aria-selected={active}
                    onClick={() => { onChange(region.code); setOpen(false); setQuery('') }}
                    className={`flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left text-xs transition ${
                      active
                        ? 'bg-blue-600 text-white'
                        : 'hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                  >
                    <div className="min-w-0 truncate">
                      <span className="font-mono font-semibold">{region.code}</span>
                      <span className={`ml-2 ${active ? 'text-blue-100' : 'muted'}`}>{region.label}</span>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      <span className={`text-[10px] ${active ? 'text-blue-100' : 'muted'}`}>{region.group}</span>
                      {active && <Check size={13} />}
                    </div>
                  </button>
                )
              })
            )}
          </div>
        </div>
      )}
    </div>
  )
}

const PROVIDER_META: Record<
  ExternalConnectionProvider,
  {
    title: string
    subtitle: string
    icon: typeof GitBranch
    docsHint: string
  }
> = {
  github: {
    title: 'GitHub Connection',
    subtitle: 'Connect GitHub.com or GitHub Enterprise Server with an encrypted personal access token.',
    icon: GitBranch,
    docsHint: 'Token needs read access to user profile and any configured organization or repository.',
  },
  jira: {
    title: 'Jira Connection',
    subtitle: 'Connect Atlassian Jira Cloud or Jira Server / Data Center for issue and project verification.',
    icon: Layers,
    docsHint: 'Cloud uses account email + API token; Server/DC uses a personal access token (or email + password).',
  },
  confluence: {
    title: 'Confluence Connection',
    subtitle: 'Connect Atlassian Confluence Cloud or Server / Data Center for documentation space access.',
    icon: BookOpen,
    docsHint: 'For Confluence Cloud, include /wiki in the base URL (for example https://company.atlassian.net/wiki).',
  },
  aws: {
    title: 'AWS Access',
    subtitle: 'Configure encrypted AWS credentials or IAM Role assumption verified through AWS STS.',
    icon: Cloud,
    docsHint: 'Verified via AWS SigV4 STS GetCallerIdentity (and AssumeRole when configured).',
  },
}

const DEFAULT_RECORDS: Record<ExternalConnectionProvider, ExternalConnectionRecord> = {
  github: {
    provider: 'github',
    configured: false,
    enabled: false,
    baseUrl: 'https://api.github.com',
    verifyTls: true,
    config: { organization: '', repository: '' },
    secrets: { hasAccessToken: false, hasWebhookSecret: false },
    lastTestDetails: {},
  },
  jira: {
    provider: 'jira',
    configured: false,
    enabled: false,
    baseUrl: '',
    verifyTls: true,
    config: { deploymentType: 'cloud', email: '', projectKey: '' },
    secrets: { hasApiToken: false },
    lastTestDetails: {},
  },
  confluence: {
    provider: 'confluence',
    configured: false,
    enabled: false,
    baseUrl: '',
    verifyTls: true,
    config: { deploymentType: 'cloud', email: '', spaceKey: '' },
    secrets: { hasApiToken: false },
    lastTestDetails: {},
  },
  aws: {
    provider: 'aws',
    configured: false,
    enabled: false,
    baseUrl: '',
    verifyTls: true,
    config: { authMethod: 'access_key', region: 'us-east-1', roleArn: '', accountId: '' },
    secrets: { hasAccessKeyId: false, accessKeyIdHint: '', hasSecretAccessKey: false, hasSessionToken: false, hasExternalId: false },
    lastTestDetails: {},
  },
}

function statusBadge(record: ExternalConnectionRecord) {
  if (record.lastTestStatus === 'Failed') {
    return <Badge tone="danger">Connection failed</Badge>
  }
  if (record.lastTestStatus === 'Success') {
    return record.enabled ? <Badge tone="success">Connected</Badge> : <Badge tone="neutral">Connected (disabled)</Badge>
  }
  if (record.configured) {
    return <Badge tone="info">Configured</Badge>
  }
  return <Badge tone="neutral">Not connected</Badge>
}

function detailChips(provider: ExternalConnectionProvider, details?: Record<string, unknown>): string[] {
  if (!details) return []
  if (provider === 'github') {
    return [
      details.login ? `User: @${String(details.login)}` : '',
      details.organization ? `Org: ${String(details.organization)}` : '',
      details.repository ? `Repo: ${String(details.repository)}` : '',
      details.defaultBranch ? `Branch: ${String(details.defaultBranch)}` : '',
      Array.isArray(details.scopes) && details.scopes.length ? `Scopes: ${details.scopes.join(', ')}` : '',
    ].filter(Boolean)
  }
  if (provider === 'jira') {
    return [
      details.displayName ? `Account: ${String(details.displayName)}` : '',
      details.apiVersion ? `API: ${String(details.apiVersion)}` : '',
      details.projectKey ? `Project: ${String(details.projectKey)}${details.projectName ? ` (${String(details.projectName)})` : ''}` : '',
    ].filter(Boolean)
  }
  if (provider === 'confluence') {
    return [
      details.displayName ? `Account: ${String(details.displayName)}` : '',
      details.spaceKey ? `Space: ${String(details.spaceKey)}${details.spaceName ? ` (${String(details.spaceName)})` : ''}` : '',
    ].filter(Boolean)
  }
  if (provider === 'aws') {
    return [
      details.accountId ? `Account: ${String(details.accountId)}` : '',
      details.region ? `Region: ${String(details.region)}` : '',
      details.assumedRole ? 'Mode: AssumeRole' : '',
      details.arn ? `ARN: ${String(details.arn)}` : '',
    ].filter(Boolean)
  }
  return []
}

function SecretLabel({ text, saved, hint }: { text: string; saved?: boolean; hint?: string }) {
  return (
    <span className="inline-flex items-center gap-2">
      <span>{text}</span>
      {saved && <Badge tone="success">{hint ? `Saved (${hint})` : 'Saved'}</Badge>}
    </span>
  )
}

interface ConnectionCardProps {
  record: ExternalConnectionRecord
  onUpdated: (next: ExternalConnectionRecord) => void
}

function ConnectionCard({ record, onUpdated }: ConnectionCardProps) {
  const { showToast } = useUI()
  const meta = PROVIDER_META[record.provider]
  const Icon = meta.icon

  const [enabled, setEnabled] = useState(record.enabled)
  const [baseUrl, setBaseUrl] = useState(record.baseUrl)
  const [verifyTls, setVerifyTls] = useState(record.verifyTls)
  const [config, setConfig] = useState<Record<string, string>>(record.config)
  const [secrets, setSecrets] = useState<Record<string, string>>({})
  const [dirty, setDirty] = useState(false)
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)
  const [disconnecting, setDisconnecting] = useState(false)
  const [confirmOpen, setConfirmOpen] = useState(false)
  const [inlineError, setInlineError] = useState<string | null>(null)

  useEffect(() => {
    setEnabled(record.enabled)
    setBaseUrl(record.baseUrl)
    setVerifyTls(record.verifyTls)
    setConfig(record.config)
    setSecrets({})
    setDirty(false)
    setInlineError(null)
  }, [record])

  const updateConfig = (key: string, value: string) => {
    setConfig(curr => ({ ...curr, [key]: value }))
    setDirty(true)
    setInlineError(null)
  }

  const updateSecret = (key: string, value: string) => {
    setSecrets(curr => ({ ...curr, [key]: value }))
    setDirty(true)
    setInlineError(null)
  }

  async function handleSave() {
    setSaving(true)
    setInlineError(null)
    try {
      const updated = await api.saveConnection(record.provider, {
        enabled,
        baseUrl,
        verifyTls,
        config,
        secrets,
      })
      onUpdated(updated)
      showToast(`${meta.title} saved (secrets encrypted at rest)`)
    } catch (error) {
      const message = error instanceof Error ? error.message : `Unable to save ${meta.title}`
      setInlineError(message)
      showToast(message)
    } finally {
      setSaving(false)
    }
  }

  async function handleTest() {
    setTesting(true)
    setInlineError(null)
    try {
      const result = await api.testConnection(record.provider)
      onUpdated(result.connection)
      showToast(result.success ? `${meta.title} verified` : result.message)
    } catch (error) {
      const message = error instanceof Error ? error.message : `Unable to test ${meta.title}`
      setInlineError(message)
      showToast(message)
    } finally {
      setTesting(false)
    }
  }

  async function handleDisconnect() {
    setDisconnecting(true)
    setInlineError(null)
    try {
      const result = await api.disconnectConnection(record.provider)
      onUpdated(result.connection)
      setConfirmOpen(false)
      showToast(`${meta.title} disconnected and stored secrets removed`)
    } catch (error) {
      const message = error instanceof Error ? error.message : `Unable to disconnect ${meta.title}`
      setInlineError(message)
      showToast(message)
    } finally {
      setDisconnecting(false)
    }
  }

  const chips = detailChips(record.provider, record.lastTestDetails)
  const deploymentType = config.deploymentType || 'cloud'
  const awsAuthMethod = config.authMethod || 'access_key'

  return (
    <section id={record.provider} className="surface rounded-lg p-6">
      <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <div className="rounded-lg bg-blue-50 p-2 text-blue-600 dark:bg-blue-500/10 dark:text-blue-400">
            <Icon size={18} />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-sm font-bold">{meta.title}</h2>
              {statusBadge(record)}
              {dirty && <Badge tone="warning">Unsaved changes</Badge>}
            </div>
            <p className="mt-0.5 text-xs muted">{meta.subtitle}</p>
          </div>
        </div>
        <label className="flex cursor-pointer items-center gap-2 text-xs font-semibold">
          <input
            type="checkbox"
            className="h-4 w-4 accent-blue-600"
            checked={enabled}
            onChange={event => {
              setEnabled(event.target.checked)
              setDirty(true)
            }}
          />
          <span>Enabled</span>
        </label>
      </div>

      {record.provider === 'github' && (
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="GitHub API base URL" hint="Use https://api.github.com or your GitHub Enterprise /api/v3 URL">
            <input
              className="field"
              placeholder="https://api.github.com"
              value={baseUrl}
              onChange={event => {
                setBaseUrl(event.target.value)
                setDirty(true)
              }}
            />
          </Field>
          <Field
            label={<SecretLabel text="Personal access token" saved={record.secrets.hasAccessToken} />}
            hint="Stored encrypted; never displayed after saving"
          >
            <input
              type="password"
              autoComplete="new-password"
              className="field"
              placeholder={record.secrets.hasAccessToken ? 'Leave blank to keep saved token' : 'ghp_... or github_pat_...'}
              value={secrets.accessToken || ''}
              onChange={event => updateSecret('accessToken', event.target.value)}
            />
          </Field>
          <Field label="Organization (optional)" hint="Verified during connection test when set">
            <input
              className="field"
              placeholder="e.g. nexyom"
              value={config.organization || ''}
              onChange={event => updateConfig('organization', event.target.value)}
            />
          </Field>
          <Field label="Default repository (optional)" hint="Format: owner/repo">
            <input
              className="field"
              placeholder="e.g. nexyom/rbac"
              value={config.repository || ''}
              onChange={event => updateConfig('repository', event.target.value)}
            />
          </Field>
          <Field
            label={<SecretLabel text="Webhook secret (optional)" saved={record.secrets.hasWebhookSecret} />}
            hint="Optional HMAC secret for verifying inbound GitHub webhooks"
          >
            <input
              type="password"
              autoComplete="new-password"
              className="field"
              placeholder={record.secrets.hasWebhookSecret ? 'Leave blank to keep saved secret' : 'Enter webhook secret'}
              value={secrets.webhookSecret || ''}
              onChange={event => updateSecret('webhookSecret', event.target.value)}
            />
          </Field>
        </div>
      )}

      {record.provider === 'jira' && (
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Deployment type">
            <select
              className="field"
              value={deploymentType}
              onChange={event => updateConfig('deploymentType', event.target.value)}
            >
              <option value="cloud">Jira Cloud</option>
              <option value="server">Jira Server / Data Center</option>
            </select>
          </Field>
          <Field label="Jira base URL" hint={deploymentType === 'cloud' ? 'Example: https://your-org.atlassian.net' : 'Example: https://jira.internal.example.com'}>
            <input
              className="field"
              placeholder={deploymentType === 'cloud' ? 'https://your-org.atlassian.net' : 'https://jira.internal.example.com'}
              value={baseUrl}
              onChange={event => {
                setBaseUrl(event.target.value)
                setDirty(true)
              }}
            />
          </Field>
          <Field label={deploymentType === 'cloud' ? 'Atlassian account email' : 'Username / email (optional)'} hint={deploymentType === 'cloud' ? 'Required for Jira Cloud Basic Auth' : 'Leave blank to authenticate with Bearer PAT'}>
            <input
              type="email"
              className="field"
              placeholder="admin@company.com"
              value={config.email || ''}
              onChange={event => updateConfig('email', event.target.value)}
            />
          </Field>
          <Field
            label={<SecretLabel text={deploymentType === 'cloud' ? 'API token' : 'Personal access token'} saved={record.secrets.hasApiToken} />}
            hint="Stored encrypted; never displayed after saving"
          >
            <input
              type="password"
              autoComplete="new-password"
              className="field"
              placeholder={record.secrets.hasApiToken ? 'Leave blank to keep saved token' : 'Paste Jira token'}
              value={secrets.apiToken || ''}
              onChange={event => updateSecret('apiToken', event.target.value)}
            />
          </Field>
          <Field label="Default project key (optional)" hint="Verified during connection test when set">
            <input
              className="field"
              placeholder="e.g. SEC or RBAC"
              value={config.projectKey || ''}
              onChange={event => updateConfig('projectKey', event.target.value.toUpperCase())}
            />
          </Field>
        </div>
      )}

      {record.provider === 'confluence' && (
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Deployment type">
            <select
              className="field"
              value={deploymentType}
              onChange={event => updateConfig('deploymentType', event.target.value)}
            >
              <option value="cloud">Confluence Cloud</option>
              <option value="server">Confluence Server / Data Center</option>
            </select>
          </Field>
          <Field label="Confluence base URL" hint={deploymentType === 'cloud' ? 'Example: https://your-org.atlassian.net/wiki' : 'Example: https://confluence.internal.example.com'}>
            <input
              className="field"
              placeholder={deploymentType === 'cloud' ? 'https://your-org.atlassian.net/wiki' : 'https://confluence.internal.example.com'}
              value={baseUrl}
              onChange={event => {
                setBaseUrl(event.target.value)
                setDirty(true)
              }}
            />
          </Field>
          <Field label={deploymentType === 'cloud' ? 'Atlassian account email' : 'Username / email (optional)'} hint={deploymentType === 'cloud' ? 'Required for Confluence Cloud Basic Auth' : 'Leave blank to authenticate with Bearer PAT'}>
            <input
              type="email"
              className="field"
              placeholder="admin@company.com"
              value={config.email || ''}
              onChange={event => updateConfig('email', event.target.value)}
            />
          </Field>
          <Field
            label={<SecretLabel text={deploymentType === 'cloud' ? 'API token' : 'Personal access token'} saved={record.secrets.hasApiToken} />}
            hint="Stored encrypted; never displayed after saving"
          >
            <input
              type="password"
              autoComplete="new-password"
              className="field"
              placeholder={record.secrets.hasApiToken ? 'Leave blank to keep saved token' : 'Paste Confluence token'}
              value={secrets.apiToken || ''}
              onChange={event => updateSecret('apiToken', event.target.value)}
            />
          </Field>
          <Field label="Default space key (optional)" hint="Verified during connection test when set">
            <input
              className="field"
              placeholder="e.g. ENG or SEC"
              value={config.spaceKey || ''}
              onChange={event => updateConfig('spaceKey', event.target.value)}
            />
          </Field>
        </div>
      )}

      {record.provider === 'aws' && (
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Authentication method">
            <select
              className="field"
              value={awsAuthMethod}
              onChange={event => updateConfig('authMethod', event.target.value)}
            >
              <option value="access_key">IAM Access Key</option>
              <option value="assume_role">IAM Access Key + Assume Role (STS)</option>
            </select>
          </Field>
          <Field label="AWS region" hint={`${AWS_REGIONS.length} AWS regions (commercial, GovCloud, China)`}>
            <AwsRegionPicker
              value={config.region || 'us-east-1'}
              onChange={code => updateConfig('region', code)}
            />
          </Field>
          <Field
            label={<SecretLabel text="Access Key ID" saved={record.secrets.hasAccessKeyId} hint={record.secrets.accessKeyIdHint} />}
            hint="Stored encrypted; masked after saving"
          >
            <input
              type="password"
              autoComplete="new-password"
              className="field"
              placeholder={record.secrets.hasAccessKeyId ? 'Leave blank to keep saved key ID' : 'AKIA...'}
              value={secrets.accessKeyId || ''}
              onChange={event => updateSecret('accessKeyId', event.target.value)}
            />
          </Field>
          <Field
            label={<SecretLabel text="Secret Access Key" saved={record.secrets.hasSecretAccessKey} />}
            hint="Stored encrypted; never displayed after saving"
          >
            <input
              type="password"
              autoComplete="new-password"
              className="field"
              placeholder={record.secrets.hasSecretAccessKey ? 'Leave blank to keep saved secret' : 'Enter AWS secret access key'}
              value={secrets.secretAccessKey || ''}
              onChange={event => updateSecret('secretAccessKey', event.target.value)}
            />
          </Field>
          <Field
            label={<SecretLabel text="Session Token (optional)" saved={record.secrets.hasSessionToken} />}
            hint="Required only for temporary STS credentials"
          >
            <input
              type="password"
              autoComplete="new-password"
              className="field"
              placeholder={record.secrets.hasSessionToken ? 'Leave blank to keep saved token' : 'Optional session token'}
              value={secrets.sessionToken || ''}
              onChange={event => updateSecret('sessionToken', event.target.value)}
            />
          </Field>
          <Field label="Custom STS endpoint URL (optional)" hint="Leave blank for standard AWS STS; useful for GovCloud or LocalStack">
            <input
              className="field"
              placeholder="https://sts.us-east-1.amazonaws.com"
              value={baseUrl}
              onChange={event => {
                setBaseUrl(event.target.value)
                setDirty(true)
              }}
            />
          </Field>
          {awsAuthMethod === 'assume_role' && (
            <>
              <Field label="IAM Role ARN" hint="Format: arn:aws:iam::123456789012:role/RoleName">
                <input
                  className="field"
                  placeholder="arn:aws:iam::123456789012:role/NexyomAccessRole"
                  value={config.roleArn || ''}
                  onChange={event => updateConfig('roleArn', event.target.value)}
                />
              </Field>
              <Field
                label={<SecretLabel text="External ID (optional)" saved={record.secrets.hasExternalId} />}
                hint="Passed to STS AssumeRole when required by the role trust policy"
              >
                <input
                  type="password"
                  autoComplete="new-password"
                  className="field"
                  placeholder={record.secrets.hasExternalId ? 'Leave blank to keep saved external ID' : 'Optional external ID'}
                  value={secrets.externalId || ''}
                  onChange={event => updateSecret('externalId', event.target.value)}
                />
              </Field>
            </>
          )}
        </div>
      )}

      <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-4 dark:border-slate-800">
        <label className="flex cursor-pointer items-center gap-2 text-xs muted">
          <input
            type="checkbox"
            className="h-4 w-4 accent-blue-600"
            checked={verifyTls}
            onChange={event => {
              setVerifyTls(event.target.checked)
              setDirty(true)
            }}
          />
          <span>Verify TLS certificates</span>
        </label>
        <p className="text-[11px] muted">
          <KeyRound size={12} className="mr-1 inline text-blue-600" />
          {meta.docsHint}
        </p>
      </div>

      {inlineError && (
        <div className="mt-4 flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2.5 text-xs text-red-700 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300">
          <XCircle size={15} className="mt-0.5 shrink-0" />
          <span>{inlineError}</span>
        </div>
      )}

      {record.lastTestStatus && (
        <div
          className={
            record.lastTestStatus === 'Success'
              ? 'mt-4 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2.5 text-xs text-emerald-800 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-300'
              : 'mt-4 rounded-md border border-red-200 bg-red-50 px-3 py-2.5 text-xs text-red-700 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300'
          }
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 font-semibold">
              {record.lastTestStatus === 'Success' ? <CheckCircle2 size={14} /> : <XCircle size={14} />}
              {record.lastTestMessage || (record.lastTestStatus === 'Success' ? 'Connection verified' : 'Verification failed')}
            </span>
            {record.lastTestedAt && (
              <span className="text-[11px] opacity-80">Tested {new Date(record.lastTestedAt).toLocaleString()}</span>
            )}
          </div>
          {chips.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-1.5">
              {chips.map(chip => (
                <span
                  key={chip}
                  className="rounded bg-white/80 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-900/60 dark:text-slate-200"
                >
                  {chip}
                </span>
              ))}
            </div>
          )}
        </div>
      )}

      <div className="mt-5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="primary" size="sm" onClick={handleSave} disabled={saving || !dirty}>
            {saving ? <Loader2 size={14} className="animate-spin" /> : <Save size={14} />}
            Save {meta.title.split(' ')[0]}
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={handleTest}
            disabled={testing || !record.configured || dirty}
            title={!record.configured ? 'Save configuration before testing' : dirty ? 'Save unsaved changes before testing' : undefined}
          >
            {testing ? <Loader2 size={14} className="animate-spin" /> : <Zap size={14} />}
            Test connection
          </Button>
          {dirty && record.configured && <span className="text-[11px] muted">Save changes before testing</span>}
        </div>
        {record.configured && (
          <Button variant="ghost" size="sm" onClick={() => setConfirmOpen(true)} className="text-red-600 hover:bg-red-50 hover:text-red-700 dark:text-red-400 dark:hover:bg-red-950/40">
            <Trash2 size={14} />
            Disconnect
          </Button>
        )}
      </div>

      <Dialog
        open={confirmOpen}
        onOpenChange={setConfirmOpen}
        title={`Disconnect ${meta.title}?`}
        description="This permanently removes the stored encrypted credentials and configuration for this integration."
        footer={
          <>
            <Button variant="secondary" onClick={() => setConfirmOpen(false)} disabled={disconnecting}>
              Cancel
            </Button>
            <Button variant="danger" onClick={handleDisconnect} disabled={disconnecting}>
              {disconnecting ? <Loader2 size={14} className="animate-spin" /> : <Trash2 size={14} />}
              Disconnect
            </Button>
          </>
        }
      >
        <p className="text-sm muted">
          You can reconnect {meta.title} at any time by entering new credentials and testing the connection again.
        </p>
      </Dialog>
    </section>
  )
}

export function ExternalConnectionsSection() {
  const { showToast } = useUI()
  const [items, setItems] = useState<Record<ExternalConnectionProvider, ExternalConnectionRecord>>(DEFAULT_RECORDS)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setLoadError(null)
    try {
      const list = await api.listConnections()
      const next = { ...DEFAULT_RECORDS }
      for (const item of list) {
        if (item.provider in next) {
          next[item.provider] = item
        }
      }
      setItems(next)
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Unable to load external connections'
      setLoadError(message)
      showToast(message)
    } finally {
      setLoading(false)
    }
  }, [showToast])

  useEffect(() => {
    void load()
  }, [load])

  const handleUpdated = useCallback((updated: ExternalConnectionRecord) => {
    setItems(current => ({ ...current, [updated.provider]: updated }))
  }, [])

  if (loading) {
    return (
      <div className="space-y-4">
        {(['github', 'jira', 'confluence', 'aws'] as const).map(id => (
          <div key={id} id={id} className="surface h-44 animate-pulse rounded-lg" />
        ))}
      </div>
    )
  }

  if (loadError) {
    return (
      <div className="surface rounded-lg p-6 text-center">
        <p className="text-sm font-semibold text-red-600">Unable to load external connections</p>
        <p className="my-2 text-xs muted">{loadError}</p>
        <Button size="sm" onClick={() => void load()}>
          Retry
        </Button>
      </div>
    )
  }

  return (
    <div className="space-y-5">
      <div className="pt-2">
        <p className="section-title">External Integrations</p>
        <p className="mt-1 text-xs muted">
          Connect GitHub, Jira, Confluence, and AWS with Fernet-encrypted secrets and live connectivity verification.
        </p>
      </div>
      {(['github', 'jira', 'confluence', 'aws'] as ExternalConnectionProvider[]).map(provider => (
        <ConnectionCard key={provider} record={items[provider]} onUpdated={handleUpdated} />
      ))}
    </div>
  )
}
