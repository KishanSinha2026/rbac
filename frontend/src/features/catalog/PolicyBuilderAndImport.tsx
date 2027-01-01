import { useMemo, useState, type ChangeEvent } from 'react'
import { ChevronDown, ChevronRight, Download, FileJson, Plus, Trash2, Upload } from 'lucide-react'
import type { UseFormReturn } from 'react-hook-form'
import { api } from '../../lib/api'
import type { RecordItem } from '../../lib/types'
import { Badge, Button, Dialog, Field } from '../../components/ui'
import { SearchableSelect } from '../../components/SearchableSelect'

export interface ConditionRow {
  attribute: string
  operator: string
  value: string
}

const ATTRIBUTE_PRESETS = [
  'user.region',
  'user.department',
  'user.email',
  'user.role',
  'resource.region',
  'resource.owner',
  'resource.classification',
  'time.hour',
  'request.ip',
]

const OPERATORS: { label: string; value: string }[] = [
  { label: 'equals (=)', value: '=' },
  { label: 'not equals (!=)', value: '!=' },
  { label: 'greater than (>)', value: '>' },
  { label: 'at least (>=)', value: '>=' },
  { label: 'less than (<)', value: '<' },
  { label: 'at most (<=)', value: '<=' },
  { label: 'is one of (in)', value: 'in' },
  { label: 'not one of (not_in)', value: 'not_in' },
  { label: 'contains', value: 'contains' },
  { label: 'starts with', value: 'starts_with' },
  { label: 'exists', value: 'exists' },
]

const QUICK_TEMPLATES = [
  { label: 'Allow access', effect: 'Allow', unconditional: 'true', type: 'Unconditional', condition: '', description: 'Always allow access for the selected resource/role.' },
  { label: 'Deny access', effect: 'Deny', unconditional: 'true', type: 'Unconditional', condition: '', description: 'Always deny access for the selected resource/role.' },
  { label: 'Business hours (9–17)', effect: 'Allow', unconditional: 'false', type: 'Time-based', condition: 'time.hour >= 9 AND time.hour <= 17', description: 'Allow access only between 09:00 and 17:00.' },
  { label: 'Same region only', effect: 'Allow', unconditional: 'false', type: 'Conditional', condition: 'user.region = resource.region', description: 'Restrict access to matching user and resource regions.' },
]

const SINGLE_TEMPLATE = {
  name: 'allow-projects-read',
  description: 'Allow Analysts to read projects during business hours.',
  effect: 'Allow',
  resource: 'projects',
  action: 'read',
  role: 'Analyst',
  group: '',
  condition: 'time.hour >= 9 AND time.hour <= 17',
  unconditional: false,
  priority: 100,
  status: 'Active',
}

const BULK_TEMPLATE = [
  SINGLE_TEMPLATE,
  {
    name: 'deny-projects-delete-outside-region',
    description: 'Deny deleting projects outside matching region.',
    effect: 'Deny',
    resource: 'projects',
    action: 'write',
    role: '',
    group: '',
    condition: 'user.region != resource.region',
    unconditional: false,
    priority: 50,
    status: 'Active',
  },
]

function parseConditionExpr(expr: string): ConditionRow[] {
  const cleaned = (expr || '').trim()
  if (!cleaned) return []
  const re = /^\s*([a-zA-Z][\w.]*)\s*(>=|<=|!=|=|>|<|in|not_in|contains|starts_with|exists)\s*(.+?)\s*$/i
  return cleaned
    .split(/\s+AND\s+/i)
    .map(part => {
      const m = re.exec(part)
      if (!m) return null
      return { attribute: m[1], operator: m[2].toLowerCase(), value: m[3] }
    })
    .filter((r): r is ConditionRow => r !== null)
}

function serializeConditionRows(rows: ConditionRow[]): string {
  return rows
    .filter(r => r.attribute.trim() && (r.operator === 'exists' || r.value.trim()))
    .map(r => `${r.attribute.trim()} ${r.operator} ${r.operator === 'exists' ? 'true' : r.value.trim()}`)
    .join(' AND ')
}

function toPolicyPayload(raw: Record<string, unknown>, appId: string): Partial<RecordItem> & { appId: string } {
  const name = String(raw.name || '').trim()
  if (name.length < 2) throw new Error('Policy "name" must be at least 2 characters')
  const description = String(raw.description || name).trim()
  const effect = String(raw.effect || 'Deny') === 'Allow' ? 'Allow' : 'Deny'
  const condition = String(raw.condition || raw.detail || '').trim()
  const unconditional = raw.unconditional === true || raw.unconditional === 'true' || (!condition && raw.unconditional !== false && raw.unconditional !== 'false')
  const type = String(raw.type || (unconditional ? 'Unconditional' : 'Conditional'))
  const status = (['Active', 'Draft', 'Paused'].includes(String(raw.status || 'Active')) ? String(raw.status || 'Active') : 'Active') as RecordItem['status']
  const config: Record<string, string> = {
    effect,
    priority: String(raw.priority ?? 100),
    unconditional: unconditional ? 'true' : 'false',
    allowWithoutRole: raw.allowWithoutRole === true || raw.allowWithoutRole === 'true' ? 'true' : 'false',
    mapping: String(raw.resource ?? raw.mapping ?? '').trim(),
    action: String(raw.action ?? '').trim(),
    role: String(raw.role ?? '').trim(),
    group: String(raw.group ?? '').trim(),
    scope: String(raw.scope ?? '').trim(),
    scopeInstance: String(raw.scopeInstance ?? '').trim(),
  }
  return {
    name,
    description: description.length >= 3 ? description : `${effect} policy for ${name}`,
    type,
    status,
    appId,
    detail: unconditional ? '' : condition,
    config,
  }
}

export function PolicyBuilderFields({
  form,
  resources,
}: {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  form: UseFormReturn<any>
  resources: RecordItem[]
}) {
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const effect = form.watch('effect') || 'Deny'
  const unconditional = form.watch('unconditional') === 'true'
  const selectedResourceName = form.watch('mapping') || ''
  const conditionStr = form.watch('condition') || ''

  const [rows, setRows] = useState<ConditionRow[]>(() => {
    const parsed = parseConditionExpr(conditionStr)
    return parsed.length ? parsed : [{ attribute: 'user.region', operator: '=', value: 'resource.region' }]
  })

  const availableActions = useMemo(() => {
    const found = resources.find(r => r.name === selectedResourceName)
    return found?.tags || []
  }, [resources, selectedResourceName])

  function applyRows(next: ConditionRow[]) {
    setRows(next)
    form.setValue('condition', serializeConditionRows(next), { shouldValidate: true })
  }

  function applyTemplate(tpl: (typeof QUICK_TEMPLATES)[number]) {
    form.setValue('effect', tpl.effect, { shouldValidate: true })
    form.setValue('unconditional', tpl.unconditional, { shouldValidate: true })
    form.setValue('type', tpl.type, { shouldValidate: true })
    form.setValue('condition', tpl.condition, { shouldValidate: true })
    if (!form.getValues('description')) {
      form.setValue('description', tpl.description, { shouldValidate: true })
    }
    const parsed = parseConditionExpr(tpl.condition)
    if (parsed.length) setRows(parsed)
  }

  return (
    <div className="space-y-4">
      <div>
        <p className="mb-2 text-[11px] font-semibold uppercase tracking-wide muted">Quick templates</p>
        <div className="flex flex-wrap gap-2">
          {QUICK_TEMPLATES.map(tpl => (
            <button
              key={tpl.label}
              type="button"
              onClick={() => applyTemplate(tpl)}
              className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs font-medium text-slate-700 hover:border-blue-400 hover:bg-blue-50 hover:text-blue-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:border-blue-500"
            >
              {tpl.label}
            </button>
          ))}
        </div>
      </div>

      <div>
        <p className="mb-1.5 text-xs font-semibold">Decision</p>
        <div className="grid grid-cols-2 gap-2">
          <button
            type="button"
            onClick={() => form.setValue('effect', 'Allow', { shouldValidate: true })}
            className={`rounded-md border px-3 py-2 text-xs font-semibold transition ${
              effect === 'Allow'
                ? 'border-emerald-500 bg-emerald-50 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300'
                : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300'
            }`}
          >
            Allow access
          </button>
          <button
            type="button"
            onClick={() => form.setValue('effect', 'Deny', { shouldValidate: true })}
            className={`rounded-md border px-3 py-2 text-xs font-semibold transition ${
              effect === 'Deny'
                ? 'border-red-500 bg-red-50 text-red-700 dark:bg-red-500/15 dark:text-red-300'
                : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300'
            }`}
          >
            Deny access
          </button>
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Resource">
          <SearchableSelect
            kind="resources"
            valueKey="name"
            value={selectedResourceName}
            onChange={val => {
              form.setValue('mapping', val, { shouldValidate: true })
              form.setValue('policyAction', '', { shouldValidate: true })
            }}
            placeholder="All resources"
          />
        </Field>
        <Field label="Action">
          <select
            className="field"
            value={form.watch('policyAction') || ''}
            onChange={e => form.setValue('policyAction', e.target.value, { shouldValidate: true })}
            disabled={!selectedResourceName || availableActions.length === 0}
          >
            <option value="">All actions</option>
            {availableActions.map(act => (
              <option key={act} value={act}>{act}</option>
            ))}
          </select>
        </Field>
        <Field label="Applies to role (optional)">
          <SearchableSelect
            kind="roles"
            statusFilter="Active"
            valueKey="name"
            value={form.watch('policyRole') || ''}
            onChange={val => form.setValue('policyRole', val, { shouldValidate: true })}
            placeholder="Any role"
          />
        </Field>
        <Field label="Applies to group (optional)">
          <SearchableSelect
            kind="groups"
            valueKey="name"
            value={form.watch('policyGroup') || ''}
            onChange={val => form.setValue('policyGroup', val, { shouldValidate: true })}
            placeholder="Any group"
          />
        </Field>
      </div>

      <div className="rounded-md border border-slate-200 p-3 dark:border-slate-700">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-xs font-semibold">When should this rule apply?</p>
          <div className="flex gap-1.5 text-xs">
            <button
              type="button"
              onClick={() => {
                form.setValue('unconditional', 'true', { shouldValidate: true })
                form.setValue('type', 'Unconditional', { shouldValidate: true })
              }}
              className={`rounded px-2.5 py-1 font-medium ${unconditional ? 'bg-blue-600 text-white' : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'}`}
            >
              Always
            </button>
            <button
              type="button"
              onClick={() => {
                form.setValue('unconditional', 'false', { shouldValidate: true })
                if (form.getValues('type') === 'Unconditional') form.setValue('type', 'Conditional', { shouldValidate: true })
                if (!form.getValues('condition')) applyRows(rows)
              }}
              className={`rounded px-2.5 py-1 font-medium ${!unconditional ? 'bg-blue-600 text-white' : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'}`}
            >
              With conditions
            </button>
          </div>
        </div>

        {!unconditional && (
          <div className="mt-3 space-y-2">
            {rows.map((row, idx) => (
              <div key={idx} className="grid grid-cols-[1fr_140px_1fr_auto] items-center gap-2">
                <input
                  list="nexyom-policy-attrs"
                  className="field text-xs"
                  placeholder="Attribute (e.g. user.region)"
                  value={row.attribute}
                  onChange={e => applyRows(rows.map((r, i) => (i === idx ? { ...r, attribute: e.target.value } : r)))}
                />
                <select
                  className="field text-xs"
                  value={row.operator}
                  onChange={e => applyRows(rows.map((r, i) => (i === idx ? { ...r, operator: e.target.value } : r)))}
                >
                  {OPERATORS.map(op => (
                    <option key={op.value} value={op.value}>{op.label}</option>
                  ))}
                </select>
                <input
                  className="field text-xs"
                  placeholder={row.operator === 'exists' ? 'true' : 'Value (e.g. resource.region)'}
                  disabled={row.operator === 'exists'}
                  value={row.operator === 'exists' ? 'true' : row.value}
                  onChange={e => applyRows(rows.map((r, i) => (i === idx ? { ...r, value: e.target.value } : r)))}
                />
                <Button
                  type="button"
                  size="icon"
                  variant="ghost"
                  aria-label="Remove condition"
                  onClick={() => applyRows(rows.length > 1 ? rows.filter((_, i) => i !== idx) : [{ attribute: '', operator: '=', value: '' }])}
                >
                  <Trash2 size={14} className="text-red-500" />
                </Button>
              </div>
            ))}
            <datalist id="nexyom-policy-attrs">
              {ATTRIBUTE_PRESETS.map(a => <option key={a} value={a} />)}
            </datalist>
            <Button
              type="button"
              size="sm"
              variant="secondary"
              onClick={() => applyRows([...rows, { attribute: 'user.department', operator: '=', value: '' }])}
            >
              <Plus size={13} /> Add condition
            </Button>
          </div>
        )}
      </div>

      <button
        type="button"
        onClick={() => setAdvancedOpen(v => !v)}
        className="flex items-center gap-1.5 text-xs font-semibold text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
      >
        {advancedOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
        Advanced settings (priority, standalone allow, raw expression)
      </button>

      {advancedOpen && (
        <div className="space-y-3 rounded-md border border-slate-200 bg-slate-50/60 p-3 dark:border-slate-700 dark:bg-slate-800/40">
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Priority (lower runs first)">
              <input type="number" min="1" max="10000" className="field" {...form.register('priority')} />
            </Field>
            <Field label="Allow without role grant">
              <select className="field" {...form.register('allowWithoutRole')}>
                <option value="false">No (require role grant)</option>
                <option value="true">Yes (standalone allow policy)</option>
              </select>
            </Field>
          </div>
          {!unconditional && (
            <Field label="Raw condition expression" hint="Automatically built from the rows above. Join clauses with AND.">
              <textarea
                className="textarea font-mono text-xs"
                placeholder="user.region = resource.region AND time.hour >= 9"
                {...form.register('condition')}
                onChange={e => {
                  form.setValue('condition', e.target.value, { shouldValidate: true })
                  const parsed = parseConditionExpr(e.target.value)
                  if (parsed.length) setRows(parsed)
                }}
              />
            </Field>
          )}
        </div>
      )}
    </div>
  )
}

export function PolicyImportDialog({
  open,
  mode,
  appId,
  onClose,
  onDone,
  onFillSingle,
}: {
  open: boolean
  mode: 'single' | 'bulk'
  appId: string
  onClose: () => void
  onDone: () => void
  onFillSingle?: (payload: Partial<RecordItem>) => void
}) {
  const [rawText, setRawText] = useState('')
  const [busy, setBusy] = useState(false)
  const [summary, setSummary] = useState<{ created: number; failed: { name: string; error: string }[] } | null>(null)

  const { items: parsedItems, error } = useMemo(() => {
    if (!rawText.trim()) return { items: [], error: '' }
    try {
      const json = JSON.parse(rawText)
      const list = Array.isArray(json) ? json : [json]
      if (mode === 'single' && list.length > 1) {
        return { items: [], error: 'Single import accepts 1 policy object. Switch to Bulk Import for multiple policies.' }
      }
      return { items: list.map(item => toPolicyPayload(item as Record<string, unknown>, appId)), error: '' }
    } catch (e) {
      return { items: [], error: e instanceof Error ? e.message : 'Invalid JSON' }
    }
  }, [rawText, mode, appId])

  function handleFile(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => {
      setRawText(String(reader.result || ''))
      setSummary(null)
    }
    reader.readAsText(file)
    e.target.value = ''
  }

  function downloadTemplate() {
    const payload = mode === 'single' ? SINGLE_TEMPLATE : BULK_TEMPLATE
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = mode === 'single' ? 'nexyom-policy-template.json' : 'nexyom-policies-bulk-template.json'
    a.click()
    URL.revokeObjectURL(url)
  }

  async function runImport() {
    if (!parsedItems.length) return
    setBusy(true)
    setSummary(null)
    let created = 0
    const failed: { name: string; error: string }[] = []
    for (const item of parsedItems) {
      try {
        await api.create('policies', item)
        created += 1
      } catch (err) {
        failed.push({ name: item.name || 'Unnamed', error: err instanceof Error ? err.message : 'Request failed' })
      }
    }
    setBusy(false)
    setSummary({ created, failed })
    if (created > 0) onDone()
  }

  return (
    <Dialog
      open={open}
      onOpenChange={v => {
        if (!v) {
          setSummary(null)
          onClose()
        }
      }}
      wide
      title={mode === 'single' ? 'Import Single Policy' : 'Bulk Import Policies'}
      description={
        mode === 'single'
          ? 'Upload or paste one policy JSON object to import directly or review in the builder.'
          : 'Upload or paste a JSON array of policies. Each policy is validated and saved through the backend API.'
      }
      footer={
        <>
          <Button onClick={onClose}>Close</Button>
          {mode === 'single' && onFillSingle && (
            <Button
              variant="secondary"
              disabled={parsedItems.length !== 1 || !!error}
              onClick={() => {
                onFillSingle(parsedItems[0])
                onClose()
              }}
            >
              Review in form
            </Button>
          )}
          <Button
            variant="primary"
            disabled={busy || !parsedItems.length || !!error}
            onClick={() => void runImport()}
          >
            <FileJson size={14} /> {busy ? 'Importing...' : `Import ${parsedItems.length || ''} polic${parsedItems.length === 1 ? 'y' : 'ies'}`}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Button size="sm" variant="secondary" onClick={downloadTemplate}>
            <Download size={13} /> Download template (.json)
          </Button>
          <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200">
            <Upload size={13} /> Choose JSON file
            <input type="file" accept=".json,application/json" className="hidden" onChange={handleFile} />
          </label>
        </div>
        <textarea
          className="textarea min-h-48 font-mono text-xs"
          placeholder={JSON.stringify(mode === 'single' ? SINGLE_TEMPLATE : BULK_TEMPLATE, null, 2)}
          value={rawText}
          onChange={e => {
            setRawText(e.target.value)
            setSummary(null)
          }}
        />
        {error && <p className="text-xs font-medium text-red-600 dark:text-red-400">{error}</p>}
        {parsedItems.length > 0 && !error && (
          <div className="rounded-md border border-slate-200 p-3 text-xs dark:border-slate-700">
            <p className="mb-2 font-semibold">Ready to import {parsedItems.length} polic{parsedItems.length === 1 ? 'y' : 'ies'}:</p>
            <div className="max-h-40 space-y-1 overflow-y-auto">
              {parsedItems.map((p, idx) => (
                <div key={idx} className="flex items-center justify-between gap-2 rounded bg-slate-50 px-2.5 py-1.5 dark:bg-slate-800">
                  <span className="font-mono font-semibold">{p.name}</span>
                  <div className="flex items-center gap-1.5">
                    <Badge tone={p.config?.effect === 'Allow' ? 'success' : 'danger'}>{p.config?.effect}</Badge>
                    <span className="muted">{p.config?.mapping || 'All resources'}{p.config?.action ? `:${p.config.action}` : ''}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
        {summary && (
          <div className={`rounded-md border p-3 text-xs ${summary.failed.length ? 'border-amber-200 bg-amber-50 text-amber-900 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-200' : 'border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-200'}`}>
            <strong>Import complete:</strong> {summary.created} created, {summary.failed.length} failed.
            {summary.failed.length > 0 && (
              <ul className="mt-2 list-disc space-y-0.5 pl-5">
                {summary.failed.map((f, i) => <li key={i}><strong>{f.name}:</strong> {f.error}</li>)}
              </ul>
            )}
          </div>
        )}
      </div>
    </Dialog>
  )
}
