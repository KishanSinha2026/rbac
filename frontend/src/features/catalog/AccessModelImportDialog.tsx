import { useState, type ChangeEvent } from 'react'
import { UploadCloud } from 'lucide-react'
import { api } from '../../lib/api'
import { Button, Dialog } from '../../components/ui'
import { useUI } from '../../app/store'

type ImportFocus = 'roles' | 'permissions' | 'resources'

const TEMPLATES: Record<ImportFocus, object> = {
  resources: {
    resources: [
      { name: 'dashboard', description: 'Project dashboards', actions: ['read', 'write'] },
      { name: 'sql_pair', description: 'SQL pairs', actions: ['read', 'write'] },
    ],
    roles: [],
    endpointMappings: [],
    groupRoleMappings: [],
  },
  permissions: {
    resources: [
      { name: 'dashboard', description: 'Project dashboards', actions: ['read', 'create', 'update', 'delete', 'share'] },
      { name: 'sql_pair', description: 'SQL pairs', actions: ['read', 'create', 'update', 'delete', 'approve'] },
    ],
    roles: [],
    endpointMappings: [],
    groupRoleMappings: [],
  },
  roles: {
    resources: [
      { name: 'dashboard', description: 'Project dashboards', actions: ['read', 'create', 'update', 'delete'] },
    ],
    roles: [
      {
        name: 'data_steward',
        description: 'Organization data steward',
        permissions: ['dashboard:read'],
      },
      {
        name: 'project_user',
        description: 'Project member',
        permissions: ['dashboard:read', 'dashboard:create'],
      },
    ],
    endpointMappings: [],
    groupRoleMappings: [],
  },
}

export function AccessModelImportDialog({
  open,
  focus,
  appId,
  onClose,
  onDone,
}: {
  open: boolean
  focus: ImportFocus
  appId: string
  onClose: () => void
  onDone: () => void
}) {
  const { showToast } = useUI()
  const [text, setText] = useState(() => JSON.stringify(TEMPLATES[focus], null, 2))
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  function handleFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => {
      setText(String(reader.result || ''))
      setError('')
    }
    reader.readAsText(file)
    event.target.value = ''
  }

  function loadTemplate() {
    setText(JSON.stringify(TEMPLATES[focus], null, 2))
    setError('')
  }

  async function submit() {
    setError('')
    let parsed: Record<string, unknown>
    try {
      parsed = JSON.parse(text) as Record<string, unknown>
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('JSON must be an object with resources, roles, endpointMappings, or groupRoleMappings arrays.')
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid JSON')
      return
    }
    setSubmitting(true)
    try {
      const result = await api.importAccessModel(appId, {
        resources: Array.isArray(parsed.resources) ? (parsed.resources as Array<{ name: string; description?: string; actions: string[] }>) : [],
        roles: Array.isArray(parsed.roles) ? (parsed.roles as Array<{ name: string; description?: string; permissions: string[] }>) : [],
        endpointMappings: Array.isArray(parsed.endpointMappings) ? (parsed.endpointMappings as Array<{ method: string; path: string; operation?: string; resource: string; action: string }>) : [],
        groupRoleMappings: Array.isArray(parsed.groupRoleMappings) ? (parsed.groupRoleMappings as Array<{ externalGroupId: string; roleName: string }>) : [],
      })
      showToast(`Imported ${result.resources} resource(s), ${result.roles} role(s), ${result.endpoints} endpoint(s)`)
      onDone()
      onClose()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Bulk import failed')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Dialog
      wide
      open={open}
      onOpenChange={next => { if (!next && !submitting) onClose() }}
      title="Bulk Import Access Model (JSON)"
      description="Atomically import resources, actions, generated resource:action permissions, custom roles, and endpoint mappings into the selected application."
      footer={
        <>
          <Button type="button" onClick={onClose} disabled={submitting}>Cancel</Button>
          <Button type="button" variant="primary" onClick={submit} disabled={submitting}>
            {submitting ? 'Importing…' : 'Import JSON'}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-xs muted">
            Resources auto-create their <code>actions</code> and <code>resource:action</code> permissions. Roles bind existing or newly imported permissions.
          </p>
          <div className="flex gap-2">
            <Button type="button" size="sm" onClick={loadTemplate}>Load template</Button>
            <label className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#14233a] dark:text-slate-200">
              <UploadCloud size={14} />Choose .json file
              <input type="file" accept=".json,application/json" className="hidden" onChange={handleFile} />
            </label>
          </div>
        </div>
        <textarea
          className="textarea min-h-[280px] font-mono text-xs"
          spellCheck={false}
          value={text}
          onChange={e => setText(e.target.value)}
        />
        {error && <p role="alert" className="text-xs font-medium text-red-700 dark:text-red-400">{error}</p>}
      </div>
    </Dialog>
  )
}
