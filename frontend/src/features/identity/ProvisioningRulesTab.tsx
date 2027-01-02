import { useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Lock, Plus, ShieldCheck, Trash2 } from 'lucide-react'
import { api } from '../../lib/api'
import type { ProvisioningRule } from '../../lib/types'
import { Badge, Button, Dialog, EmptyState, Field, Loading } from '../../components/ui'
import { useUI } from '../../app/store'

export function ProvisioningRulesTab() {
  const { appId, showToast } = useUI()
  const qc = useQueryClient()
  const activeAppId = appId && appId !== 'global' && appId !== 'primary' ? appId : ''
  const rulesQ = useQuery({ queryKey: ['provisioning-rules', activeAppId], queryFn: api.listProvisioningRules, enabled: Boolean(activeAppId) })
  const rolesQ = useQuery({ queryKey: ['records', 'roles', activeAppId], queryFn: () => api.list('roles', activeAppId), enabled: Boolean(activeAppId) })
  const instancesQ = useQuery({ queryKey: ['all-scope-instances', activeAppId], queryFn: () => api.listAllScopeInstances(activeAppId), enabled: Boolean(activeAppId) })
  const providersQ = useQuery({ queryKey: ['identity-providers-v2'], queryFn: api.listIdentityProviders })

  const [open, setOpen] = useState(false)
  const [editing, setEditing] = useState<ProvisioningRule | null>(null)
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [priority, setPriority] = useState('100')
  const [isDefault, setIsDefault] = useState(false)
  const [status, setStatus] = useState<'Active'|'Paused'|'Draft'>('Active')
  const [idpAlias, setIdpAlias] = useState('')
  const [group, setGroup] = useState('')
  const [attrKey, setAttrKey] = useState('')
  const [attrOp, setAttrOp] = useState<'eq'|'ne'|'contains'|'starts_with'|'in'>('eq')
  const [attrVal, setAttrVal] = useState('')
  const [roleId, setRoleId] = useState('')
  const [scopeInstanceId, setScopeInstanceId] = useState('')

  function launch(rule?: ProvisioningRule) {
    setEditing(rule || null)
    setName(rule?.name || '')
    setDescription(rule?.description || '')
    setPriority(String(rule?.priority ?? 100))
    setIsDefault(Boolean(rule?.isDefault))
    setStatus(rule?.status || 'Active')
    setIdpAlias(rule?.identityProviderAlias || '')
    setGroup(rule?.directoryGroup || '')
    setAttrKey(rule?.attributeKey || '')
    setAttrOp(rule?.attributeOperator || 'eq')
    setAttrVal(rule?.attributeValue || '')
    setRoleId(rule?.roleId || '')
    setScopeInstanceId(rule?.scopeInstanceId || '')
    setOpen(true)
  }

  const save = useMutation({
    mutationFn: () => {
      const payload = {
        name,
        description,
        priority: Number(priority) || 100,
        isDefault,
        status,
        identityProviderAlias: isDefault ? null : (idpAlias.trim() || null),
        directoryGroup: isDefault ? null : (group.trim() || null),
        attributeKey: isDefault ? null : (attrKey.trim() || null),
        attributeOperator: attrOp,
        attributeValue: isDefault ? null : (attrVal.trim() || null),
        roleId,
        scopeInstanceId: scopeInstanceId || null,
      }
      return editing ? api.updateProvisioningRule(editing.id, payload) : api.createProvisioningRule(payload)
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['provisioning-rules'] })
      setOpen(false)
      showToast(editing ? 'Provisioning rule updated' : 'Provisioning rule created')
    },
    onError: (err: Error) => showToast(err.message),
  })

  const remove = useMutation({
    mutationFn: api.deleteProvisioningRule,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['provisioning-rules'] })
      showToast('Provisioning rule deleted')
    },
    onError: (err: Error) => showToast(err.message),
  })

  if (rulesQ.isLoading) return <Loading />

  function submit(e: FormEvent) {
    e.preventDefault()
    if (!roleId) { showToast('Select a role for this provisioning rule'); return }
    save.mutate()
  }

  const activeRoles = (rolesQ.data || []).filter(r => r.status === 'Active')

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-blue-100 bg-blue-50/60 p-4 text-xs text-blue-900 dark:border-blue-500/20 dark:bg-blue-500/10 dark:text-blue-200">
        <div className="flex items-start gap-2.5">
          <Lock size={16} className="mt-0.5 shrink-0 text-blue-600" />
          <div>
            <strong>First-Time User Provisioning &amp; Immutability:</strong> On a user&apos;s first successful login, the highest-priority matching rule assigns the configured role and scope as <span className="font-semibold">System Managed &amp; Immutable</span>. Users with no matching rule are denied access. Subsequent logins and directory syncs never overwrite the initial assignment.
          </div>
        </div>
        <Button variant="primary" size="sm" onClick={() => launch()}><Plus size={14} />New Rule</Button>
      </div>

      <div className="surface overflow-hidden rounded-lg">
        {!rulesQ.data?.length ? (
          <EmptyState
            icon={ShieldCheck}
            title="No provisioning rules configured"
            description="No roles or scopes are hardcoded. Create at least one provisioning rule so first-time users can be granted immutable access."
            action={<Button variant="primary" onClick={() => launch()}><Plus size={15} />Create Provisioning Rule</Button>}
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[780px]">
              <thead className="bg-slate-50 dark:bg-[#14233a]">
                <tr>{['Priority', 'Rule', 'Match Criteria', 'Assigned Role', 'Scope Instance', 'Status', ''].map(h => <th key={h} className="table-head px-4 py-3">{h}</th>)}</tr>
              </thead>
              <tbody>
                {rulesQ.data.map(rule => (
                  <tr key={rule.id} className="border-t border-slate-100 text-xs dark:border-slate-700">
                    <td className="px-4 py-3 font-mono font-bold">{rule.isDefault ? 'DEFAULT' : `#${rule.priority}`}</td>
                    <td className="px-4 py-3">
                      <span className="block font-semibold text-slate-900 dark:text-white">{rule.name}</span>
                      {rule.description && <span className="block text-[11px] muted">{rule.description}</span>}
                    </td>
                    <td className="px-4 py-3 text-[11px]">
                      {rule.isDefault ? (
                        <Badge tone="info">Fallback default</Badge>
                      ) : (
                        <div className="space-y-0.5 font-mono">
                          {rule.identityProviderAlias && <div>IdP = {rule.identityProviderAlias}</div>}
                          {rule.directoryGroup && <div>Group = {rule.directoryGroup}</div>}
                          {rule.attributeKey && <div>{rule.attributeKey} {rule.attributeOperator} {rule.attributeValue}</div>}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3 font-semibold">{rule.roleName}</td>
                    <td className="px-4 py-3 font-mono">{rule.scopeValue}</td>
                    <td className="px-4 py-3"><Badge tone={rule.status === 'Active' ? 'success' : 'neutral'}>{rule.status}</Badge></td>
                    <td className="px-4 py-3 text-right">
                      <div className="flex justify-end gap-1">
                        <Button size="sm" variant="ghost" onClick={() => launch(rule)}>Edit</Button>
                        <Button size="icon" variant="ghost" onClick={() => remove.mutate(rule.id)} aria-label={`Delete ${rule.name}`}><Trash2 size={14} /></Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <Dialog open={open} onOpenChange={setOpen} title={editing ? `Edit ${editing.name}` : 'Create Provisioning Rule'} description="Configure dynamic role and scope assignment for first-time user logins." wide>
        <form onSubmit={submit} className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Rule Name"><input className="field" required value={name} onChange={e => setName(e.target.value)} placeholder="Engineering Default Access" /></Field>
            <Field label="Priority (lower evaluated first)"><input type="number" min="1" max="10000" className="field" value={priority} onChange={e => setPriority(e.target.value)} /></Field>
          </div>
          <Field label="Description"><input className="field" value={description} onChange={e => setDescription(e.target.value)} placeholder="Initial immutable assignment for first-time logins" /></Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Status"><select className="field" value={status} onChange={e => setStatus(e.target.value as 'Active'|'Paused'|'Draft')}><option>Active</option><option>Paused</option><option>Draft</option></select></Field>
            <label className="mt-6 flex items-center gap-2 text-xs font-semibold"><input type="checkbox" className="accent-blue-600" checked={isDefault} onChange={e => setIsDefault(e.target.checked)} />Mark as Default fallback rule</label>
          </div>

          {!isDefault && (
            <div className="grid gap-3 rounded-md border border-slate-200 p-4 sm:grid-cols-2 dark:border-slate-700">
              <Field label="Identity Provider Alias (optional)">
                <input className="field" list="idp-aliases" placeholder="e.g. corporate-ad" value={idpAlias} onChange={e => setIdpAlias(e.target.value)} />
                <datalist id="idp-aliases">{(providersQ.data || []).map(p => <option key={p.id} value={p.alias}>{p.name}</option>)}</datalist>
              </Field>
              <Field label="Directory Group (optional)"><input className="field" placeholder="e.g. Finance-Team" value={group} onChange={e => setGroup(e.target.value)} /></Field>
              <Field label="User Attribute Key (optional)"><input className="field font-mono text-xs" placeholder="e.g. department" value={attrKey} onChange={e => setAttrKey(e.target.value)} /></Field>
              <div className="grid grid-cols-[110px_1fr] gap-2">
                <Field label="Operator">
                  <select className="field" value={attrOp} onChange={e => setAttrOp(e.target.value as 'eq'|'ne'|'contains'|'starts_with'|'in')}>
                    <option value="eq">=</option><option value="ne">!=</option><option value="contains">contains</option><option value="starts_with">starts_with</option><option value="in">in</option>
                  </select>
                </Field>
                <Field label="Expected Value"><input className="field" placeholder="e.g. Finance" value={attrVal} onChange={e => setAttrVal(e.target.value)} /></Field>
              </div>
            </div>
          )}

          <div className="grid gap-4 rounded-md border border-emerald-200 bg-emerald-50/40 p-4 sm:grid-cols-2 dark:border-emerald-500/20 dark:bg-emerald-500/5">
            <Field label="Assigned Role (dynamic, immutable on login)">
              <select className="field" required value={roleId} onChange={e => setRoleId(e.target.value)}>
                <option value="">Select role...</option>
                {activeRoles.map(r => <option key={r.id} value={r.id}>{r.name}</option>)}
              </select>
            </Field>
            <Field label="Assigned Scope Instance (optional)">
              <select className="field" value={scopeInstanceId} onChange={e => setScopeInstanceId(e.target.value)}>
                <option value="">Global (no scope restriction)</option>
                {(instancesQ.data || []).map(i => <option key={i.id} value={i.id}>{i.scopeName ? `${i.scopeName}: ` : ''}{i.value}</option>)}
              </select>
            </Field>
          </div>

          <div className="flex justify-end gap-2 border-t border-slate-100 pt-4 dark:border-slate-700">
            <Button type="button" onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={save.isPending}>{save.isPending ? 'Saving...' : 'Save Rule'}</Button>
          </div>
        </form>
      </Dialog>
    </div>
  )
}
