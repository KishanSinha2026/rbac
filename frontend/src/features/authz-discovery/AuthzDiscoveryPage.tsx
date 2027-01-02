import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, Check, Compass, Play, Upload, X } from 'lucide-react'
import { api } from '../../lib/api'
import { Badge, Button, Dialog, EmptyState, ErrorState, Field, Loading, PageHeading } from '../../components/ui'
import { useUI } from '../../app/store'

export function AuthzDiscoveryPage() {
  const { appId, showToast } = useUI()
  const qc = useQueryClient()
  const activeAppId = appId && appId !== 'global' && appId !== 'primary' ? appId : ''
  const runsQ = useQuery({ queryKey: ['authz-discovery-runs', activeAppId], queryFn: api.authzDiscoveryRuns, enabled: Boolean(activeAppId) })
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null)
  const [clientFilter, setClientFilter] = useState('')
  const [overwrite, setOverwrite] = useState(false)
  const [bundleOpen, setBundleOpen] = useState(false)
  const [connectorName, setConnectorName] = useState('custom-connector')
  const [bundleText, setBundleText] = useState('')

  const detailQ = useQuery({
    queryKey: ['authz-discovery-detail', selectedRunId],
    queryFn: () => api.authzDiscoveryRunDetail(selectedRunId!),
    enabled: !!selectedRunId,
  })

  const scanKc = useMutation({
    mutationFn: () => api.scanKeycloakAuthz(clientFilter.trim() || undefined),
    onSuccess: run => {
      qc.invalidateQueries({ queryKey: ['authz-discovery-runs'] })
      setSelectedRunId(run.id)
      showToast(`Discovered ${run.totalItems} item(s) for review`)
    },
    onError: (err: Error) => showToast(err.message),
  })

  const stageBundle = useMutation({
    mutationFn: () => api.stageAuthzBundle(connectorName, JSON.parse(bundleText)),
    onSuccess: run => {
      qc.invalidateQueries({ queryKey: ['authz-discovery-runs'] })
      setSelectedRunId(run.id)
      setBundleOpen(false)
      setBundleText('')
      showToast(`Staged ${run.totalItems} item(s) for review`)
    },
    onError: (err: Error) => showToast(err.message),
  })

  const reviewItem = useMutation({
    mutationFn: ({ id, action }: { id: string; action: 'Approve'|'Skip'|'Pending' }) => api.updateAuthzItemReview(id, action),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['authz-discovery-detail', selectedRunId] }),
    onError: (err: Error) => showToast(err.message),
  })

  const applyRun = useMutation({
    mutationFn: () => api.applyAuthzRun(selectedRunId!, overwrite),
    onSuccess: res => {
      qc.invalidateQueries({ queryKey: ['authz-discovery-runs'] })
      qc.invalidateQueries({ queryKey: ['authz-discovery-detail', selectedRunId] })
      qc.invalidateQueries({ queryKey: ['setup-status'] })
      showToast(`Applied: ${res.imported} imported, ${res.skipped} skipped, ${res.blockedUnsupported} unsupported blocked`)
    },
    onError: (err: Error) => showToast(err.message),
  })

  if (runsQ.isLoading) return <Loading />
  if (runsQ.isError) return <ErrorState message={runsQ.error.message} retry={() => runsQ.refetch()} />

  return (
    <>
      <PageHeading
        eyebrow="Discovery & review"
        title="Authorization Discovery"
        description="Fetch Keycloak realm/client roles, resources, scopes, permissions, and policies into a review queue. Unsupported policy conditions are blocked from silent import."
        action={
          <div className="flex flex-wrap gap-2">
            <input className="field w-44" placeholder="Client ID filter (optional)" value={clientFilter} onChange={e => setClientFilter(e.target.value)} />
            <Button onClick={() => setBundleOpen(true)}><Upload size={15} />Import Connector JSON</Button>
            <Button variant="primary" onClick={() => scanKc.mutate()} disabled={scanKc.isPending}><Compass size={15} />{scanKc.isPending ? 'Scanning...' : 'Scan Keycloak'}</Button>
          </div>
        }
      />

      <div className="grid gap-5 xl:grid-cols-[320px_1fr]">
        <div className="surface overflow-hidden rounded-lg">
          <div className="border-b border-slate-100 px-4 py-3 text-xs font-bold uppercase tracking-wider text-slate-500 dark:border-slate-700">Discovery Runs</div>
          {!runsQ.data?.length ? (
            <p className="p-5 text-xs muted">No scans run yet. Click "Scan Keycloak" to inspect existing roles and authorization settings.</p>
          ) : (
            <div className="divide-y divide-slate-100 dark:divide-slate-700">
              {runsQ.data.map(run => (
                <button key={run.id} onClick={() => setSelectedRunId(run.id)} className={`w-full px-4 py-3 text-left transition hover:bg-slate-50 dark:hover:bg-slate-800 ${selectedRunId === run.id ? 'bg-blue-50/60 dark:bg-blue-500/10' : ''}`}>
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-bold uppercase">{run.connector}</span>
                    <Badge tone={run.status === 'Applied' ? 'success' : 'warning'}>{run.status}</Badge>
                  </div>
                  <p className="mt-1 truncate text-[11px] muted">{run.sourceRef}</p>
                  <p className="mt-1 text-[11px]">{run.newCount} new · {run.conflictCount} conflicts · {run.unsupportedCount} unsupported</p>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="surface overflow-hidden rounded-lg">
          {!selectedRunId ? (
            <EmptyState icon={Compass} title="Select a discovery run" description="Review discovered roles, resources, scopes, permissions, and policies before activating them." />
          ) : detailQ.isLoading ? (
            <div className="p-6"><Loading /></div>
          ) : detailQ.data ? (
            <>
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-4 dark:border-slate-700">
                <div>
                  <h3 className="text-sm font-bold">{detailQ.data.run.connector.toUpperCase()} Review Queue</h3>
                  <p className="text-xs muted">{detailQ.data.items.length} discovered item(s)</p>
                </div>
                {detailQ.data.run.status !== 'Applied' && (
                  <div className="flex flex-wrap items-center gap-3">
                    <label className="flex items-center gap-1.5 text-xs"><input type="checkbox" className="accent-blue-600" checked={overwrite} onChange={e => setOverwrite(e.target.checked)} />Overwrite approved conflicts</label>
                    <Button variant="primary" size="sm" onClick={() => applyRun.mutate()} disabled={applyRun.isPending}><Play size={13} />{applyRun.isPending ? 'Applying...' : 'Apply Approved Items'}</Button>
                  </div>
                )}
              </div>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[680px]">
                  <thead className="bg-slate-50 dark:bg-[#14233a]">
                    <tr>{['Kind', 'Name', 'Status', 'Warning / Notes', 'Action'].map(h => <th key={h} className="table-head px-4 py-3">{h}</th>)}</tr>
                  </thead>
                  <tbody>
                    {detailQ.data.items.map(item => (
                      <tr key={item.id} className="border-t border-slate-100 text-xs dark:border-slate-700">
                        <td className="px-4 py-3 font-mono uppercase">{item.kind}</td>
                        <td className="px-4 py-3 font-semibold">{item.name}</td>
                        <td className="px-4 py-3"><Badge tone={item.status === 'New' || item.status === 'Imported' ? 'success' : item.status === 'Conflict' ? 'warning' : 'danger'}>{item.status}</Badge></td>
                        <td className="px-4 py-3 muted">{item.warning ? <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-300"><AlertTriangle size={12} />{item.warning}</span> : 'Ready'}</td>
                        <td className="px-4 py-3">
                          {item.status === 'Unsupported' || item.status === 'Imported' ? (
                            <span className="muted">{item.status === 'Imported' ? 'Imported' : 'Blocked'}</span>
                          ) : (
                            <div className="flex gap-1">
                              <Button size="sm" variant={item.reviewAction === 'Approve' ? 'primary' : 'secondary'} onClick={() => reviewItem.mutate({ id: item.id, action: 'Approve' })}><Check size={12} />Approve</Button>
                              <Button size="sm" variant={item.reviewAction === 'Skip' ? 'danger' : 'ghost'} onClick={() => reviewItem.mutate({ id: item.id, action: 'Skip' })}><X size={12} />Skip</Button>
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          ) : null}
        </div>
      </div>

      <Dialog open={bundleOpen} onOpenChange={setBundleOpen} title="Stage Authorization Connector Bundle" description="Upload normalized JSON from an external authorization connector for review before activation.">
        <div className="space-y-4">
          <Field label="Connector Name"><input className="field" value={connectorName} onChange={e => setConnectorName(e.target.value)} /></Field>
          <Field label="Authorization Bundle JSON"><textarea className="textarea min-h-44 font-mono text-xs" placeholder='{"roles":[{"name":"editor"}],"resources":[{"name":"Orders","actions":["read","write"]}]}' value={bundleText} onChange={e => setBundleText(e.target.value)} /></Field>
          <div className="flex justify-end gap-2">
            <Button onClick={() => setBundleOpen(false)}>Cancel</Button>
            <Button variant="primary" disabled={!bundleText.trim() || stageBundle.isPending} onClick={() => stageBundle.mutate()}>Stage for Review</Button>
          </div>
        </div>
      </Dialog>
    </>
  )
}
