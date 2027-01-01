import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Download, FileClock, Search, ShieldCheck } from 'lucide-react'
import { api } from '../../lib/api'
import { useUI } from '../../app/store'
import { Badge, Button, EmptyState, ErrorState, Loading, PageHeading, statusTone } from '../../components/ui'

export function AuditPage() {
  const { appId, showToast } = useUI()
  const [search, setSearch] = useState('')
  const [result, setResult] = useState('')
  const [category, setCategory] = useState('')
  const [page, setPage] = useState(1)
  const pageSize = 25

  const query = useQuery({
    queryKey: ['audit-page', appId, page, search, result, category],
    queryFn: () =>
      api.auditPage({
        appId: appId || 'primary',
        page,
        pageSize,
        search: search || undefined,
        result: result || undefined,
        category: category || undefined,
      }),
  })

  const items = query.data?.items || []
  const total = query.data?.total ?? items.length
  const pages = Math.max(1, Math.ceil(total / pageSize))

  async function downloadBlob(fn: () => Promise<{ blob: Blob; filename: string }>) {
    try {
      const { blob, filename } = await fn()
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = filename
      link.click()
      URL.revokeObjectURL(url)
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Export failed')
    }
  }

  return (
    <>
      <PageHeading
        eyebrow="Continuous append-only audit logging"
        title="Audit Logs"
        description="Searchable, secret-redacted trail across authentication, sync, configuration, policy updates, and authorization decisions with 12-month retention protection."
        action={
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => downloadBlob(() => api.exportAccessReviewCsv(appId || 'primary'))}>
              <ShieldCheck size={15} /> Access review CSV
            </Button>
            <Button
              variant="primary"
              onClick={() =>
                downloadBlob(() =>
                  api.exportAuditCsv({
                    appId: appId || 'primary',
                    search: search || undefined,
                    result: result || undefined,
                    category: category || undefined,
                  }),
                )
              }
            >
              <Download size={15} /> Export all CSV
            </Button>
          </div>
        }
      />
      <div className="surface overflow-hidden rounded-lg">
        <div className="flex flex-wrap gap-2 border-b border-slate-200 px-4 py-3 dark:border-slate-700">
          <div className="relative">
            <Search size={15} className="absolute left-3 top-2.5 text-slate-400" />
            <input
              className="field w-64 pl-9"
              placeholder="Search actor, action, target, source"
              value={search}
              onChange={e => {
                setSearch(e.target.value)
                setPage(1)
              }}
            />
          </div>
          <select
            className="field w-40"
            value={result}
            onChange={e => {
              setResult(e.target.value)
              setPage(1)
            }}
          >
            <option value="">All results</option>
            <option>Allowed</option>
            <option>Denied</option>
            <option>Changed</option>
          </select>
          <select
            className="field w-44"
            value={category}
            onChange={e => {
              setCategory(e.target.value)
              setPage(1)
            }}
          >
            <option value="">All categories</option>
            <option>Authorization</option>
            <option>RBAC</option>
            <option>Configuration</option>
            <option>Discovery</option>
            <option>DirectorySync</option>
            <option>Enforcement</option>
            <option>Security</option>
            <option>Lifecycle</option>
            <option>Compliance</option>
            <option>Platform</option>
          </select>
        </div>
        {query.isLoading ? (
          <div className="p-5"><Loading /></div>
        ) : query.isError ? (
          <ErrorState message={query.error.message} retry={() => query.refetch()} />
        ) : items.length === 0 ? (
          <EmptyState icon={FileClock} title="No matching events" description="Adjust filters to inspect audit events." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[850px]">
              <thead className="bg-slate-50 dark:bg-[#14233a]">
                <tr>
                  {['Time', 'Actor', 'Category', 'Action', 'Target', 'Result', 'Source'].map(item => (
                    <th key={item} className="table-head px-4 py-3">{item}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {items.map(event => (
                  <tr key={event.id} className="border-t border-slate-100 text-xs dark:border-slate-700">
                    <td className="whitespace-nowrap px-4 py-3 muted">{new Date(event.time).toLocaleString()}</td>
                    <td className="px-4 py-3 font-semibold">{event.actor}</td>
                    <td className="px-4 py-3"><Badge tone="info">{event.category || 'General'}</Badge></td>
                    <td className="px-4 py-3 font-mono">{event.action}</td>
                    <td className="max-w-[200px] truncate px-4 py-3">{event.target}</td>
                    <td className="px-4 py-3"><Badge tone={statusTone(event.result)}>{event.result}</Badge></td>
                    <td className="px-4 py-3 muted">{event.source}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="flex items-center justify-between border-t border-slate-100 px-4 py-3 text-xs muted dark:border-slate-700">
          <span>Showing {items.length} of {total} total events (append-only · secrets redacted)</span>
          <div className="flex items-center gap-2">
            <Button size="sm" disabled={page <= 1} onClick={() => setPage(p => Math.max(1, p - 1))}>Previous</Button>
            <span>{page} / {pages}</span>
            <Button size="sm" disabled={page >= pages} onClick={() => setPage(p => Math.min(pages, p + 1))}>Next</Button>
          </div>
        </div>
      </div>
    </>
  )
}
