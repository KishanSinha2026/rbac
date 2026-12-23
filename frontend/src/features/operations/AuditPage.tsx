import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Download, FileClock, Search } from 'lucide-react'
import { api } from '../../lib/api'
import { Badge, Button, EmptyState, ErrorState, Loading, PageHeading, statusTone } from '../../components/ui'

export function AuditPage() {
  const [search, setSearch] = useState('')
  const [result, setResult] = useState('')
  const [category, setCategory] = useState('')
  const [page, setPage] = useState(0)

  const query = useQuery({
    queryKey: ['audit', search, result, category],
    queryFn: () => api.audit({ search: search || undefined, result: result || undefined, category: category || undefined }),
  })

  const filtered = useMemo(() => query.data || [], [query.data])
  const pages = Math.max(1, Math.ceil(filtered.length / 12))

  function exportCsv() {
    const rows = [['Time', 'Actor', 'Category', 'Action', 'Target', 'Result', 'Source', 'Duration (ms)'], ...filtered.map(event => [event.time, event.actor, event.category || 'General', event.action, event.target, event.result, event.source, event.durationMs ?? ''])]
    const csv = rows.map(row => row.map(cell => `"${String(cell).replaceAll('"', '""')}"`).join(',')).join('\n')
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }))
    const link = document.createElement('a')
    link.href = url
    link.download = 'nexyom-audit-log.csv'
    link.click()
    URL.revokeObjectURL(url)
  }

  return (
    <>
      <PageHeading eyebrow="Continuous audit logging" title="Audit Logs" description="Searchable, secret-redacted trail across authentication, sync, configuration, policy updates, and authorization decisions." action={<Button onClick={exportCsv} disabled={!filtered.length}><Download size={15} />Export CSV</Button>} />
      <div className="surface overflow-hidden rounded-lg">
        <div className="flex flex-wrap gap-2 border-b border-slate-200 px-4 py-3 dark:border-slate-700">
          <div className="relative"><Search size={15} className="absolute left-3 top-2.5 text-slate-400" /><input className="field w-64 pl-9" placeholder="Search actor, action, target, source" value={search} onChange={e => { setSearch(e.target.value); setPage(0) }} /></div>
          <select className="field w-40" value={result} onChange={e => { setResult(e.target.value); setPage(0) }}>
            <option value="">All results</option><option>Allowed</option><option>Denied</option><option>Changed</option>
          </select>
          <select className="field w-44" value={category} onChange={e => { setCategory(e.target.value); setPage(0) }}>
            <option value="">All categories</option><option>Authorization</option><option>RBAC</option><option>Configuration</option><option>Discovery</option><option>DirectorySync</option><option>Enforcement</option><option>Simulation</option>
          </select>
        </div>
        {query.isLoading ? <div className="p-5"><Loading /></div> : query.isError ? <ErrorState message={query.error.message} retry={() => query.refetch()} /> : filtered.length === 0 ? <EmptyState icon={FileClock} title="No matching events" description="Adjust filters to inspect audit events." /> : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[850px]">
              <thead className="bg-slate-50 dark:bg-[#14233a]">
                <tr>{['Time', 'Actor', 'Category', 'Action', 'Target', 'Result', 'Source'].map(item => <th key={item} className="table-head px-4 py-3">{item}</th>)}</tr>
              </thead>
              <tbody>
                {filtered.slice(page * 12, (page + 1) * 12).map(event => (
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
          <span>{filtered.length} events (sensitive fields automatically redacted)</span>
          <div className="flex items-center gap-2"><Button size="sm" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</Button><span>{page + 1} / {pages}</span><Button size="sm" disabled={page >= pages - 1} onClick={() => setPage(page + 1)}>Next</Button></div>
        </div>
      </div>
    </>
  )
}
