import { useEffect, useState } from 'react'
import { Check, ChevronDown, ChevronLeft, ChevronRight, Loader2, Search, X } from 'lucide-react'
import { api } from '../lib/api'
import type { EntityKind, RecordItem } from '../lib/types'

interface BaseProps {
  kind: EntityKind
  placeholder?: string
  pageSizeOptions?: number[]
  valueKey?: 'id' | 'name'
  disabled?: boolean
  statusFilter?: string
  className?: string
}

interface SingleProps extends BaseProps {
  multiple?: false
  value: string
  onChange: (value: string, item?: RecordItem) => void
}

interface MultiProps extends BaseProps {
  multiple: true
  value: string[]
  onChange: (values: string[], items?: RecordItem[]) => void
}

type SearchableSelectProps = SingleProps | MultiProps

/** Reusable server-side searchable, paginated selector (single or multi-select).
 * Preserves selected items across searches and page changes without loading all records upfront.
 */
export function SearchableSelect(props: SearchableSelectProps) {
  const {
    kind,
    placeholder = 'Search...',
    pageSizeOptions = [10, 20, 50],
    valueKey = 'id',
    disabled = false,
    statusFilter,
    className = '',
  } = props

  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [debouncedQuery, setDebouncedQuery] = useState('')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(pageSizeOptions[0] ?? 10)
  const [items, setItems] = useState<RecordItem[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [cache, setCache] = useState<Record<string, RecordItem>>({})

  useEffect(() => {
    const t = setTimeout(() => {
      setDebouncedQuery(query.trim())
      setPage(1)
    }, 250)
    return () => clearTimeout(t)
  }, [query])

  useEffect(() => {
    if (!open) return
    let active = true
    setLoading(true)
    setError('')
    api
      .listPage(kind, { page, pageSize, search: debouncedQuery || undefined, status: statusFilter })
      .then(res => {
        if (!active) return
        setItems(res.items)
        setTotal(res.total)
        setCache(prev => {
          const next = { ...prev }
          for (const item of res.items) next[item[valueKey]] = item
          return next
        })
      })
      .catch(err => {
        if (!active) return
        setError(err instanceof Error ? err.message : 'Unable to load records')
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [open, kind, page, pageSize, debouncedQuery, statusFilter, valueKey])

  const selectedList = props.multiple ? props.value : props.value ? [props.value] : []
  const totalPages = Math.max(1, Math.ceil(total / pageSize))

  function toggleItem(item: RecordItem) {
    const key = item[valueKey]
    setCache(prev => ({ ...prev, [key]: item }))
    if (props.multiple) {
      const exists = props.value.includes(key)
      const next = exists ? props.value.filter(v => v !== key) : [...props.value, key]
      props.onChange(
        next,
        next.map(v => cache[v]).filter((x): x is RecordItem => Boolean(x)),
      )
    } else {
      props.onChange(key, item)
      setOpen(false)
    }
  }

  function clearSelection(key?: string) {
    if (props.multiple) {
      const next = key ? props.value.filter(v => v !== key) : []
      props.onChange(next, next.map(v => cache[v]).filter((x): x is RecordItem => Boolean(x)))
    } else {
      props.onChange('', undefined)
    }
  }

  function displayLabel(key: string) {
    const found = cache[key]
    if (!found) return key
    return found.detail && kind === 'users' ? `${found.name} (${found.detail})` : found.name
  }

  return (
    <div className={`relative ${className}`}>
      <button
        type="button"
        disabled={disabled}
        onClick={() => setOpen(v => !v)}
        className="field flex w-full items-center justify-between gap-2 text-left text-xs disabled:opacity-50"
      >
        <span className={selectedList.length ? 'truncate' : 'muted truncate'}>
          {selectedList.length === 0
            ? placeholder
            : props.multiple
              ? `${selectedList.length} selected`
              : displayLabel(selectedList[0])}
        </span>
        <span className="flex shrink-0 items-center gap-1">
          {selectedList.length > 0 && !disabled && (
            <X
              size={13}
              className="muted hover:text-slate-900 dark:hover:text-white"
              onClick={e => {
                e.stopPropagation()
                clearSelection()
              }}
            />
          )}
          <ChevronDown size={14} className="muted" />
        </span>
      </button>

      {props.multiple && selectedList.length > 0 && (
        <div className="mt-1.5 flex flex-wrap gap-1">
          {selectedList.slice(0, 6).map(k => (
            <span
              key={k}
              className="inline-flex items-center gap-1 rounded-full bg-blue-50 px-2 py-0.5 text-[11px] font-medium text-blue-700 dark:bg-blue-500/10 dark:text-blue-300"
            >
              <span className="max-w-[140px] truncate">{displayLabel(k)}</span>
              <button type="button" onClick={() => clearSelection(k)} aria-label="Remove selection">
                <X size={11} />
              </button>
            </span>
          ))}
          {selectedList.length > 6 && (
            <span className="px-1.5 py-0.5 text-[11px] muted">+{selectedList.length - 6} more</span>
          )}
        </div>
      )}

      {open && (
        <div className="surface absolute z-40 mt-1 w-full min-w-[260px] rounded-lg border border-slate-200 p-2 shadow-lg dark:border-slate-700">
          <div className="relative mb-2">
            <Search size={13} className="muted absolute left-2.5 top-2.5" />
            <input
              autoFocus
              type="text"
              className="field pl-8 text-xs"
              placeholder={kind === 'users' ? 'Search name, email, or username...' : `Search ${kind}...`}
              value={query}
              onChange={e => setQuery(e.target.value)}
            />
          </div>

          <div className="max-h-56 overflow-y-auto">
            {loading ? (
              <div className="flex items-center justify-center gap-2 py-6 text-xs muted">
                <Loader2 size={14} className="animate-spin" /> Loading...
              </div>
            ) : error ? (
              <div className="py-4 text-center text-xs text-red-600">{error}</div>
            ) : items.length === 0 ? (
              <div className="py-4 text-center text-xs muted">No matching {kind} found.</div>
            ) : (
              <ul className="space-y-0.5">
                {items.map(item => {
                  const key = item[valueKey]
                  const selected = selectedList.includes(key)
                  return (
                    <li key={item.id}>
                      <button
                        type="button"
                        onClick={() => toggleItem(item)}
                        className={`flex w-full items-center justify-between gap-2 rounded px-2 py-1.5 text-left text-xs transition-colors ${
                          selected
                            ? 'bg-blue-50 font-semibold text-blue-700 dark:bg-blue-500/15 dark:text-blue-300'
                            : 'hover:bg-slate-50 dark:hover:bg-slate-800'
                        }`}
                      >
                        <span className="min-w-0 truncate">
                          <span className="block truncate">{item.name}</span>
                          {item.detail && <span className="block truncate text-[10px] muted">{item.detail}</span>}
                        </span>
                        {selected && <Check size={13} className="shrink-0" />}
                      </button>
                    </li>
                  )
                })}
              </ul>
            )}
          </div>

          <div className="mt-2 flex items-center justify-between border-t border-slate-100 pt-2 text-[11px] dark:border-slate-700">
            <select
              className="rounded border border-slate-200 bg-transparent px-1 py-0.5 text-[11px] dark:border-slate-700"
              value={pageSize}
              onChange={e => {
                setPageSize(Number(e.target.value))
                setPage(1)
              }}
            >
              {pageSizeOptions.map(sz => (
                <option key={sz} value={sz}>
                  {sz}/page
                </option>
              ))}
            </select>
            <span className="muted">
              {page}/{totalPages} ({total})
            </span>
            <div className="flex items-center gap-1">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage(p => Math.max(1, p - 1))}
                className="rounded p-0.5 hover:bg-slate-100 disabled:opacity-30 dark:hover:bg-slate-800"
                aria-label="Previous page"
              >
                <ChevronLeft size={14} />
              </button>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => setPage(p => Math.min(totalPages, p + 1))}
                className="rounded p-0.5 hover:bg-slate-100 disabled:opacity-30 dark:hover:bg-slate-800"
                aria-label="Next page"
              >
                <ChevronRight size={14} />
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
