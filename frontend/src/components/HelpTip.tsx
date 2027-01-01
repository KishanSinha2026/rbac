import { useEffect, useRef, useState } from 'react'
import { BookOpen, HelpCircle, X } from 'lucide-react'

export function HelpTip({
  title,
  text,
  steps,
  example,
  tip,
  align = 'right',
}: {
  title: string
  text: string
  steps?: string[]
  example?: string
  tip?: string
  align?: 'left' | 'right'
}) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    const onClick = (event: MouseEvent) => {
      if (ref.current && !ref.current.contains(event.target as Node)) setOpen(false)
    }
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setOpen(false)
    }
    document.addEventListener('mousedown', onClick)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onClick)
      document.removeEventListener('keydown', onKey)
    }
  }, [open])

  return (
    <span ref={ref} className="relative inline-flex align-middle">
      <button
        type="button"
        aria-label={`User manual: ${title}`}
        aria-expanded={open}
        onClick={event => {
          event.stopPropagation()
          setOpen(prev => !prev)
        }}
        className="inline-flex h-5 w-5 items-center justify-center rounded-full border border-blue-200 bg-blue-50 text-blue-600 transition hover:bg-blue-600 hover:text-white focus:outline-none focus:ring-2 focus:ring-blue-400 dark:border-blue-500/30 dark:bg-blue-500/15 dark:text-cyan-400 dark:hover:bg-blue-600 dark:hover:text-white"
      >
        <HelpCircle size={13} strokeWidth={2.2} />
      </button>
      {open && (
        <div
          role="dialog"
          aria-label={title}
          onClick={event => event.stopPropagation()}
          className={`absolute top-7 z-50 max-h-[75vh] w-[22rem] max-w-[calc(100vw-2rem)] overflow-y-auto rounded-xl border border-slate-200 bg-white p-4 text-left text-xs text-slate-700 shadow-2xl dark:border-[#1d3555] dark:bg-[#101d31] dark:text-slate-200 ${align === 'left' ? 'left-0' : 'right-0'}`}
        >
          <div className="flex items-start justify-between gap-2 border-b border-slate-100 pb-2.5 dark:border-slate-700/70">
            <div className="flex items-center gap-2">
              <span className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-lg bg-blue-50 text-blue-600 dark:bg-blue-500/15 dark:text-cyan-400">
                <BookOpen size={13} />
              </span>
              <div>
                <p className="text-[10px] font-bold uppercase tracking-wider text-blue-600 dark:text-cyan-400">User Manual</p>
                <p className="font-bold text-slate-900 dark:text-white">{title}</p>
              </div>
            </div>
            <button
              type="button"
              aria-label="Close manual"
              onClick={() => setOpen(false)}
              className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
            >
              <X size={13} />
            </button>
          </div>

          <p className="mt-3 leading-relaxed text-slate-600 dark:text-slate-300">{text}</p>

          {steps && steps.length > 0 && (
            <div className="mt-3">
              <p className="text-[10px] font-bold uppercase tracking-wider text-slate-400">How to do it</p>
              <ol className="mt-1.5 list-decimal space-y-1 pl-4 text-[11px] leading-relaxed text-slate-600 dark:text-slate-300">
                {steps.map(step => <li key={step}>{step}</li>)}
              </ol>
            </div>
          )}

          {example && (
            <div className="mt-3">
              <p className="text-[10px] font-bold uppercase tracking-wider text-slate-400">Example</p>
              <pre className="mt-1.5 overflow-x-auto whitespace-pre-wrap rounded-lg border border-slate-200 bg-slate-50 p-2.5 font-mono text-[10.5px] leading-relaxed text-slate-800 dark:border-slate-700 dark:bg-[#0b1628] dark:text-cyan-200">{example}</pre>
            </div>
          )}

          {tip && (
            <p className="mt-3 rounded-lg border border-blue-100 bg-blue-50/70 px-2.5 py-2 text-[11px] leading-relaxed text-blue-800 dark:border-blue-500/20 dark:bg-blue-500/10 dark:text-blue-200">
              <strong>Note:</strong> {tip}
            </p>
          )}
        </div>
      )}
    </span>
  )
}
