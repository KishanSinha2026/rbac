import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { CheckCircle2, Circle, ChevronRight, ShieldAlert, SkipForward } from 'lucide-react'
import { api } from '../../lib/api'
import { useUI } from '../../app/store'
import { Badge, Button, ErrorState, Loading, PageHeading } from '../../components/ui'

const stepLinks: Record<number, { label: string; to: string }> = {
  1: { label: 'Configure connection', to: '/application' },
  2: { label: 'Configure identity', to: '/identity' },
  3: { label: 'Integration & kit', to: '/application' },
  4: { label: 'Discovery & mapping', to: '/api-discovery' },
  5: { label: 'Enforcement & validation', to: '/enforcement' },
}

export function SetupPage() {
  const { appId, showToast } = useUI()
  const qc = useQueryClient()
  const targetAppId = appId && appId !== 'global' && appId !== 'primary' ? appId : ''
  const [selectedStep, setSelectedStep] = useState<number | null>(null)

  const onboardingQ = useQuery({
    queryKey: ['onboarding', targetAppId],
    queryFn: () => api.getOnboarding(targetAppId),
    enabled: Boolean(targetAppId),
  })

  const saveState = useMutation({
    mutationFn: (payload: { currentStep: number; completedSteps: number[]; skippedSteps: number[] }) =>
      api.saveOnboarding(targetAppId, payload),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['onboarding', targetAppId] })
      showToast('Onboarding progress saved')
    },
    onError: (err: Error) => showToast(err.message),
  })

  if (onboardingQ.isLoading) return <Loading />
  if (onboardingQ.isError || !onboardingQ.data) {
    return <ErrorState message={onboardingQ.error?.message || 'Unable to load onboarding status'} retry={() => onboardingQ.refetch()} />
  }

  const data = onboardingQ.data
  const activeStep = selectedStep ?? data.currentStep
  const currentMeta = data.steps.find(s => s.step === activeStep) || data.steps[0]
  const doneCount = data.completedSteps.length
  const pct = Math.round((doneCount / data.steps.length) * 100)

  return (
    <>
      <PageHeading
        eyebrow={`Unified 5-step onboarding · ${data.applicationName}`}
        title="Application Onboarding Wizard"
        description="Connect your application, reuse or configure identity, integrate enforcement, discover APIs & authorization, and activate only after mandatory security checks pass."
        action={
          <div className="flex items-center gap-2">
            <Badge tone={data.enforcementMode === 'Enforced' ? 'success' : 'warning'}>{data.enforcementMode}</Badge>
            <Badge tone="info">{doneCount} / {data.steps.length} complete ({pct}%)</Badge>
          </div>
        }
      />

      <div className="mb-6 grid gap-2 sm:grid-cols-5">
        {data.steps.map(step => {
          const isCurrent = step.step === activeStep
          return (
            <button
              key={step.key}
              type="button"
              onClick={() => setSelectedStep(step.step)}
              className={`surface rounded-xl p-3.5 text-left transition ${isCurrent ? 'ring-2 ring-blue-500' : 'hover:border-blue-300'}`}
            >
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-bold uppercase tracking-wider muted">Step {step.step}</span>
                {step.complete ? (
                  <CheckCircle2 size={16} className="text-emerald-500" />
                ) : step.skipped ? (
                  <SkipForward size={15} className="text-slate-400" />
                ) : (
                  <Circle size={15} className="text-slate-300" />
                )}
              </div>
              <p className="mt-1.5 text-xs font-bold text-slate-900 dark:text-white">{step.title}</p>
            </button>
          )
        })}
      </div>

      <div className="surface rounded-xl p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-2xl">
            <p className="section-title">Step {currentMeta.step} of {data.steps.length}</p>
            <h2 className="mt-1 text-xl font-bold text-slate-900 dark:text-white">{currentMeta.title}</h2>
            <p className="mt-2 text-sm muted">{currentMeta.description}</p>
            <p className="mt-3 rounded-lg bg-slate-50 px-3 py-2 font-mono text-xs text-slate-700 dark:bg-[#14233a] dark:text-slate-200">
              Live status: {currentMeta.detail}
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Link to={stepLinks[currentMeta.step]?.to || '/application'}>
              <Button variant="primary">
                {stepLinks[currentMeta.step]?.label || 'Open step'} <ChevronRight size={15} />
              </Button>
            </Link>
            {currentMeta.step < 5 && !currentMeta.complete && (
              <Button
                onClick={() => {
                  const nextSkipped = Array.from(new Set([...data.skippedSteps, currentMeta.step]))
                  saveState.mutate({
                    currentStep: Math.min(5, currentMeta.step + 1),
                    completedSteps: data.completedSteps,
                    skippedSteps: nextSkipped,
                  })
                  setSelectedStep(Math.min(5, currentMeta.step + 1))
                }}
              >
                Skip for now
              </Button>
            )}
          </div>
        </div>

        {currentMeta.step === 5 && (
          <div className="mt-6 border-t border-slate-100 pt-5 dark:border-slate-700">
            <h3 className="text-sm font-bold text-slate-900 dark:text-white">Mandatory Security Readiness Checks</h3>
            <p className="mt-1 text-xs muted">Enforcement cannot be activated until every live check below passes (no simulated completions).</p>
            <div className="mt-4 grid gap-2 sm:grid-cols-2">
              {data.checks.map(chk => (
                <div
                  key={chk.id}
                  className="flex items-center gap-2.5 rounded-lg border border-slate-200 px-3 py-2 text-xs dark:border-slate-700"
                >
                  {chk.passed ? (
                    <CheckCircle2 size={16} className="shrink-0 text-emerald-500" />
                  ) : (
                    <ShieldAlert size={16} className="shrink-0 text-amber-500" />
                  )}
                  <span className={chk.passed ? 'text-slate-800 dark:text-slate-200' : 'muted'}>{chk.label}</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </>
  )
}
