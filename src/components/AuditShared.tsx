import { animate, motion } from 'framer-motion'
import { useCallback, useEffect, useRef, useState } from 'react'
import { checkVulnerabilities, vulnFindings } from '../lib/audit/osv'
import { GRADE_COLOR, SEVERITY_META, gradeOf, type DependencyVuln, type Finding, type Severity } from '../lib/audit/types'
import type { Analysis } from '../lib/types'

/** One colour per health category, shared by the report card, health view and radar. */
export const CAT_COLOR: Record<string, string> = { architecture: '#3fc2ae', maintainability: '#6f9cf0', testing: '#4cc38a', documentation: '#e0a84a', security: '#f2846b' }

/* ---------- score ring ---------- */

export function ScoreRing({ score, size = 132, stroke = 10, label, delay = 0 }: { score: number; size?: number; stroke?: number; label?: string; delay?: number }) {
  const grade = gradeOf(score)
  const color = GRADE_COLOR[grade]
  const r = (size - stroke) / 2
  const c = 2 * Math.PI * r
  const num = useRef<HTMLSpanElement>(null)
  useEffect(() => {
    const ctl = animate(0, score, { duration: 0.7, delay, ease: 'easeOut', onUpdate: (v) => { if (num.current) num.current.textContent = String(Math.round(v)) } })
    return () => ctl.stop()
  }, [score, delay])
  return (
    <div className="score-ring" style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--bg-2)" strokeWidth={stroke} />
        <motion.circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={color} strokeWidth={stroke} strokeLinecap="round"
          strokeDasharray={c} initial={{ strokeDashoffset: c }} animate={{ strokeDashoffset: c * (1 - score / 100) }}
          transition={{ duration: 0.7, delay, ease: 'easeOut' }}
          style={{ transform: 'rotate(-90deg)', transformOrigin: '50% 50%' }} />
      </svg>
      <div className="score-ring-inner">
        <div className="score-grade" style={{ color, fontSize: size * 0.3 }}>{grade}</div>
        <div className="score-num"><span ref={num}>0</span><span className="faint">/100</span></div>
        {label && <div className="score-label">{label}</div>}
      </div>
    </div>
  )
}

export function SevPill({ s, count }: { s: Severity; count?: number }) {
  const m = SEVERITY_META[s]
  return <span className="sev-pill" style={{ color: m.color, background: m.color + '14', borderColor: m.color + '3d' }}>{m.label}{count != null && <b>{count}</b>}</span>
}

export function GradeChip({ score }: { score: number }) {
  const g = gradeOf(score)
  return <span className="grade-chip" style={{ background: GRADE_COLOR[g] }} title={`${score}/100`}>{g}</span>
}

export function Bar({ value, color, delay = 0, height = 6 }: { value: number; color: string; delay?: number; height?: number }) {
  return (
    <div className="meter" style={{ height }}>
      <div style={{ width: `${Math.max(0, Math.min(100, value))}%`, background: color, transitionDelay: `${delay}s` }} />
    </div>
  )
}

export function Loc({ path, line, onOpen }: { path: string; line?: number; onOpen: (p: string, l?: number) => void }) {
  return <button className="file-link" onClick={(e) => { e.stopPropagation(); onOpen(path, line) }} title={path}>{path}{line ? `:${line}` : ''}</button>
}

/* ---------- dependency vulnerability check, shared across views ---------- */

export interface VulnState {
  status: 'idle' | 'running' | 'done' | 'error'
  done: number
  total: number
  stage: 'query' | 'details'
  results: DependencyVuln[]
  findings: Finding[]
  error?: string
  run: () => void
}

const vulnCache = new Map<string, { results: DependencyVuln[]; findings: Finding[] }>()

export function useVulnCheck(a: Analysis): VulnState {
  const key = `${a.meta.owner}/${a.meta.name}@${a.meta.branch}`
  const hit = vulnCache.get(key)
  const [st, setSt] = useState<Omit<VulnState, 'run'>>(hit
    ? { status: 'done', done: 1, total: 1, stage: 'details', ...hit }
    : { status: 'idle', done: 0, total: a.audit.deps.length, stage: 'query', results: [], findings: [] })
  const ctl = useRef<AbortController | null>(null)

  const run = useCallback(() => {
    if (!a.audit.deps.length) return
    ctl.current?.abort()
    const c = new AbortController()
    ctl.current = c
    setSt((s) => ({ ...s, status: 'running', done: 0, error: undefined }))
    checkVulnerabilities(a.audit.deps, { signal: c.signal, onProgress: (done, total, stage) => setSt((s) => ({ ...s, done, total, stage })) })
      .then((results) => {
        const findings = vulnFindings(results, new Map(Object.values(a.parsed).map((p) => [p.path, p.content])))
        vulnCache.set(key, { results, findings })
        setSt({ status: 'done', done: 1, total: 1, stage: 'details', results, findings })
      })
      .catch((e) => { if (!c.signal.aborted) setSt((s) => ({ ...s, status: 'error', error: e instanceof Error ? e.message : String(e) })) })
  }, [a, key])

  // public repos are checked automatically; for private ones, sending dependency names to OSV is opt-in
  useEffect(() => {
    if (!hit && !a.meta.private && a.audit.deps.length) run()
    return () => ctl.current?.abort()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key])

  return { ...st, run }
}

/* ---------- download helper ---------- */

export function download(filename: string, text: string, type = 'text/plain') {
  const url = URL.createObjectURL(new Blob([text], { type }))
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
