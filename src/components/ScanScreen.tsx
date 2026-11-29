import { langColor } from '../lib/knowledge'
import type { ScanProgress } from '../lib/types'
import { Check } from './Icons'

const STAGES = ['Connecting to GitHub', 'Mapping the file tree', 'Reading source files', 'Tracing imports', 'Detecting architecture', 'Auditing security & code health']

/** Rough share of the total time each stage takes, so the bar moves at an honest pace. */
const WEIGHT = [0.05, 0.08, 0.55, 0.12, 0.08, 0.12]

export default function ScanScreen({ progress, repo, onCancel }: { progress: ScanProgress | null; repo?: string; onCancel: () => void }) {
  const p = progress ?? { stage: 0, label: STAGES[0], discovered: 0, parsed: 0, toParse: 0, imports: 0, recent: [] }
  const within = p.stage === 2 && p.toParse ? Math.min(1, p.parsed / p.toParse) : 0.5
  const pct = Math.min(100, Math.round((WEIGHT.slice(0, p.stage).reduce((s, w) => s + w, 0) + (WEIGHT[p.stage] ?? 0) * within) * 100))

  const meta = (i: number) => {
    if (i === 1 && p.discovered) return `${p.discovered.toLocaleString()} files`
    if (i === 2 && p.toParse) return `${p.parsed} / ${p.toParse}`
    if (i === 3 && p.imports) return `${p.imports.toLocaleString()} imports`
    if (i === 5 && p.findings != null) return `${p.findings.toLocaleString()} findings`
    return ''
  }

  return (
    <div className="scan">
      <div className="scan-card">
        <h2 className="scan-title">Analyzing repository</h2>
        {repo && <div className="scan-repo">{repo}</div>}
        <div className="scan-bar" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}><div style={{ width: `${pct}%` }} /></div>
        <div className="stages">
          {STAGES.map((s, i) => {
            const state = p.stage > i ? 'done' : p.stage === i ? 'active' : 'pending'
            return (
              <div key={s} className={`stage ${state}`}>
                <div className="stage-dot">{state === 'done' ? <Check width={12} height={12} strokeWidth={3} /> : i + 1}</div>
                <span className="stage-label">{s}</span>
                <span className="stage-meta">{meta(i)}</span>
              </div>
            )
          })}
        </div>
        <div className="ticker" aria-hidden>
          {p.recent.map((r) => (
            <div key={r.path}><span className="dot" style={{ background: langColor(r.lang), marginRight: 8 }} />{r.path}</div>
          ))}
        </div>
        <button className="ghost-btn" onClick={onCancel} style={{ marginTop: 4 }}>Cancel</button>
      </div>
    </div>
  )
}
