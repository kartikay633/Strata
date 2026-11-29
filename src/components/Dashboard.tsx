import { AnimatePresence, motion } from 'framer-motion'
import { useEffect, useRef, useState } from 'react'
import { toJSON, toMarkdown, toSarif } from '../lib/audit/report'
import type { Analysis } from '../lib/types'
import { AIKeyButton } from './AI'
import AskView from './AskView'
import { download, useVulnCheck, type VulnState } from './AuditShared'
import GraphView from './GraphView'
import { Circles, Download, Github, Graph, Grid, Home, Layers, Logo, Pulse, Route, Search, Shield } from './Icons'
import HealthView from './HealthView'
import SecurityView from './SecurityView'
import Inspector from './Inspector'
import LayersView from './LayersView'
import MapView from './MapView'
import Overview from './Overview'
import TourView from './TourView'

export type Tab = 'overview' | 'map' | 'graph' | 'layers' | 'tour' | 'ask' | 'health' | 'security'

const TABS: { id: Tab; label: string; icon: typeof Grid }[] = [
  { id: 'overview', label: 'Overview', icon: Grid },
  { id: 'map', label: 'Map', icon: Circles },
  { id: 'graph', label: 'Graph', icon: Graph },
  { id: 'layers', label: 'Layers', icon: Layers },
  { id: 'tour', label: 'Tour', icon: Route },
  { id: 'ask', label: 'Ask', icon: Search },
  { id: 'health', label: 'Health', icon: Pulse },
  { id: 'security', label: 'Security', icon: Shield },
]

export interface Nav {
  open: (path: string, line?: number) => void
  go: (tab: Tab, focus?: string) => void
}

export default function Dashboard({ a, onHome }: { a: Analysis; onHome: () => void }) {
  const [tab, setTab] = useState<Tab>('overview')
  const [focus, setFocus] = useState<string | undefined>()
  const [inspect, setInspect] = useState<{ path: string; line?: number } | null>(null)
  const vulns = useVulnCheck(a)

  const nav: Nav = {
    open: (path, line) => setInspect({ path, line }),
    go: (t, f) => { setFocus(f); setTab(t); setInspect(null) },
  }

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.target as HTMLElement)?.tagName === 'INPUT') return
      if (e.key === 'Escape') setInspect(null)
      const n = Number(e.key)
      if (n >= 1 && n <= TABS.length && !e.metaKey && !e.ctrlKey) { setTab(TABS[n - 1].id); setFocus(undefined) }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const full = tab === 'map' || tab === 'graph'

  return (
    <div className="dash">
      <header className="topbar">
        <button className="repo-id" onClick={onHome} title="Analyze another repo" style={{ textAlign: 'left' }}>
          <Logo />
          <img src={a.meta.avatar} alt="" />
          <div style={{ minWidth: 0 }}>
            <div className="nm">{a.meta.owner}/<span style={{ color: '#c9c2ff' }}>{a.meta.name}</span></div>
            <div className="faint mono" style={{ fontSize: 11 }}>{a.meta.branch}</div>
          </div>
        </button>
        <nav className="tabs">
          {TABS.map((t, i) => (
            <button key={t.id} className={`tab ${tab === t.id ? 'active' : ''}`} onClick={() => { setTab(t.id); setFocus(undefined) }}>
              {tab === t.id && <motion.div layoutId="tab-pill" className="tab-pill" transition={{ type: 'spring', stiffness: 400, damping: 32 }} />}
              <t.icon width={15} height={15} /> {t.label} <kbd>{i + 1}</kbd>
            </button>
          ))}
        </nav>
        <div style={{ display: 'flex', gap: 8 }}>
          <ExportMenu a={a} vulns={vulns} />
          <AIKeyButton />
          <a className="ghost-btn" href={a.meta.url} target="_blank" rel="noreferrer"><Github width={14} height={14} /> GitHub</a>
          <button className="ghost-btn" onClick={onHome}><Home width={14} height={14} /> New</button>
        </div>
      </header>

      <AnimatePresence mode="wait">
        <motion.main
          key={tab + (focus ?? '')}
          className={`view ${full ? 'full' : ''}`}
          initial={{ opacity: 0, y: 10, filter: 'blur(4px)' }}
          animate={{ opacity: 1, y: 0, filter: 'blur(0px)' }}
          exit={{ opacity: 0, y: -6, filter: 'blur(4px)' }}
          transition={{ duration: 0.28, ease: [0.2, 0.8, 0.2, 1] }}
        >
          {tab === 'overview' && <Overview a={a} nav={nav} vulns={vulns} />}
          {tab === 'map' && <MapView a={a} nav={nav} focus={focus} />}
          {tab === 'graph' && <GraphView a={a} nav={nav} focus={focus} />}
          {tab === 'layers' && <LayersView a={a} nav={nav} />}
          {tab === 'tour' && <TourView a={a} nav={nav} />}
          {tab === 'ask' && <AskView a={a} nav={nav} />}
          {tab === 'health' && <HealthView a={a} nav={nav} vulns={vulns} />}
          {tab === 'security' && <SecurityView a={a} nav={nav} vulns={vulns} />}
        </motion.main>
      </AnimatePresence>

      <AnimatePresence>
        {inspect && <Inspector key="insp" a={a} path={inspect.path} line={inspect.line} nav={nav} vulns={vulns} onClose={() => setInspect(null)} />}
      </AnimatePresence>
    </div>
  )
}

/* ---------- report export ---------- */

function ExportMenu({ a, vulns }: { a: Analysis; vulns: VulnState }) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!open) return
    const close = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false) }
    window.addEventListener('mousedown', close)
    return () => window.removeEventListener('mousedown', close)
  }, [open])
  const base = `strata-${a.meta.owner}-${a.meta.name}`.replace(/[^\w.-]+/g, '_')
  const pending = vulns.status === 'running'
  const items: { label: string; hint: string; run: () => void }[] = [
    { label: 'Markdown report', hint: 'Scorecard, fix-first list, findings — paste into an issue or PR', run: () => download(`${base}-audit.md`, toMarkdown(a, vulns.results, vulns.findings), 'text/markdown') },
    { label: 'SARIF 2.1.0', hint: 'Upload to GitHub code scanning or open in VS Code', run: () => download(`${base}.sarif`, JSON.stringify(toSarif(a, vulns.findings), null, 2), 'application/sarif+json') },
    { label: 'JSON', hint: 'Every metric and finding, machine-readable', run: () => download(`${base}-audit.json`, JSON.stringify(toJSON(a, vulns.results, vulns.findings), null, 2), 'application/json') },
  ]
  return (
    <div style={{ position: 'relative' }} ref={ref}>
      <button className="ghost-btn" onClick={() => setOpen((o) => !o)} aria-expanded={open}><Download width={14} height={14} /> Report</button>
      <AnimatePresence>
        {open && (
          <motion.div className="float-panel export-pop" initial={{ opacity: 0, y: -6, scale: 0.98 }} animate={{ opacity: 1, y: 0, scale: 1 }} exit={{ opacity: 0, y: -6, scale: 0.98 }}>
            <b style={{ fontSize: 13 }}>Export audit</b>
            {pending && <p className="faint" style={{ fontSize: 11.5, margin: '4px 0 0' }}>Dependency check still running — exports will not include it yet.</p>}
            <div style={{ display: 'grid', gap: 4, marginTop: 8 }}>
              {items.map((it) => (
                <button key={it.label} className="export-item" onClick={() => { it.run(); setOpen(false) }}>
                  <span style={{ fontWeight: 600, fontSize: 13 }}>{it.label}</span>
                  <span className="faint" style={{ fontSize: 11.5 }}>{it.hint}</span>
                </button>
              ))}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}
