import { AnimatePresence, motion } from 'framer-motion'
import { useMemo, useState } from 'react'
import { securityPrompt } from '../lib/ai'
import { ECOSYSTEM_LABEL } from '../lib/audit/deps'
import { hasRealVuln } from '../lib/audit/osv'
import { mergedSecurity } from '../lib/audit/report'
import { OWASP, SEVERITIES, SEVERITY_META, type Finding, type FindingKind, type Severity } from '../lib/audit/types'
import type { Analysis } from '../lib/types'
import { AIAnswer } from './AI'
import { Bar, Loc, ScoreRing, SevPill, type VulnState } from './AuditShared'
import type { Nav } from './Dashboard'
import { Alert, Package, Search, Shield } from './Icons'

const KIND_LABEL: Record<FindingKind, string> = { code: 'Code', secret: 'Secrets', config: 'Config & infra', 'supply-chain': 'Supply chain' }
const container = { hidden: {}, show: { transition: { staggerChildren: 0.04 } } }
const item = { hidden: { opacity: 0, y: 12 }, show: { opacity: 1, y: 0, transition: { duration: 0.4, ease: [0.2, 0.8, 0.2, 1] } } }

interface Group { rule: string; title: string; severity: Severity; kind: FindingKind; cwe?: number; owasp?: string; message: string; fix: string; confidence: string; items: Finding[] }

export default function SecurityView({ a, nav, vulns }: { a: Analysis; nav: Nav; vulns: VulnState }) {
  const sec = useMemo(() => mergedSecurity(a, vulns.findings), [a, vulns.findings])
  const [sevs, setSevs] = useState<Set<Severity>>(new Set(['critical', 'high', 'medium', 'low']))
  const [kind, setKind] = useState<FindingKind | 'all'>('all')
  const [hideTests, setHideTests] = useState(true)
  const [q, setQ] = useState('')
  const [open, setOpen] = useState<string | null>(null)

  const groups = useMemo(() => {
    const m = new Map<string, Group>()
    for (const f of sec.findings) {
      if (!sevs.has(f.severity) || (kind !== 'all' && f.kind !== kind) || (hideTests && f.inTest)) continue
      if (q && !`${f.title} ${f.path} ${f.rule} ${f.snippet} CWE-${f.cwe}`.toLowerCase().includes(q.toLowerCase())) continue
      const k = `${f.rule}|${f.severity}`
      const g = m.get(k) ?? { rule: f.rule, title: f.title, severity: f.severity, kind: f.kind, cwe: f.cwe, owasp: f.owasp, message: f.message, fix: f.fix, confidence: f.confidence, items: [] }
      g.items.push(f)
      m.set(k, g)
    }
    return [...m.values()].sort((x, y) => SEVERITIES.indexOf(x.severity) - SEVERITIES.indexOf(y.severity) || y.items.length - x.items.length)
  }, [sec.findings, sevs, kind, hideTests, q])

  const kinds = useMemo(() => {
    const c = new Map<FindingKind, number>()
    for (const f of sec.findings) if (f.severity !== 'info') c.set(f.kind, (c.get(f.kind) ?? 0) + 1)
    return c
  }, [sec.findings])
  const maxOwasp = Math.max(1, ...sec.byOwasp.map((o) => o.count))
  const toggle = (s: Severity) => setSevs((prev) => { const n = new Set(prev); if (n.has(s)) n.delete(s); else n.add(s); return n })
  const testCount = sec.findings.filter((f) => f.inTest).length

  return (
    <motion.div variants={container} initial="hidden" animate="show" className="grid" style={{ gap: 16 }}>
      {/* hero */}
      <div className="grid g-hero">
        <motion.div variants={item} className="panel panel-pad sec-hero">
          <ScoreRing score={sec.score} label="security" />
          <div style={{ flex: 1, minWidth: 0 }}>
            <h2 style={{ margin: '0 0 4px', fontSize: 22, letterSpacing: '-0.02em', display: 'flex', alignItems: 'center', gap: 8 }}><Shield width={20} height={20} /> Security audit</h2>
            <p className="muted" style={{ margin: '0 0 14px', fontSize: 13 }}>
              {sec.rulesRun} rules over {sec.filesScanned} files: source code, secrets, CI workflows, containers, infrastructure and {a.audit.deps.length.toLocaleString()} dependencies. Static analysis only — nothing is executed.{sec.suppressed ? ` ${sec.suppressed} finding${sec.suppressed > 1 ? 's' : ''} suppressed by strata-ignore / .strataignore.` : ''}
            </p>
            <div className="sev-grid">
              {SEVERITIES.map((s, i) => (
                <button key={s} className={`sev-cell ${sevs.has(s) ? '' : 'off'}`} onClick={() => toggle(s)} style={{ borderColor: SEVERITY_META[s].color + (sevs.has(s) ? '55' : '18') }} title={`${sevs.has(s) ? 'Hide' : 'Show'} ${s}`}>
                  <span className="sev-n" style={{ color: SEVERITY_META[s].color }}>{sec.counts[s]}</span>
                  <span className="sev-l">{SEVERITY_META[s].label}</span>
                  <Bar value={(sec.counts[s] / Math.max(1, sec.findings.length)) * 100} color={SEVERITY_META[s].color} delay={0.2 + i * 0.05} height={3} />
                </button>
              ))}
            </div>
          </div>
        </motion.div>
        <motion.div variants={item} className="panel panel-pad">
          <h3 className="panel-title">OWASP Top 10 (2021)</h3>
          <div style={{ display: 'grid', gap: 6 }}>
            {Object.entries(OWASP).map(([key, label], i) => {
              const n = sec.byOwasp.find((o) => o.key === key)?.count ?? 0
              return (
                <div key={key} className={`owasp-row ${n ? '' : 'zero'}`} onClick={() => n && setQ(label.split(' ')[0])} title={n ? 'Filter by this category' : 'No findings'}>
                  <span className="mono faint" style={{ fontSize: 11 }}>{key}</span>
                  <span className="owasp-label">{label}</span>
                  <span className="owasp-bar"><Bar value={(n / maxOwasp) * 100} color={n ? 'linear-gradient(90deg, #ff8c42, #ff4d6d)' : 'transparent'} delay={0.2 + i * 0.03} height={5} /></span>
                  <span className="mono" style={{ fontSize: 12, width: 22, textAlign: 'right' }}>{n || '·'}</span>
                </div>
              )
            })}
          </div>
        </motion.div>
      </div>

      {/* dependencies */}
      <motion.div variants={item} className="panel panel-pad">
        <h3 className="panel-title"><Package width={14} height={14} /> Vulnerable dependencies <span className="faint" style={{ textTransform: 'none', letterSpacing: 0, fontWeight: 400 }}>· via OSV.dev (GitHub Advisories, PyPA, RustSec, Go vuln DB)</span></h3>
        <DepPanel a={a} vulns={vulns} onOpen={nav.open} />
      </motion.div>

      {/* findings */}
      <motion.div variants={item} className="panel panel-pad">
        <div className="find-toolbar">
          <h3 className="panel-title" style={{ margin: 0 }}><Alert width={14} height={14} /> Findings <span className="faint" style={{ textTransform: 'none', letterSpacing: 0 }}>· {groups.reduce((s, g) => s + g.items.length, 0)} shown in {groups.length} groups</span></h3>
          <div className="seg">
            <button className={kind === 'all' ? 'on' : ''} onClick={() => setKind('all')}>All</button>
            {(Object.keys(KIND_LABEL) as FindingKind[]).map((k) => (
              <button key={k} className={kind === k ? 'on' : ''} onClick={() => setKind(k)}>{KIND_LABEL[k]} {kinds.get(k) ? <span className="faint">{kinds.get(k)}</span> : null}</button>
            ))}
          </div>
          <label className="check-toggle"><input type="checkbox" checked={hideTests} onChange={(e) => setHideTests(e.target.checked)} /> Hide tests & examples{testCount ? ` (${testCount})` : ''}</label>
          <div className="search-mini" style={{ marginLeft: 'auto' }}><Search width={13} height={13} /><input value={q} onChange={(e) => setQ(e.target.value)} placeholder="filter: path, rule, CWE…" /></div>
        </div>

        {groups.length === 0 && (
          <div className="empty" style={{ padding: 30 }}>
            <Shield width={28} height={28} style={{ color: '#34d399' }} />
            <p style={{ margin: '10px 0 0' }}>{sec.findings.length ? 'No findings match these filters.' : 'No security findings. Nice.'}</p>
          </div>
        )}

        <div style={{ display: 'grid', gap: 8, marginTop: 14 }}>
          {groups.map((g, gi) => {
            const k = `${g.rule}|${g.severity}`
            const isOpen = open === k
            return (
              <motion.div key={k} className={`finding ${isOpen ? 'open' : ''}`} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: Math.min(gi, 12) * 0.025 }}
                style={{ borderLeftColor: SEVERITY_META[g.severity].color }}>
                <button className="finding-head" onClick={() => setOpen(isOpen ? null : k)}>
                  <SevPill s={g.severity} />
                  <span className="finding-title">{g.title}</span>
                  {g.items.length > 1 && <span className="count-chip">×{g.items.length}</span>}
                  <span className="finding-meta">
                    {g.cwe && <span>CWE-{g.cwe}</span>}
                    {g.owasp && <span>{g.owasp}</span>}
                    <span>{KIND_LABEL[g.kind]}</span>
                  </span>
                  <span className="chev">{isOpen ? '−' : '+'}</span>
                </button>
                {!isOpen && g.items[0] && (
                  <div className="finding-peek"><Loc path={g.items[0].path} line={g.items[0].line} onOpen={nav.open} />{g.items.length > 1 && <span className="faint"> and {g.items.length - 1} more</span>}</div>
                )}
                <AnimatePresence initial={false}>
                  {isOpen && (
                    <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={{ duration: 0.25 }} style={{ overflow: 'hidden' }}>
                      <div className="finding-body">
                        <p className="finding-why">{g.message}</p>
                        <div className="finding-fix"><b>Fix</b> {g.fix}</div>
                        <div className="finding-links">
                          {g.cwe && <a href={`https://cwe.mitre.org/data/definitions/${g.cwe}.html`} target="_blank" rel="noreferrer">CWE-{g.cwe}</a>}
                          {g.owasp && <a href={`https://owasp.org/Top10/${g.owasp}_2021-${OWASP[g.owasp].replace(/ /g, '_')}/`} target="_blank" rel="noreferrer">OWASP {g.owasp}: {OWASP[g.owasp]}</a>}
                          <span className="faint">rule <span className="mono">{g.rule}</span> · confidence {g.confidence}</span>
                        </div>
                        <div className="occ-list">
                          {g.items.slice(0, 25).map((f, i) => (
                            <div key={i} className="occ" onClick={() => nav.open(f.path, f.line)}>
                              <Loc path={f.path} line={f.line} onOpen={nav.open} />
                              {f.inTest && <span className="count-chip">test</span>}
                              {f.snippet && <code className="occ-code">{f.snippet}</code>}
                            </div>
                          ))}
                          {g.items.length > 25 && <div className="faint" style={{ fontSize: 12 }}>…and {g.items.length - 25} more</div>}
                        </div>
                        {g.kind !== 'supply-chain' && a.parsed[g.items[0].path] && (
                          <div style={{ marginTop: 12 }}>
                            <AIAnswer a={a} cacheKey={`${a.meta.owner}/${a.meta.name}@${a.meta.branch}:sec:${g.rule}:${g.items[0].path}:${g.items[0].line}`} title="Security review" cta="Verify & fix with Claude"
                              prompt={() => securityPrompt(a, g.items[0], g.items.length - 1)} onFile={nav.open} />
                          </div>
                        )}
                      </div>
                    </motion.div>
                  )}
                </AnimatePresence>
              </motion.div>
            )
          })}
        </div>
      </motion.div>
      <p className="faint" style={{ fontSize: 12, margin: 0 }}>
        Pattern-based scanning finds likely problems quickly but cannot follow data across files, so expect some false positives and misses. Every finding links to its exact line; with AI on, Claude can verify a finding in context and draft the fix.
      </p>
    </motion.div>
  )
}

function DepPanel({ a, vulns, onOpen }: { a: Analysis; vulns: VulnState; onOpen: Nav['open'] }) {
  const deps = a.audit.deps
  const eco = useMemo(() => {
    const m = new Map<string, number>()
    for (const d of deps) m.set(d.ecosystem, (m.get(d.ecosystem) ?? 0) + 1)
    return [...m.entries()]
  }, [deps])
  if (!deps.length) return <p className="muted" style={{ margin: 0 }}>No dependency manifests or lockfiles were found.</p>

  return (
    <div>
      <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap', alignItems: 'center', fontSize: 12.5 }} className="muted">
        <span><b style={{ color: 'var(--text)' }}>{deps.length.toLocaleString()}</b> packages ({deps.filter((d) => d.direct).length} direct)</span>
        {eco.map(([e, n]) => <span key={e} className="chip" style={{ padding: '2px 9px', fontSize: 11.5 }}>{ECOSYSTEM_LABEL[e as keyof typeof ECOSYSTEM_LABEL]} {n}</span>)}
        {deps.some((d) => !d.exact) && <span className="faint">· no lockfile for some packages: using the lowest version each range allows</span>}
      </div>

      {vulns.status === 'idle' && (
        <div style={{ marginTop: 14, display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
          <button className="btn-primary" style={{ padding: '9px 16px' }} onClick={vulns.run}>Check {deps.length.toLocaleString()} packages for known vulnerabilities</button>
          <span className="faint" style={{ fontSize: 12 }}>{a.meta.private ? 'This repo is private: ' : ''}only package names and versions are sent to api.osv.dev.</span>
        </div>
      )}
      {vulns.status === 'running' && (
        <div style={{ marginTop: 14 }}>
          <div className="muted" style={{ fontSize: 12.5, marginBottom: 6 }}>{vulns.stage === 'query' ? `Querying OSV for ${vulns.total.toLocaleString()} packages…` : `Reading advisories ${vulns.done}/${vulns.total}…`}</div>
          <div className="meter" style={{ height: 4 }}><motion.div className="indeterminate" style={{ width: vulns.stage === 'details' && vulns.total ? `${(vulns.done / vulns.total) * 100}%` : '35%', background: 'linear-gradient(90deg, var(--accent), var(--accent-2))' }} /></div>
        </div>
      )}
      {vulns.status === 'error' && (
        <div className="error-box" style={{ margin: '14px 0 0', maxWidth: 'none', display: 'flex', alignItems: 'center', gap: 10 }}>
          Could not reach OSV.dev: {vulns.error} <button className="ghost-btn" style={{ marginLeft: 'auto' }} onClick={vulns.run}>Retry</button>
        </div>
      )}
      {vulns.status === 'done' && vulns.results.length === 0 && (
        <p style={{ margin: '14px 0 0', color: '#34d399', fontSize: 13 }}>✓ No known vulnerabilities in these versions.</p>
      )}
      {vulns.status === 'done' && vulns.results.length > 0 && (
        <div className="dep-table">
          <div className="dep-row head"><span>Package</span><span>Version</span><span>Advisories</span><span>Worst</span><span>Fixed in</span></div>
          {vulns.results.slice(0, 60).map(({ dep, vulns: vs }, i) => {
            const fixed = vs.map((v) => v.fixed).filter(Boolean).pop()
            return (
              <motion.div key={`${dep.ecosystem}:${dep.name}@${dep.version}`} className="dep-row" initial={{ opacity: 0, x: -8 }} animate={{ opacity: 1, x: 0 }} transition={{ delay: Math.min(i, 15) * 0.03 }}>
                <span className="mono" style={{ minWidth: 0 }}>
                  <button className="dep-name" onClick={() => onOpen(dep.source)} title={`declared in ${dep.source}`}>{dep.name}</button>
                  <span className="faint" style={{ fontSize: 10.5, marginLeft: 6 }}>{ECOSYSTEM_LABEL[dep.ecosystem]}{dep.direct ? '' : ' · transitive'}{dep.dev ? ' · dev' : ''}</span>
                </span>
                <span className="mono">{dep.version}{dep.exact ? '' : '*'}</span>
                <span className="dep-advs">
                  {vs.slice(0, 3).map((v) => <a key={v.id} href={v.url} target="_blank" rel="noreferrer" title={v.summary}>{v.aliases.find((x) => x.startsWith('CVE-')) ?? v.id}</a>)}
                  {vs.length > 3 && <span className="faint">+{vs.length - 3}</span>}
                  <span className="dep-sum">{vs[0].summary}</span>
                </span>
                <span>{hasRealVuln({ dep, vulns: vs }) ? <SevPill s={vs[0].severity} /> : <span className="count-chip">Unmaintained</span>}{vs[0].cvss != null && <span className="faint mono" style={{ fontSize: 11, marginLeft: 6 }}>{vs[0].cvss.toFixed(1)}</span>}</span>
                <span className="mono" style={{ color: fixed ? '#34d399' : 'var(--faint)' }}>{fixed ?? '—'}</span>
              </motion.div>
            )
          })}
        </div>
      )}
    </div>
  )
}
