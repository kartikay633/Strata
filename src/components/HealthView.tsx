import { motion } from 'framer-motion'
import { useMemo, useState } from 'react'
import { healthPrompt } from '../lib/ai'
import { mergedHealth, mergedSecurity } from '../lib/audit/report'
import { GRADE_COLOR, SEVERITY_META, gradeOf, type HealthCategory, type Smell } from '../lib/audit/types'
import type { Analysis } from '../lib/types'
import { AIAnswer } from './AI'
import { Bar, GradeChip, Loc, ScoreRing, SevPill, type VulnState } from './AuditShared'
import type { Nav } from './Dashboard'
import { Bug, Check, Loop, Pulse, X } from './Icons'

const container = { hidden: {}, show: { transition: { staggerChildren: 0.04 } } }
const item = { hidden: { opacity: 0, y: 12 }, show: { opacity: 1, y: 0, transition: { duration: 0.4, ease: [0.2, 0.8, 0.2, 1] } } }
const CAT_COLOR: Record<HealthCategory, string> = { architecture: '#38bdf8', maintainability: '#a78bfa', testing: '#34d399', documentation: '#fbbf24', security: '#ff7ab6' }
const cxColor = (c: number) => (c > 25 ? '#ff4d6d' : c > 15 ? '#ff8c42' : c > 10 ? '#ffd166' : '#34d399')
const name = (p: string) => p.split('/').pop()!

export default function HealthView({ a, nav, vulns }: { a: Analysis; nav: Nav; vulns: VulnState }) {
  const h = useMemo(() => mergedHealth(a, mergedSecurity(a, vulns.findings)), [a, vulns.findings])
  const [smellOpen, setSmellOpen] = useState<string | null>(null)
  const smellGroups = useMemo(() => {
    const m = new Map<string, Smell[]>()
    for (const s of h.smells) m.set(s.rule, [...(m.get(s.rule) ?? []), s])
    const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
    return [...m.values()].sort((x, y) => rank[x[0].severity] - rank[y[0].severity] || y.length - x.length)
  }, [h.smells])
  const maxCx = Math.max(10, ...h.functions.map((f) => f.complexity))

  return (
    <motion.div variants={container} initial="hidden" animate="show" className="grid" style={{ gap: 16 }}>
      {/* hero */}
      <div className="grid g-hero">
        <motion.div variants={item} className="panel panel-pad health-hero">
          <ScoreRing score={h.score} label="overall" size={150} />
          <div style={{ flex: 1, minWidth: 0 }}>
            <h2 style={{ margin: '0 0 4px', fontSize: 22, letterSpacing: '-0.02em', display: 'flex', alignItems: 'center', gap: 8 }}><Pulse width={20} height={20} /> Code health</h2>
            <p className="muted" style={{ margin: '0 0 14px', fontSize: 13 }}>A weighted score across five areas, from complexity, import structure, tests, docs and security findings.</p>
            <div style={{ display: 'grid', gap: 10 }}>
              {h.categories.map((c, i) => (
                <div key={c.id} className="cat-row" onClick={() => c.id === 'security' && nav.go('security')} style={{ cursor: c.id === 'security' ? 'pointer' : undefined }}>
                  <span className="cat-label"><span className="dot" style={{ background: CAT_COLOR[c.id] }} />{c.label}</span>
                  <span className="cat-bar"><Bar value={c.score} color={CAT_COLOR[c.id]} delay={0.25 + i * 0.07} height={7} /></span>
                  <span className="mono" style={{ width: 28, textAlign: 'right', fontSize: 13 }}>{c.score}</span>
                  <GradeChip score={c.score} />
                  <span className="cat-sum">{c.summary}</span>
                </div>
              ))}
            </div>
          </div>
        </motion.div>
        <motion.div variants={item} className="panel panel-pad" style={{ display: 'grid', placeItems: 'center' }}>
          <Radar cats={h.categories} />
        </motion.div>
      </div>

      <motion.div variants={item}>
        <AIAnswer a={a} cacheKey={`${a.meta.owner}/${a.meta.name}@${a.meta.branch}:health`} title="Code review" cta="Review this codebase" effort="medium" prompt={() => healthPrompt(a)} onFile={nav.open} />
      </motion.div>

      {/* fix first + hotspots */}
      <div className="grid g-2">
        <motion.div variants={item} className="panel panel-pad">
          <h3 className="panel-title"><Bug width={14} height={14} /> Fix first <span className="faint" style={{ textTransform: 'none', letterSpacing: 0, fontWeight: 400 }}>· where this codebase is weakest</span></h3>
          {h.issues.length === 0 && <p className="muted">Nothing significant. This codebase is in good shape.</p>}
          <div style={{ display: 'grid', gap: 8 }}>
            {h.issues.slice(0, 12).map((i, n) => (
              <motion.div key={n} className="issue" style={{ borderLeftColor: SEVERITY_META[i.severity].color }} initial={{ opacity: 0, x: -8 }} animate={{ opacity: 1, x: 0 }} transition={{ delay: 0.15 + n * 0.035 }}
                onClick={() => (i.category === 'security' ? nav.go('security') : i.path && nav.open(i.path, i.line))}>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <SevPill s={i.severity} />
                  <span style={{ fontWeight: 600, fontSize: 13.5 }}>{i.title}</span>
                  <span className="cat-tag" style={{ color: CAT_COLOR[i.category] }}>{i.category}</span>
                </div>
                <div className="muted" style={{ fontSize: 12.5, margin: '4px 0' }}>{i.detail}</div>
                <div style={{ fontSize: 12.5 }}><span style={{ color: '#a8f0e2', fontWeight: 600 }}>Fix:</span> <span className="muted">{i.fix}</span></div>
                {i.path && <div style={{ marginTop: 6 }}><Loc path={i.path} line={i.line} onOpen={nav.open} /></div>}
              </motion.div>
            ))}
          </div>
        </motion.div>
        <motion.div variants={item} className="panel panel-pad">
          <h3 className="panel-title">Risk hotspots <span className="faint" style={{ textTransform: 'none', letterSpacing: 0, fontWeight: 400 }}>· complexity × dependents × missing tests × findings</span></h3>
          <div className="hot-table">
            <div className="hot-row head"><span>File</span><span>Risk</span><span title="highest function complexity">Max CC</span><span title="files that import it">Used by</span><span>Tests</span></div>
            {h.files.slice(0, 14).map((f, i) => (
              <motion.div key={f.path} className="hot-row" onClick={() => nav.open(f.path)} initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: 0.2 + i * 0.03 }}>
                <span className="mono hot-path" title={f.path}>{f.path}</span>
                <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}><span style={{ flex: 1 }}><Bar value={f.risk} color={f.risk > 70 ? '#ff4d6d' : f.risk > 45 ? '#ff8c42' : '#ffd166'} delay={0.3 + i * 0.03} height={5} /></span><span className="mono faint" style={{ fontSize: 11, width: 22 }}>{f.risk}</span></span>
                <span className="mono" style={{ color: cxColor(f.maxComplexity) }}>{f.maxComplexity}</span>
                <span className="mono">{f.fanIn}</span>
                <span>{f.tested == null ? <span className="faint">—</span> : f.tested ? <Check width={14} height={14} style={{ color: '#34d399' }} /> : <X width={14} height={14} style={{ color: '#ff8c42' }} />}</span>
              </motion.div>
            ))}
          </div>
        </motion.div>
      </div>

      {/* complexity */}
      <motion.div variants={item} className="panel panel-pad">
        <h3 className="panel-title">Most complex functions <span className="faint" style={{ textTransform: 'none', letterSpacing: 0, fontWeight: 400 }}>· cyclomatic complexity = 1 + branches. Above 10 gets hard to test, above 20 is risky.</span></h3>
        {h.functions.length === 0 && <p className="muted">No functions were measured (complexity is computed for C-family languages and Python).</p>}
        <div className="fn-grid">
          {h.functions.slice(0, 16).map((f, i) => (
            <motion.button key={`${f.path}:${f.line}`} className="fn-card" onClick={() => nav.open(f.path, f.line)} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.1 + i * 0.025 }}>
              <div style={{ display: 'flex', alignItems: 'baseline', gap: 8 }}>
                <span className="mono" style={{ fontWeight: 700, fontSize: 13, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{f.name}()</span>
                <span className="mono" style={{ marginLeft: 'auto', color: cxColor(f.complexity), fontWeight: 800 }}>{f.complexity}</span>
              </div>
              <Bar value={(f.complexity / maxCx) * 100} color={cxColor(f.complexity)} delay={0.2 + i * 0.025} height={4} />
              <div className="faint mono" style={{ fontSize: 11, marginTop: 6, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{name(f.path)}:{f.line} · {f.lines} lines · depth {f.maxNesting} · {f.params} params</div>
            </motion.button>
          ))}
        </div>
      </motion.div>

      <div className="grid g-2">
        {/* cycles */}
        <motion.div variants={item} className="panel panel-pad">
          <h3 className="panel-title"><Loop width={14} height={14} /> Circular imports</h3>
          {h.cycles.length === 0
            ? <p style={{ margin: 0, color: '#34d399', fontSize: 13 }}>✓ No runtime import cycles{a.links.length < 3 ? ' (few internal imports to check)' : ''}.</p>
            : (
              <div style={{ display: 'grid', gap: 12 }}>
                <p className="muted" style={{ margin: 0, fontSize: 12.5 }}>Modules that import each other in a loop load in an order-dependent way, which can surface as undefined imports at runtime, and makes the pieces impossible to reuse separately.</p>
                {h.cycles.slice(0, 6).map((c, i) => <CycleDiagram key={i} cycle={c} onOpen={nav.open} />)}
              </div>
            )}
        </motion.div>
        {/* testing */}
        <motion.div variants={item} className="panel panel-pad">
          <h3 className="panel-title">Testing</h3>
          <div className="stat-row" style={{ gridTemplateColumns: 'repeat(3, 1fr)' }}>
            <div className="stat"><div className="stat-v">{h.testing.testFiles}</div><div className="stat-l">test files</div></div>
            <div className="stat"><div className="stat-v">{h.testing.sourceFiles ? Math.round((h.testing.testedFiles / h.testing.sourceFiles) * 100) : 0}%</div><div className="stat-l">files with a test</div></div>
            <div className="stat"><div className="stat-v" style={{ color: h.testing.ciRunsTests ? '#34d399' : '#ff8c42' }}>{h.testing.ciRunsTests ? 'Yes' : 'No'}</div><div className="stat-l">CI runs tests</div></div>
          </div>
          {h.testing.frameworks.length > 0 && <p className="muted" style={{ fontSize: 12.5, margin: '12px 0 0' }}>Frameworks: {h.testing.frameworks.join(', ')}</p>}
          {h.testing.untestedHubs.length > 0 && (
            <>
              <div className="faint" style={{ fontSize: 11.5, margin: '14px 0 6px' }}>Widely imported files with no matching test</div>
              <div className="dep-list">{h.testing.untestedHubs.map((p) => <button key={p} className="dep" onClick={() => nav.open(p)}>{p}</button>)}</div>
            </>
          )}
          <p className="faint" style={{ fontSize: 11.5, margin: '12px 0 0' }}>A source file counts as tested when a test file shares its name or imports it. This is a map of where tests exist, not line coverage.</p>
        </motion.div>
      </div>

      <div className="grid g-2">
        {/* smells */}
        <motion.div variants={item} className="panel panel-pad">
          <h3 className="panel-title"><Bug width={14} height={14} /> Bug-prone patterns & leftovers</h3>
          {smellGroups.length === 0 && <p style={{ margin: 0, color: '#34d399', fontSize: 13 }}>✓ None found.</p>}
          <div style={{ display: 'grid', gap: 6 }}>
            {smellGroups.map((list) => {
              const s = list[0]
              const isOpen = smellOpen === s.rule
              return (
                <div key={s.rule} className={`smell ${isOpen ? 'open' : ''}`}>
                  <button className="smell-head" onClick={() => setSmellOpen(isOpen ? null : s.rule)}>
                    <SevPill s={s.severity} /> <span style={{ fontWeight: 600, fontSize: 13 }}>{s.title}</span> <span className="count-chip">×{list.length}</span>
                    <span className="chev" style={{ marginLeft: 'auto' }}>{isOpen ? '−' : '+'}</span>
                  </button>
                  {isOpen && (
                    <div style={{ padding: '4px 10px 10px' }}>
                      <p className="muted" style={{ fontSize: 12.5, margin: '0 0 4px' }}>{s.message}</p>
                      <p style={{ fontSize: 12.5, margin: '0 0 8px' }}><span style={{ color: '#a8f0e2', fontWeight: 600 }}>Fix:</span> <span className="muted">{s.fix}</span></p>
                      {list.slice(0, 12).map((x, i) => (
                        <div key={i} className="occ" onClick={() => nav.open(x.path, x.line)}><Loc path={x.path} line={x.line} onOpen={nav.open} /><code className="occ-code">{x.snippet}</code></div>
                      ))}
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        </motion.div>
        {/* duplication + markers */}
        <motion.div variants={item} className="panel panel-pad">
          <h3 className="panel-title">Duplicated code</h3>
          <div style={{ display: 'flex', alignItems: 'baseline', gap: 10 }}>
            <span style={{ fontSize: 30, fontWeight: 800, letterSpacing: '-0.03em', color: h.duplication.pct > 10 ? '#ff8c42' : h.duplication.pct > 4 ? '#ffd166' : '#34d399' }}>{h.duplication.pct}%</span>
            <span className="muted" style={{ fontSize: 12.5 }}>of {h.duplication.totalLines.toLocaleString()} significant lines appear in more than one place</span>
          </div>
          <div style={{ display: 'grid', gap: 6, marginTop: 10 }}>
            {h.duplicates.slice(0, 6).map((d, i) => (
              <div key={i} className="dup-row">
                <span className="mono faint" style={{ fontSize: 11 }}>{d.lines} lines</span>
                <Loc path={d.a.path} line={d.a.start} onOpen={nav.open} />
                <span className="faint">≈</span>
                <Loc path={d.b.path} line={d.b.start} onOpen={nav.open} />
              </div>
            ))}
          </div>
          <h3 className="panel-title" style={{ marginTop: 22 }}>TODO / FIXME notes · {h.markers.length}</h3>
          <div className="dep-list" style={{ maxHeight: 200 }}>
            {h.markers.slice(0, 40).map((m, i) => (
              <button key={i} className="dep" onClick={() => nav.open(m.path, m.line)} title={`${m.path}:${m.line}`}>
                <span className="marker-tag" data-tag={m.tag}>{m.tag}</span> {m.text || <span className="faint">(no text)</span>} <span className="faint" style={{ marginLeft: 'auto' }}>{name(m.path)}:{m.line}</span>
              </button>
            ))}
            {h.markers.length === 0 && <span className="faint" style={{ fontSize: 12 }}>none</span>}
          </div>
        </motion.div>
      </div>

      <div className="grid g-2">
        <motion.div variants={item} className="panel panel-pad">
          <h3 className="panel-title">Project hygiene</h3>
          <div className="hygiene">
            {h.hygiene.map((c) => (
              <div key={c.id} className={`hyg ${c.ok ? 'ok' : 'no'}`}>
                {c.ok ? <Check width={15} height={15} /> : <X width={15} height={15} />}
                <span style={{ fontWeight: 500 }}>{c.label}</span>
                <span className="faint" style={{ fontSize: 11.5, marginLeft: 'auto', textAlign: 'right' }}>{c.detail}</span>
              </div>
            ))}
          </div>
        </motion.div>
        <motion.div variants={item} className="panel panel-pad">
          <h3 className="panel-title">Architecture</h3>
          <p className="muted" style={{ fontSize: 12.5, marginTop: 0 }}>Upward imports (a data or utility module reaching into UI or request handlers) and oversized files make code harder to change safely.</p>
          {h.layerViolations.length === 0 && h.godFiles.length === 0 && h.orphans.length === 0 && <p style={{ margin: 0, color: '#34d399', fontSize: 13 }}>✓ No structural problems detected.</p>}
          {h.layerViolations.slice(0, 6).map((v, i) => (
            <div key={i} className="dup-row"><Loc path={v.from} onOpen={nav.open} /><span className="faint" style={{ fontSize: 11 }}>{v.fromLayer} → {v.toLayer}</span><Loc path={v.to} onOpen={nav.open} /></div>
          ))}
          {h.godFiles.slice(0, 5).map((g) => <div key={g.path} className="dup-row"><Loc path={g.path} onOpen={nav.open} /><span className="faint" style={{ fontSize: 11.5 }}>{g.reasons.join(', ')}</span></div>)}
          {h.orphans.length > 0 && (
            <>
              <div className="faint" style={{ fontSize: 11.5, margin: '12px 0 6px' }}>Not imported by anything (possibly unused): {h.orphans.length}</div>
              <div className="dep-list" style={{ maxHeight: 140 }}>{h.orphans.slice(0, 20).map((p) => <button key={p} className="dep" onClick={() => nav.open(p)}>{p}</button>)}</div>
            </>
          )}
        </motion.div>
      </div>

      {h.notes.length > 0 && (
        <div className="faint" style={{ fontSize: 12 }}>
          {h.notes.map((n, i) => <p key={i} style={{ margin: '0 0 4px' }}>· {n}</p>)}
        </div>
      )}
    </motion.div>
  )
}

/* ---------- pentagon radar ---------- */

function Radar({ cats }: { cats: { id: HealthCategory; label: string; score: number }[] }) {
  const S = 280, cx = S / 2, cy = S / 2 + 6, R = 96
  const pt = (i: number, v: number) => {
    const ang = -Math.PI / 2 + (i * 2 * Math.PI) / cats.length
    return [cx + Math.cos(ang) * R * v, cy + Math.sin(ang) * R * v] as const
  }
  const poly = cats.map((c, i) => pt(i, c.score / 100).join(',')).join(' ')
  const overall = Math.round(cats.reduce((s, c) => s + c.score, 0) / cats.length)
  const color = GRADE_COLOR[gradeOf(overall)]
  return (
    <svg viewBox={`-50 0 ${S + 100} ${S}`} style={{ width: '100%', maxWidth: 400, overflow: 'visible' }}>
      {[0.25, 0.5, 0.75, 1].map((r) => <polygon key={r} points={cats.map((_, i) => pt(i, r).join(',')).join(' ')} fill="none" stroke="rgba(148,163,184,0.14)" />)}
      {cats.map((_, i) => { const [x, y] = pt(i, 1); return <line key={i} x1={cx} y1={cy} x2={x} y2={y} stroke="rgba(148,163,184,0.12)" /> })}
      <motion.polygon points={poly} fill={color + '33'} stroke={color} strokeWidth={2} initial={{ scale: 0, opacity: 0 }} animate={{ scale: 1, opacity: 1 }} transition={{ duration: 0.9, delay: 0.3, ease: [0.2, 0.8, 0.2, 1] }} style={{ transformOrigin: `${cx}px ${cy}px` }} />
      {cats.map((c, i) => {
        const [x, y] = pt(i, c.score / 100)
        const [lx, ly] = pt(i, 1.24)
        return (
          <g key={c.id}>
            <motion.circle cx={x} cy={y} r={4} fill={CAT_COLOR[c.id]} initial={{ scale: 0 }} animate={{ scale: 1 }} transition={{ delay: 0.8 + i * 0.06 }} />
            <text x={lx} y={ly} textAnchor="middle" fontSize={10.5} fill="#cfd5e3" fontWeight={600}>{c.label}</text>
            <text x={lx} y={ly + 13} textAnchor="middle" fontSize={10} fill={CAT_COLOR[c.id]} fontFamily="JetBrains Mono">{c.score}</text>
          </g>
        )
      })}
    </svg>
  )
}

/* ---------- a cycle drawn as a loop of nodes ---------- */

function CycleDiagram({ cycle, onOpen }: { cycle: string[]; onOpen: Nav['open'] }) {
  const n = cycle.length
  if (n > 6) {
    return <div className="cycle-text">{[...cycle, cycle[0]].map((p, i) => <span key={i}>{i > 0 && <span className="faint"> → </span>}<Loc path={p} onOpen={onOpen} /></span>)}</div>
  }
  const W = 460, H = n === 2 ? 70 : 150, cx = W / 2, cy = H / 2, rx = n === 2 ? 130 : 150, ry = n === 2 ? 0 : 50
  const pos = cycle.map((_, i) => {
    const ang = n === 2 ? (i === 0 ? Math.PI : 0) : -Math.PI / 2 + (i * 2 * Math.PI) / n
    return [cx + Math.cos(ang) * rx, cy + Math.sin(ang) * ry] as const
  })
  return (
    <svg viewBox={`0 0 ${W} ${H}`} style={{ width: '100%', overflow: 'visible' }}>
      <defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 0 10 5 0 10z" fill="#ff7ab6" /></marker></defs>
      {pos.map(([x1, y1], i) => {
        const [x2, y2] = pos[(i + 1) % n]
        const bend = n === 2 ? (i === 0 ? -26 : 26) : 0
        const mx = (x1 + x2) / 2, my = (y1 + y2) / 2 + bend
        const d = `M ${x1} ${y1} Q ${mx} ${my} ${x2} ${y2}`
        return (
          <g key={i}>
            <motion.path d={d} fill="none" stroke="#ff7ab6" strokeOpacity={0.55} strokeWidth={1.5} markerEnd="url(#arr)" initial={{ pathLength: 0 }} animate={{ pathLength: 1 }} transition={{ delay: 0.2 + i * 0.15, duration: 0.5 }} />
            <circle r={2.5} fill="#ff7ab6"><animateMotion dur="2s" begin={`${i * 0.4}s`} repeatCount="indefinite" path={d} /></circle>
          </g>
        )
      })}
      {pos.map(([x, y], i) => (
        <g key={cycle[i]} style={{ cursor: 'pointer' }} onClick={() => onOpen(cycle[i])}>
          <rect x={x - 62} y={y - 12} width={124} height={24} rx={8} fill="#121521" stroke="rgba(255,122,182,0.5)" />
          <text x={x} y={y + 4} textAnchor="middle" fontSize={10.5} fill="#e8ebf4" fontFamily="JetBrains Mono">{name(cycle[i]).length > 18 ? name(cycle[i]).slice(0, 16) + '…' : name(cycle[i])}</text>
        </g>
      ))}
    </svg>
  )
}
