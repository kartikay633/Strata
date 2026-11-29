import { useMemo, useState } from 'react'
import { repoPrompt } from '../lib/ai'
import { hasRealVuln } from '../lib/audit/osv'
import { mergedHealth, mergedSecurity } from '../lib/audit/report'
import { SEVERITIES } from '../lib/audit/types'
import { LAYERS, LAYER_BY_ID, langColor } from '../lib/knowledge'
import type { Analysis } from '../lib/types'
import { AIAnswer } from './AI'
import { Bar, CAT_COLOR, GradeChip, ScoreRing, SevPill, type VulnState } from './AuditShared'
import type { Nav } from './Dashboard'
import { File, Folder, Fork, Package, Pulse, Shield, Star } from './Icons'

/** Kept for callers that used the animated counter; numbers now render immediately. */
export function Counter({ value }: { value: number; duration?: number }) {
  return <span>{value.toLocaleString()}</span>
}

export function LayerTag({ id }: { id: keyof typeof LAYER_BY_ID }) {
  const l = LAYER_BY_ID[id]
  return <span className="layer-tag"><span className="dot" style={{ background: l.color, width: 7, height: 7 }} />{l.label}</span>
}

const fmtBytes = (b: number) => (b > 1e6 ? (b / 1e6).toFixed(1) + ' MB' : b > 1e3 ? Math.round(b / 1e3) + ' KB' : b + ' B')

export default function Overview({ a, nav, vulns }: { a: Analysis; nav: Nav; vulns: VulnState }) {
  const totalLang = a.languages.reduce((s, l) => s + l.bytes, 0) || 1
  const langs = a.languages.filter((l) => l.bytes / totalLang > 0.004)
  const stackGroups = useMemo(() => {
    const m = new Map<string, string[]>()
    for (const s of a.stack) m.set(s.category, [...(m.get(s.category) ?? []), s.name])
    return [...m.entries()]
  }, [a.stack])
  const totalFiles = a.files.length
  const readmeStep = a.tour.find((t) => t.kind === 'readme')
  const maxScore = a.keyFiles[0]?.score ?? 1
  const [hoverLayer, setHoverLayer] = useState<string | null>(null)

  return (
    <div className="grid" style={{ gap: 16 }}>
      <div className="grid g-hero">
        <section className="panel panel-pad">
          <div style={{ display: 'flex', gap: 12, alignItems: 'center' }}>
            <img src={a.meta.avatar} alt="" style={{ width: 40, height: 40, borderRadius: 8 }} />
            <div style={{ minWidth: 0 }}>
              <div className="faint" style={{ fontSize: 12.5 }}>{a.meta.owner}</div>
              <h1 style={{ fontSize: 22, fontWeight: 650, letterSpacing: '-0.02em', margin: 0 }}>{a.meta.name}</h1>
            </div>
          </div>
          <p style={{ fontSize: 14.5, color: 'var(--text-2)', margin: '14px 0 10px', maxWidth: 680, lineHeight: 1.6 }}>
            {a.meta.description || readmeStep?.body || 'No description provided.'}
          </p>
          {readmeStep && a.meta.description && <p className="muted" style={{ fontSize: 13, margin: '0 0 12px', maxWidth: 680, lineHeight: 1.6 }}>{readmeStep.body}</p>}
          <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', alignItems: 'center', fontSize: 12.5 }} className="muted">
            <span style={{ display: 'flex', gap: 5, alignItems: 'center' }}><Star width={13} height={13} /> {a.meta.stars.toLocaleString()}</span>
            <span style={{ display: 'flex', gap: 5, alignItems: 'center' }}><Fork width={13} height={13} /> {a.meta.forks.toLocaleString()}</span>
            {a.meta.license && <span>{a.meta.license}</span>}
            <span>Updated {new Date(a.meta.updatedAt).toLocaleDateString()}</span>
          </div>
          {a.meta.topics.length > 0 && (
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 12 }}>
              {a.meta.topics.slice(0, 10).map((t) => <span key={t} className="tech" style={{ fontSize: 11.5 }}>{t}</span>)}
            </div>
          )}
          <div className="stat-row" style={{ marginTop: 18 }}>
            <div className="stat"><div className="stat-v">{totalFiles.toLocaleString()}</div><div className="stat-l">files mapped</div></div>
            <div className="stat"><div className="stat-v">{a.totalLines.toLocaleString()}</div><div className="stat-l">lines read</div></div>
            <div className="stat"><div className="stat-v">{a.links.length.toLocaleString()}</div><div className="stat-l">import links</div></div>
            <div className="stat"><div className="stat-v">{a.nodes.length.toLocaleString()}</div><div className="stat-l">modules parsed</div></div>
          </div>
          {a.meta.truncated && <p className="faint" style={{ fontSize: 12, marginBottom: 0 }}>This repo is very large; GitHub returned a partial file tree, so some files may be missing.</p>}
          {(a.limits.mappedFiles < a.limits.totalFiles || a.limits.parsedFiles < a.limits.codeFiles) && (
            <p className="faint" style={{ fontSize: 12, marginBottom: 0 }}>
              Large repo: mapped {a.limits.mappedFiles.toLocaleString()} of {a.limits.totalFiles.toLocaleString()} files and read {a.limits.parsedFiles.toLocaleString()} of {a.limits.codeFiles.toLocaleString()} source files, starting with the most central code.
            </p>
          )}
        </section>

        <section className="panel panel-pad">
          <h3 className="panel-title">Built with</h3>
          {stackGroups.length === 0 && <p className="muted" style={{ margin: 0 }}>No well-known frameworks detected; likely plain {a.languages[0]?.name ?? 'code'}.</p>}
          {stackGroups.map(([cat, names]) => (
            <div key={cat} className="stack-group">
              <div className="stack-cat">{cat}</div>
              <div className="stack-chips">{names.map((n) => <span key={n} className="tech">{n}</span>)}</div>
            </div>
          ))}
        </section>
      </div>

      <ReportCard a={a} nav={nav} vulns={vulns} />

      <AIAnswer a={a} cacheKey={`${a.meta.owner}/${a.meta.name}@${a.meta.branch}:repo`} title="Repo briefing" cta="Write a briefing" prompt={() => repoPrompt(a)} onFile={(p, l) => nav.open(p, l)} />

      <div className="grid g-2">
        <section className="panel panel-pad">
          <h3 className="panel-title">Languages</h3>
          <div className="langbar">
            {langs.map((l) => <div key={l.name} title={l.name} style={{ width: `${(l.bytes / totalLang) * 100}%`, background: l.color }} />)}
          </div>
          <div className="lang-legend">
            {langs.slice(0, 10).map((l) => (
              <span key={l.name} style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <span className="dot" style={{ background: l.color }} /> {l.name} <span className="faint" style={{ fontVariantNumeric: 'tabular-nums' }}>{((l.bytes / totalLang) * 100).toFixed(1)}%</span>
              </span>
            ))}
          </div>
        </section>
        <section className="panel panel-pad">
          <h3 className="panel-title">What the files do <button className="faint" style={{ marginLeft: 'auto', fontSize: 12, textTransform: 'none', letterSpacing: 0, fontWeight: 500 }} onClick={() => nav.go('layers')}>Open layers</button></h3>
          <div className="langbar">
            {LAYERS.filter((l) => a.layerCounts[l.id]).map((l) => (
              <div key={l.id} onMouseEnter={() => setHoverLayer(l.id)} onMouseLeave={() => setHoverLayer(null)}
                style={{ width: `${(a.layerCounts[l.id] / totalFiles) * 100}%`, background: l.color, opacity: hoverLayer && hoverLayer !== l.id ? 0.3 : 1, transition: 'opacity .15s' }} />
            ))}
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(150px, 1fr))', gap: '4px 16px', marginTop: 12 }}>
            {LAYERS.filter((l) => a.layerCounts[l.id]).map((l) => (
              <div key={l.id} onMouseEnter={() => setHoverLayer(l.id)} onMouseLeave={() => setHoverLayer(null)} style={{ fontSize: 12.5, display: 'flex', gap: 8, alignItems: 'center' }}>
                <span className="dot" style={{ background: l.color }} /> {l.label} <span className="faint" style={{ marginLeft: 'auto', fontVariantNumeric: 'tabular-nums' }}>{a.layerCounts[l.id]}</span>
              </div>
            ))}
          </div>
          <p className="muted" style={{ fontSize: 12.5, minHeight: 20, marginBottom: 0 }}>{hoverLayer ? LAYER_BY_ID[hoverLayer as keyof typeof LAYER_BY_ID].blurb : 'Hover a layer to see what it covers.'}</p>
        </section>
      </div>

      <section className="panel panel-pad">
        <h3 className="panel-title"><Folder width={14} height={14} /> Folders</h3>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(250px, 1fr))', gap: 10 }}>
          {a.folders.map((f) => (
            <button key={f.path} className="folder-card" style={{ textAlign: 'left' }} onClick={() => nav.go('map', f.path)}>
              <div className="fc-path"><Folder width={13} height={13} style={{ color: LAYER_BY_ID[f.layer].color }} />{f.path}/</div>
              <div className="fc-role">{f.role}</div>
              <div className="fc-meta">
                <LayerTag id={f.layer} />
                <span>{f.files} files</span>
                <span style={{ display: 'flex', gap: 5, alignItems: 'center' }}><span className="dot" style={{ background: langColor(f.topLang), width: 7, height: 7 }} />{f.topLang}</span>
                <span style={{ marginLeft: 'auto' }}>{fmtBytes(f.bytes)}</span>
              </div>
            </button>
          ))}
        </div>
      </section>

      <div className="grid g-2">
        <section className="panel panel-pad">
          <h3 className="panel-title"><File width={14} height={14} /> Most important files</h3>
          {a.keyFiles.length === 0 && <p className="muted" style={{ margin: 0 }}>No internal imports were found, so importance could not be ranked.</p>}
          {a.keyFiles.map((k, i) => (
            <div key={k.path} className="keyfile" onClick={() => nav.open(k.path)}>
              <span className="rank">{i + 1}</span>
              <div style={{ minWidth: 0, flex: 1 }}>
                <div className="kp">{k.path}</div>
                <div className="kr">{k.reasons.join(' · ')}</div>
                <div className="meter"><div style={{ width: `${(k.score / maxScore) * 100}%`, background: 'var(--line-2)' }} /></div>
              </div>
            </div>
          ))}
        </section>
        <section className="panel panel-pad">
          <h3 className="panel-title"><Package width={14} height={14} /> External packages used</h3>
          {a.externals.length === 0 && <p className="muted" style={{ margin: 0 }}>No external imports detected in the parsed files.</p>}
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
            {a.externals.map((e) => (
              <span key={e.name} className="tech mono" style={{ fontSize: 12 }} title={`imported in ${e.count} files`}>
                {e.name} <span className="faint">{e.count}</span>
              </span>
            ))}
          </div>
          {a.entryPoints.length > 0 && (
            <>
              <h3 className="panel-title" style={{ marginTop: 22 }}>Entry points</h3>
              {a.entryPoints.map((e) => <button key={e} className="dep" style={{ width: '100%' }} onClick={() => nav.open(e)}>{e}</button>)}
            </>
          )}
        </section>
      </div>
    </div>
  )
}

function ReportCard({ a, nav, vulns }: { a: Analysis; nav: Nav; vulns: VulnState }) {
  const sec = useMemo(() => mergedSecurity(a, vulns.findings), [a, vulns.findings])
  const h = useMemo(() => mergedHealth(a, sec), [a, sec])
  const toReview = SEVERITIES.slice(0, 3).reduce((s, x) => s + sec.counts[x], 0)
  return (
    <section className="panel panel-pad report-card">
      <div className="rc-score"><ScoreRing score={h.score} size={112} label="health" /></div>
      <div style={{ minWidth: 0 }}>
        <h3 className="panel-title" style={{ marginBottom: 10 }}><Pulse width={14} height={14} /> Report card</h3>
        <div style={{ display: 'grid', gap: 4 }}>
          {h.categories.map((c) => (
            <div key={c.id} className="rc-cat" onClick={() => nav.go(c.id === 'security' ? 'security' : 'health')}>
              <span style={{ fontSize: 13 }}>{c.label}</span>
              <Bar value={c.score} color={CAT_COLOR[c.id]} />
              <span className="mono" style={{ fontSize: 12, width: 26, textAlign: 'right' }}>{c.score}</span>
              <GradeChip score={c.score} />
            </div>
          ))}
        </div>
      </div>
      <div style={{ minWidth: 0 }}>
        <h3 className="panel-title" style={{ marginBottom: 10 }}>Fix first</h3>
        {h.issues.length === 0 && <p className="muted" style={{ fontSize: 13, margin: 0 }}>No significant issues found.</p>}
        <div style={{ display: 'grid', gap: 2 }}>
          {h.issues.slice(0, 4).map((i, n) => (
            <button key={n} className="rc-issue" onClick={() => (i.category === 'security' ? nav.go('security') : i.path ? nav.open(i.path, i.line) : nav.go('health'))}>
              <SevPill s={i.severity} /> <span>{i.title}</span>
            </button>
          ))}
        </div>
        <div style={{ display: 'flex', gap: 8, marginTop: 12, flexWrap: 'wrap', alignItems: 'center' }}>
          <button className="ghost-btn" onClick={() => nav.go('health')}><Pulse width={13} height={13} /> Health report</button>
          <button className="ghost-btn" onClick={() => nav.go('security')}><Shield width={13} height={13} /> Security{toReview ? ` · ${toReview} to review` : ''}</button>
          {vulns.status === 'running' && <span className="faint" style={{ fontSize: 12 }}>Checking dependencies…</span>}
          {vulns.status === 'done' && vulns.results.some(hasRealVuln) && <span style={{ fontSize: 12, color: 'var(--danger)' }}>{vulns.results.filter(hasRealVuln).length} vulnerable {vulns.results.filter(hasRealVuln).length > 1 ? 'dependencies' : 'dependency'}</span>}
        </div>
      </div>
    </section>
  )
}
