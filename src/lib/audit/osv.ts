import type { Dependency, DependencyVuln, Finding, Severity, Vulnerability } from './types'

/**
 * Known-vulnerability lookup through OSV.dev (https://osv.dev), the open database that aggregates
 * GitHub Security Advisories, PyPA, RustSec, the Go vulnerability database and others.
 *
 * One batched query finds which packages are affected, then the advisories themselves are fetched
 * (in parallel, capped) for summaries, severities and fixed versions. Only package names and versions
 * are sent — never source code.
 */

const OSV = 'https://api.osv.dev/v1'
const BATCH = 1000
const MAX_DETAILS = 200

type Fetch = typeof fetch

export interface OsvOptions {
  fetch?: Fetch
  signal?: AbortSignal
  onProgress?: (done: number, total: number, stage: 'query' | 'details') => void
}

/* ---------- CVSS v3.x base score ---------- */

const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const

function roundUp(x: number) {
  const i = Math.round(x * 100000)
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10
}

/** Base score from a CVSS:3.0 / 3.1 vector, per the FIRST specification. Returns null for other formats. */
export function cvss3Score(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//.test(vector)) return null
  const m: Record<string, string> = {}
  for (const part of vector.split('/').slice(1)) { const [k, v] = part.split(':'); m[k] = v }
  const { AV, AC, PR, UI, S, C, I, A } = m
  if (!AV || !AC || !PR || !UI || !S || !C || !I || !A) return null
  const changed = S === 'C'
  const pr = PR === 'N' ? 0.85 : PR === 'L' ? (changed ? 0.68 : 0.62) : PR === 'H' ? (changed ? 0.5 : 0.27) : NaN
  const av = W.AV[AV as keyof typeof W.AV], ac = W.AC[AC as keyof typeof W.AC], ui = W.UI[UI as keyof typeof W.UI]
  const c = W.CIA[C as keyof typeof W.CIA], i = W.CIA[I as keyof typeof W.CIA], a = W.CIA[A as keyof typeof W.CIA]
  if ([pr, av, ac, ui, c, i, a].some((x) => x === undefined || Number.isNaN(x))) return null
  const iss = 1 - (1 - c) * (1 - i) * (1 - a)
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss
  const exploit = 8.22 * av * ac * pr * ui
  if (impact <= 0) return 0
  return changed ? roundUp(Math.min(1.08 * (impact + exploit), 10)) : roundUp(Math.min(impact + exploit, 10))
}

export function severityFromScore(score: number): Severity {
  return score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : score > 0 ? 'low' : 'info'
}

/* ---------- version comparison (good enough for semver, PEP 440 releases and Go) ---------- */

export function compareVersions(a: string, b: string): number {
  const norm = (v: string) => v.replace(/^v/, '').split(/[-+]/)[0].split('.').map((x) => parseInt(x, 10) || 0)
  const x = norm(a), y = norm(b)
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0)
    if (d) return d
  }
  // a pre-release sorts before its release
  const pa = /-/.test(a.replace(/^v/, '')), pb = /-/.test(b.replace(/^v/, ''))
  return pa === pb ? 0 : pa ? -1 : 1
}

/* ---------- parsing an OSV record ---------- */

export function toVulnerability(rec: any, dep: Dependency): Vulnerability {
  let cvss: number | undefined
  for (const s of rec.severity ?? []) {
    const sc = typeof s?.score === 'string' ? cvss3Score(s.score) : null
    if (sc != null) { cvss = Math.max(cvss ?? 0, sc) }
  }
  const dbSev = String(rec.database_specific?.severity ?? rec.affected?.[0]?.ecosystem_specific?.severity ?? '').toUpperCase()
  const fromDb: Severity | undefined = dbSev === 'CRITICAL' ? 'critical' : dbSev === 'HIGH' ? 'high' : dbSev === 'MODERATE' || dbSev === 'MEDIUM' ? 'medium' : dbSev === 'LOW' ? 'low' : undefined
  const informational = String(rec.database_specific?.informational ?? rec.affected?.find((x: any) => x?.database_specific?.informational)?.database_specific?.informational ?? '')
  const notice = informational === 'unmaintained' || informational === 'unsound' ? informational : informational ? 'notice' : undefined
  const severity: Severity = notice === 'unmaintained' || notice === 'notice' ? 'low' : cvss != null ? severityFromScore(cvss) : fromDb ?? 'medium'

  const fixes: string[] = []
  for (const aff of rec.affected ?? []) {
    if (aff.package && (aff.package.name !== dep.name && aff.package.name?.toLowerCase() !== dep.name.toLowerCase())) continue
    for (const r of aff.ranges ?? []) for (const e of r.events ?? []) if (e.fixed && r.type !== 'GIT') fixes.push(e.fixed)
  }
  const fixed = fixes.filter((f) => compareVersions(f, dep.version) > 0).sort(compareVersions)[0]
  const aliases: string[] = rec.aliases ?? []
  const cve = aliases.find((x) => x.startsWith('CVE-'))
  return {
    id: rec.id, aliases, severity, cvss, fixed, notice,
    summary: rec.summary || (rec.details ? String(rec.details).split('\n')[0].slice(0, 200) : `${cve ?? rec.id} in ${dep.name}`),
    url: rec.id.startsWith('GHSA-') ? `https://github.com/advisories/${rec.id}` : `https://osv.dev/vulnerability/${rec.id}`,
    published: rec.published,
  }
}

/* ---------- main entry ---------- */

const detailCache = new Map<string, any>()

export async function checkVulnerabilities(deps: Dependency[], opts: OsvOptions = {}): Promise<DependencyVuln[]> {
  const f = opts.fetch ?? fetch
  const queryable = deps.filter((d) => d.version)
  const ids: string[][] = new Array(queryable.length)

  for (let i = 0; i < queryable.length; i += BATCH) {
    const chunk = queryable.slice(i, i + BATCH)
    const res = await f(`${OSV}/querybatch`, {
      method: 'POST', signal: opts.signal, headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ queries: chunk.map((d) => ({ package: { name: d.name, ecosystem: d.ecosystem }, version: d.version.replace(/^v/, '') })) }), // OSV expects bare versions, Go included
    })
    if (!res.ok) throw new Error(`OSV query failed (${res.status})`)
    const json = await res.json()
    json.results?.forEach((r: any, k: number) => { ids[i + k] = (r?.vulns ?? []).map((v: any) => v.id) })
    opts.onProgress?.(Math.min(i + BATCH, queryable.length), queryable.length, 'query')
  }

  const unique = [...new Set(ids.flat().filter(Boolean))].slice(0, MAX_DETAILS)
  let done = 0
  let next = 0
  await Promise.all(Array.from({ length: Math.min(10, unique.length) }, async () => {
    while (next < unique.length) {
      const id = unique[next++]
      if (!detailCache.has(id)) {
        try {
          const r = await f(`${OSV}/vulns/${encodeURIComponent(id)}`, { signal: opts.signal })
          if (r.ok) detailCache.set(id, await r.json())
        } catch (e) { if ((e as Error)?.name === 'AbortError') throw e }
      }
      opts.onProgress?.(++done, unique.length, 'details')
    }
  }))

  const out: DependencyVuln[] = []
  queryable.forEach((dep, i) => {
    const list = (ids[i] ?? []).map((id) => detailCache.get(id) ?? { id, summary: '' })
      // OSV returns both a GHSA and its PYSEC/GO alias for some packages; keep one per alias group
      .filter((rec, k, arr) => !arr.slice(0, k).some((o) => (o.aliases ?? []).includes(rec.id)))
      .map((rec) => toVulnerability(rec, dep))
    if (list.length) out.push({ dep, vulns: list.sort((a, b) => (b.cvss ?? 0) - (a.cvss ?? 0)) })
  })
  const rank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
  return out.sort((a, b) => rank[a.vulns[0].severity] - rank[b.vulns[0].severity] || Number(b.dep.direct) - Number(a.dep.direct))
}

/** Turn dependency advisories into findings so they appear in the security report, SARIF and score. */
export function vulnFindings(results: DependencyVuln[], texts: Map<string, string>): Finding[] {
  const rank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
  return results.map(({ dep, vulns }) => {
    const worst = [...vulns].sort((a, b) => rank[a.severity] - rank[b.severity])[0]
    const text = texts.get(dep.source) ?? ''
    const idx = text.split('\n').findIndex((l) => l.includes(`"${dep.name}"`) || l.includes(`${dep.name}@`) || l.startsWith(dep.name) || l.includes(` ${dep.name} `) || l.includes(`/${dep.name}`))
    const fixed = vulns.map((v) => v.fixed).filter((x): x is string => !!x).sort(compareVersions).pop()
    // dev-only packages (test runners, bundlers) do not ship to production: grade them down one step
    const down: Record<Severity, Severity> = { critical: 'high', high: 'medium', medium: 'low', low: 'low', info: 'info' }
    const severity: Severity = dep.dev ? down[worst.severity] : worst.severity
    // RustSec and others publish "unmaintained" notices through OSV: worth knowing, but not a vulnerability
    if (vulns.every((v) => v.notice === 'unmaintained')) {
      return {
        rule: 'unmaintained-dependency', kind: 'supply-chain' as const, severity: dep.direct && !dep.dev ? 'low' as const : 'info' as const, cwe: 1104, owasp: 'A06', confidence: 'high' as const,
        title: `${dep.name} is no longer maintained`,
        path: dep.source, line: idx + 1 || 1, snippet: `${dep.ecosystem} ${dep.name} ${dep.version}${dep.direct ? '' : ' (transitive)'}${dep.dev ? ' (dev only)' : ''}`,
        message: `${worst.id}: ${worst.summary}. Nobody fixes bugs or security issues in it any more, so future problems will not be patched.`,
        fix: `Plan a move to a maintained alternative${dep.direct ? '' : ' (it comes in through another package, so watch for that package to switch)'}. See ${worst.url}.`,
      }
    }
    return {
      rule: 'vulnerable-dependency', kind: 'supply-chain' as const, severity, cwe: 1395, owasp: 'A06', confidence: dep.exact ? 'high' as const : 'medium' as const,
      title: `${dep.name}@${dep.version} has ${vulns.length} known vulnerabilit${vulns.length > 1 ? 'ies' : 'y'}`,
      path: dep.source, line: idx + 1 || 1, snippet: `${dep.ecosystem} ${dep.name} ${dep.version}${dep.direct ? '' : ' (transitive)'}${dep.dev ? ' (dev only)' : ''}`,
      message: `${worst.id}${worst.cvss != null ? ` (CVSS ${worst.cvss.toFixed(1)})` : ''}: ${worst.summary}${vulns.length > 1 ? ` — plus ${vulns.length - 1} more advisor${vulns.length > 2 ? 'ies' : 'y'}` : ''}.${dep.exact ? '' : ' Version taken from the lowest version the manifest allows; the installed version may already be newer.'}`,
      fix: fixed ? `Upgrade ${dep.name} to ${fixed} or later${dep.direct ? '' : ` (it comes in transitively — update the parent package or add an override/resolution)`}.` : `No fixed release is listed yet. Check ${worst.url} for workarounds, or replace the package.`,
    }
  })
}

/** True when at least one advisory is a real vulnerability rather than an "unmaintained" notice. */
export const hasRealVuln = (d: DependencyVuln) => d.vulns.some((v) => v.notice !== 'unmaintained' && v.notice !== 'notice')
