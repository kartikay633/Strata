import type { Analysis } from '../types'
import { CATEGORY_WEIGHT, overallScore } from './health'
import { summarize } from './security'
import { hasRealVuln } from './osv'
import { OWASP, SEVERITIES, SEVERITY_META, gradeOf, type DependencyVuln, type Finding, type SecurityReport, type Severity } from './types'

export const STRATA_VERSION = '0.2.0'
const HOME = 'https://github.com/kartikay633/Strata'

/** Security report with dependency advisories merged in (they change the score and counts). */
export function mergedSecurity(a: Analysis, vulnFindings: Finding[] = []): SecurityReport {
  if (!vulnFindings.length) return a.audit.security
  return { ...summarize([...a.audit.security.findings, ...vulnFindings], a.audit.security.filesScanned), suppressed: a.audit.security.suppressed }
}

/** Health score recomputed with a different security score (e.g. after the dependency check). */
export function mergedHealth(a: Analysis, security: SecurityReport) {
  const { counts } = security
  const categories = a.audit.health.categories.map((c) => (c.id === 'security'
    ? { ...c, score: security.score, grade: gradeOf(security.score), summary: `${counts.critical} critical, ${counts.high} high, ${counts.medium} medium findings (dependencies included)` }
    : c))
  const score = overallScore(categories)
  return { ...a.audit.health, categories, score, grade: gradeOf(score) }
}

const esc = (s: string) => s.replace(/\|/g, '\\|').replace(/\n/g, ' ')
const loc = (path: string, line?: number) => `\`${path}${line ? `:${line}` : ''}\``

/* ---------------- Markdown ---------------- */

export function toMarkdown(a: Analysis, vulns: DependencyVuln[] = [], vulnFindings: Finding[] = []): string {
  const sec = mergedSecurity(a, vulnFindings)
  const h = mergedHealth(a, sec)
  const repo = `${a.meta.owner}/${a.meta.name}`
  const out: string[] = []
  const push = (...l: string[]) => out.push(...l)

  push(`# Strata audit: ${repo}`, '')
  push(`> Branch \`${a.meta.branch}\` · generated ${new Date().toISOString().slice(0, 10)} by [Strata](${HOME}) v${STRATA_VERSION} · static analysis only, nothing was executed`, '')
  if (a.meta.description) push(a.meta.description, '')

  push('## Scorecard', '', '| Area | Score | Grade | Summary |', '| --- | --- | --- | --- |')
  push(`| **Overall** | **${h.score}** | **${h.grade}** | weighted: ${Object.entries(CATEGORY_WEIGHT).map(([k, w]) => `${k} ${Math.round(w * 100)}%`).join(', ')} |`)
  for (const c of h.categories) push(`| ${c.label} | ${c.score} | ${c.grade} | ${esc(c.summary)} |`)
  push('')

  push('## At a glance', '')
  push(`- **${a.files.length.toLocaleString()}** files mapped, **${a.totalLines.toLocaleString()}** lines read, **${a.links.length.toLocaleString()}** internal import links`)
  push(`- Stack: ${a.stack.map((s) => s.name).join(', ') || 'no well-known frameworks detected'}`)
  push(`- Languages: ${a.languages.slice(0, 6).map((l) => l.name).join(', ')}`)
  push(`- Entry points: ${a.entryPoints.map((e) => `\`${e}\``).join(', ') || 'none detected'}`)
  push(`- Dependencies: ${a.audit.deps.length.toLocaleString()} (${a.audit.deps.filter((d) => d.direct).length} direct)${vulns.filter(hasRealVuln).length ? `, **${vulns.filter(hasRealVuln).length} with known vulnerabilities**` : ''}${vulns.some((v) => !hasRealVuln(v)) ? `, ${vulns.filter((v) => !hasRealVuln(v)).length} unmaintained` : ''}`)
  push('')

  if (h.issues.length) {
    push('## Fix first', '')
    h.issues.slice(0, 15).forEach((i, n) => push(`${n + 1}. **[${SEVERITY_META[i.severity].label}] ${i.title}**${i.path ? ` — ${loc(i.path, i.line)}` : ''}  `, `   ${i.detail} *Fix:* ${i.fix}`))
    push('')
  }

  push('## Security', '')
  push(`Score **${sec.score}/100 (${sec.grade})** from ${sec.rulesRun} rules over ${sec.filesScanned} files.${sec.suppressed ? ` ${sec.suppressed} finding${sec.suppressed > 1 ? 's were' : ' was'} suppressed with \`strata-ignore\` / \`.strataignore\`.` : ''}`, '')
  push('| Severity | Count |', '| --- | --- |', ...SEVERITIES.map((s) => `| ${SEVERITY_META[s].label} | ${sec.counts[s]} |`), '')
  if (sec.byOwasp.length) {
    push('**By OWASP Top 10 (2021):** ' + sec.byOwasp.map((o) => `${o.key} ${o.label} (${o.count})`).join(' · '), '')
  }
  const shown = sec.findings.filter((f) => f.severity !== 'info').slice(0, 60)
  if (shown.length) {
    push('| Severity | Finding | Location | CWE |', '| --- | --- | --- | --- |')
    for (const f of shown) push(`| ${SEVERITY_META[f.severity].label} | ${esc(f.title)}${f.inTest ? ' *(test/example)*' : ''} | ${loc(f.path, f.line)} | ${f.cwe ? `[CWE-${f.cwe}](https://cwe.mitre.org/data/definitions/${f.cwe}.html)` : ''} |`)
    push('')
    push('<details><summary>Details and fixes</summary>', '')
    for (const f of shown.slice(0, 30)) {
      push(`### ${f.title}`, '', `${loc(f.path, f.line)} · ${SEVERITY_META[f.severity].label} · ${f.owasp ? `${f.owasp} ${OWASP[f.owasp]}` : ''} · confidence ${f.confidence}`, '')
      if (f.snippet) push('```', f.snippet, '```')
      push(f.message, '', `**Fix:** ${f.fix}`, '')
    }
    push('</details>', '')
  } else push('No security findings above informational level.', '')

  if (vulns.length) {
    push('## Vulnerable dependencies (OSV.dev)', '', '| Package | Version | Advisories | Worst | Fixed in |', '| --- | --- | --- | --- | --- |')
    for (const v of vulns.slice(0, 50)) {
      const fixed = v.vulns.map((x) => x.fixed).filter(Boolean).pop()
      push(`| ${v.dep.ecosystem} \`${v.dep.name}\`${v.dep.direct ? '' : ' (transitive)'} | ${v.dep.version} | ${v.vulns.map((x) => `[${x.id}](${x.url})`).slice(0, 4).join(', ')}${v.vulns.length > 4 ? ` +${v.vulns.length - 4}` : ''} | ${SEVERITY_META[v.vulns[0].severity].label}${v.vulns[0].cvss != null ? ` (${v.vulns[0].cvss.toFixed(1)})` : ''} | ${fixed ?? '—'} |`)
    }
    push('')
  }

  push('## Code health', '')
  const t = h.testing
  push(`- **Testing:** ${t.testFiles} test files for ${t.sourceFiles} source files; ${t.testedFiles} source files have a matching test${t.frameworks.length ? ` (${t.frameworks.join(', ')})` : ''}. CI runs tests: ${t.ciRunsTests ? 'yes' : 'no'}.`)
  if (t.untestedHubs.length) push(`- **Untested hub files:** ${t.untestedHubs.map((p) => `\`${p}\``).join(', ')}`)
  push(`- **Duplication:** ${h.duplication.pct}% of ${h.duplication.totalLines.toLocaleString()} significant lines`)
  push(`- **Import cycles:** ${h.cycles.length}`)
  for (const c of h.cycles.slice(0, 5)) push(`  - ${[...c, c[0]].map((p) => `\`${p}\``).join(' → ')}`)
  if (h.orphans.length) push(`- **Possibly unused modules:** ${h.orphans.slice(0, 10).map((p) => `\`${p}\``).join(', ')}${h.orphans.length > 10 ? ` and ${h.orphans.length - 10} more` : ''}`)
  push('')
  if (h.functions.length) {
    push('### Most complex functions', '', '| Function | Location | Complexity | Lines | Nesting | Params |', '| --- | --- | --- | --- | --- | --- |')
    for (const f of h.functions.slice(0, 12)) push(`| \`${f.name}\` | ${loc(f.path, f.line)} | ${f.complexity} | ${f.lines} | ${f.maxNesting} | ${f.params} |`)
    push('')
  }
  if (h.files.length) {
    push('### Risk hotspots', '', 'Files where complexity, how many others depend on them, missing tests and security findings overlap.', '', '| File | Risk | Max complexity | Imported by | Tested |', '| --- | --- | --- | --- | --- |')
    for (const f of h.files.slice(0, 10)) push(`| \`${f.path}\` | ${f.risk} | ${f.maxComplexity} | ${f.fanIn} | ${f.tested == null ? '—' : f.tested ? 'yes' : 'no'} |`)
    push('')
  }
  const smellGroups = new Map<string, number>()
  for (const s of h.smells) smellGroups.set(s.title, (smellGroups.get(s.title) ?? 0) + 1)
  if (smellGroups.size) {
    push('### Code smells and bug-prone patterns', '', ...[...smellGroups.entries()].sort((x, y) => y[1] - x[1]).map(([k, n]) => `- ${k}: ${n}`), '')
  }
  if (h.markers.length) {
    const tags = new Map<string, number>()
    for (const m of h.markers) tags.set(m.tag, (tags.get(m.tag) ?? 0) + 1)
    push(`### TODO / FIXME notes`, '', [...tags.entries()].map(([k, n]) => `${k}: ${n}`).join(' · '), '')
  }
  push('### Project hygiene', '', ...h.hygiene.map((c) => `- [${c.ok ? 'x' : ' '}] ${c.label} — ${c.detail}`), '')
  if (h.notes.length) push('## Notes on accuracy', '', ...h.notes.map((n) => `- ${n}`), '')
  push('---', `*Strata reads the code; it does not run it. Pattern-based findings can include false positives — each one links to the exact line so it can be verified.*`)
  return out.join('\n')
}

/* ---------------- SARIF 2.1.0 ---------------- */

const SECURITY_SEVERITY: Record<Severity, string> = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '0.5' }

function lineHash(s: string) {
  let h = 0x811c9dc5
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) }
  return (h >>> 0).toString(16).padStart(8, '0')
}

/** SARIF for GitHub code scanning and IDE viewers. Security findings plus bug-prone code smells. */
export function toSarif(a: Analysis, vulnFindings: Finding[] = []): object {
  const sec = mergedSecurity(a, vulnFindings)
  const smells = a.audit.health.smells.filter((s) => s.severity !== 'info')
  type R = { id: string; title: string; message: string; fix: string; severity: Severity; cwe?: number; owasp?: string; security: boolean; confidence?: string }
  const rules = new Map<string, R>()
  for (const f of sec.findings) if (!rules.has(f.rule)) rules.set(f.rule, { id: f.rule, title: f.title.replace(/\s*\(.*\)$/, ''), message: f.message, fix: f.fix, severity: f.severity, cwe: f.cwe, owasp: f.owasp, security: true, confidence: f.confidence })
  for (const s of smells) if (!rules.has(s.rule)) rules.set(s.rule, { id: s.rule, title: s.title, message: s.message, fix: s.fix, severity: s.severity, security: false })
  const ruleList = [...rules.values()]
  const index = new Map(ruleList.map((r, i) => [r.id, i]))

  const result = (rule: string, severity: Severity, text: string, path: string, line: number, snippet: string) => ({
    ruleId: rule, ruleIndex: index.get(rule), level: SEVERITY_META[severity].sarif,
    message: { text },
    locations: [{ physicalLocation: { artifactLocation: { uri: path, uriBaseId: '%SRCROOT%' }, region: { startLine: Math.max(1, line), ...(snippet ? { snippet: { text: snippet } } : {}) } } }],
    partialFingerprints: { primaryLocationLineHash: `${lineHash(`${rule}:${path}:${snippet.trim()}`)}:1` },
  })

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'Strata', informationUri: HOME, version: STRATA_VERSION, semanticVersion: STRATA_VERSION,
          rules: ruleList.map((r) => ({
            id: r.id, name: r.id.replace(/(^|-)(\w)/g, (_m, _d, c: string) => c.toUpperCase()),
            shortDescription: { text: r.title },
            fullDescription: { text: r.message },
            help: { text: `${r.message}\n\nFix: ${r.fix}`, markdown: `${r.message}\n\n**Fix:** ${r.fix}${r.cwe ? `\n\n[CWE-${r.cwe}](https://cwe.mitre.org/data/definitions/${r.cwe}.html)` : ''}` },
            defaultConfiguration: { level: SEVERITY_META[r.severity].sarif },
            properties: {
              tags: r.security ? ['security', ...(r.cwe ? [`external/cwe/cwe-${r.cwe}`] : []), ...(r.owasp ? [`owasp-${r.owasp.toLowerCase()}`] : [])] : ['maintainability', 'correctness'],
              ...(r.security ? { 'security-severity': SECURITY_SEVERITY[r.severity] } : {}),
              precision: r.confidence === 'high' ? 'high' : r.confidence === 'low' ? 'low' : 'medium',
            },
          })),
        },
      },
      automationDetails: { id: `strata/${a.meta.owner}/${a.meta.name}` },
      results: [
        ...sec.findings.filter((f) => f.severity !== 'info').map((f) => result(f.rule, f.severity, `${f.title}. ${f.message}`, f.path, f.line, f.snippet)),
        ...smells.map((s) => result(s.rule, s.severity, `${s.title}. ${s.message}`, s.path, s.line, s.snippet)),
      ],
    }],
  }
}

/* ---------------- JSON ---------------- */

export function toJSON(a: Analysis, vulns: DependencyVuln[] = [], vulnFindings: Finding[] = []): object {
  const security = mergedSecurity(a, vulnFindings)
  const health = mergedHealth(a, security)
  return {
    tool: { name: 'Strata', version: STRATA_VERSION, url: HOME },
    generatedAt: new Date().toISOString(),
    repo: { ...a.meta },
    summary: {
      files: a.files.length, lines: a.totalLines, imports: a.links.length,
      stack: a.stack.map((s) => s.name), languages: a.languages.map((l) => ({ name: l.name, bytes: l.bytes })), entryPoints: a.entryPoints,
    },
    scores: { overall: health.score, grade: health.grade, categories: health.categories },
    security: { score: security.score, grade: security.grade, counts: security.counts, byOwasp: security.byOwasp, findings: security.findings },
    dependencies: { total: a.audit.deps.length, direct: a.audit.deps.filter((d) => d.direct).length, vulnerable: vulns },
    health: { ...health, categories: undefined },
  }
}
