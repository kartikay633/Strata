/**
 * Strata audit CLI.
 *
 *   npm run audit -- owner/repo                       audit a GitHub repo
 *   npm run audit -- --local . --name me/app          audit a local checkout (nothing is installed or run)
 *
 * Options:
 *   --format md|json|sarif   report format (default md)
 *   --out <file>             write the report to a file instead of stdout
 *   --fail-on <severity>     exit 1 if any finding is at or above: critical|high|medium|low
 *   --min-score <n>          exit 1 if the overall health score is below n
 *   --no-osv                 skip the OSV.dev dependency vulnerability lookup
 *   --summary <file>         also append a Markdown report to this file (e.g. $GITHUB_STEP_SUMMARY)
 *
 * In GitHub Actions, score, grade, security-score, critical, high and vulnerable-dependencies are
 * written to $GITHUB_OUTPUT.
 *
 * Set GITHUB_TOKEN for private repos or to lift the 60 requests/hour anonymous limit.
 */
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { analyzeRepo, type RepoSource } from '../src/lib/analyze'
import { checkVulnerabilities, hasRealVuln, vulnFindings } from '../src/lib/audit/osv'
import { mergedHealth, mergedSecurity, toJSON, toMarkdown, toSarif } from '../src/lib/audit/report'
import { SEVERITIES, type DependencyVuln, type Finding, type Severity } from '../src/lib/audit/types'
import { parseRepoInput } from '../src/lib/github'
import type { RepoMeta } from '../src/lib/types'

const argv = process.argv.slice(2)
const flag = (name: string) => { const i = argv.indexOf(name); return i === -1 ? undefined : argv[i + 1] }
const has = (name: string) => argv.includes(name)
const positional = argv.filter((a, i) => !a.startsWith('--') && !(i > 0 && argv[i - 1].startsWith('--') && !['--no-osv'].includes(argv[i - 1])))

const format = (flag('--format') ?? 'md') as 'md' | 'json' | 'sarif'
const outFile = flag('--out')
const failOn = flag('--fail-on') as Severity | undefined
const minScore = flag('--min-score') ? Number(flag('--min-score')) : undefined
const local = flag('--local')
const log = (...s: unknown[]) => console.error(...s)

if (!local && !positional[0]) {
  log('usage: npm run audit -- <owner/repo | github url> [--format md|json|sarif] [--out file] [--fail-on high] [--no-osv]\n       npm run audit -- --local <dir> [--name owner/repo] [...]')
  process.exit(2)
}
if (!['md', 'json', 'sarif'].includes(format)) { log(`unknown --format ${format}`); process.exit(2) }
if (failOn && !SEVERITIES.includes(failOn)) { log(`unknown --fail-on ${failOn}`); process.exit(2) }

/* ---------- local checkout source ---------- */

function listLocal(dir: string): string[] {
  try {
    return execFileSync('git', ['-C', dir, 'ls-files', '-z'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }).split('\0').filter(Boolean)
  } catch {
    const out: string[] = []
    const walk = (rel: string) => {
      for (const e of fs.readdirSync(path.join(dir, rel), { withFileTypes: true })) {
        if (['.git', 'node_modules', 'dist', 'build', '.venv', 'venv', '__pycache__', 'target'].includes(e.name)) continue
        const p = rel ? `${rel}/${e.name}` : e.name
        if (e.isDirectory()) walk(p)
        else if (e.isFile()) out.push(p)
      }
    }
    walk('')
    return out
  }
}

function localSource(dir: string, slug: string): RepoSource {
  const abs = path.resolve(dir)
  const [owner, name] = slug.includes('/') ? slug.split('/') : ['local', slug]
  const meta: RepoMeta = {
    owner, name, branch: 'HEAD', description: '', stars: 0, forks: 0, openIssues: 0, url: `https://github.com/${owner}/${name}`,
    topics: [], license: null, updatedAt: new Date().toISOString(), avatar: '', truncated: false,
  }
  return {
    repo: async () => ({
      meta, isPrivate: true,
      tree: listLocal(abs).filter((p) => fs.existsSync(path.join(abs, p))).map((p) => ({ path: p, type: 'blob' as const, size: fs.statSync(path.join(abs, p)).size })),
    }),
    raw: async (_m, p) => { try { return fs.readFileSync(path.join(abs, p), 'utf8') } catch { return null } },
  }
}

/* ---------- run ---------- */

const t0 = Date.now()
let owner = 'local', name = 'repo', branch: string | undefined
let source: RepoSource | undefined
if (local) {
  const slug = flag('--name') ?? path.basename(path.resolve(local))
  source = localSource(local, slug)
} else {
  const p = parseRepoInput(positional[0])
  if (!p) { log(`not a GitHub repo: ${positional[0]}`); process.exit(2) }
  ;({ owner, name, branch } = p)
}

try {
  let lastStage = -1
  const a = await analyzeRepo(owner, name, branch, process.env.GITHUB_TOKEN, (p) => {
    if (p.stage !== lastStage) { lastStage = p.stage; log(`  ${p.label}…`) }
  }, source)

  let vulns: DependencyVuln[] = []
  let vf: Finding[] = []
  if (!has('--no-osv') && a.audit.deps.length) {
    log(`  Checking ${a.audit.deps.length} dependencies against OSV.dev…`)
    try {
      vulns = await checkVulnerabilities(a.audit.deps)
      vf = vulnFindings(vulns, new Map(Object.values(a.parsed).map((p) => [p.path, p.content])))
    } catch (e) { log(`  OSV lookup failed: ${(e as Error).message}`) }
  }

  const report = format === 'md' ? toMarkdown(a, vulns, vf) : JSON.stringify(format === 'sarif' ? toSarif(a, vf) : toJSON(a, vulns, vf), null, 2)
  if (outFile) { fs.writeFileSync(outFile, report); log(`  Wrote ${outFile}`) } else process.stdout.write(report + '\n')
  // a Markdown copy for humans, e.g. --summary "$GITHUB_STEP_SUMMARY" in GitHub Actions
  const summary = flag('--summary')
  if (summary) fs.appendFileSync(summary, (format === 'md' ? report : toMarkdown(a, vulns, vf)) + '\n')

  const sec = mergedSecurity(a, vf)
  const health = mergedHealth(a, sec)
  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(process.env.GITHUB_OUTPUT, [
      `score=${health.score}`, `grade=${health.grade}`, `security-score=${sec.score}`, `security-grade=${sec.grade}`,
      `critical=${sec.counts.critical}`, `high=${sec.counts.high}`, `vulnerable-dependencies=${vulns.filter(hasRealVuln).length}`,
    ].join('\n') + '\n')
  }
  log('')
  log(`${a.meta.owner}/${a.meta.name}: health ${health.grade} (${health.score}/100) · security ${sec.grade} (${sec.score}/100) · ${((Date.now() - t0) / 1000).toFixed(1)}s`)
  log(`  ${health.categories.map((c) => `${c.label} ${c.score}`).join(' · ')}`)
  log(`  findings: ${SEVERITIES.map((s) => `${sec.counts[s]} ${s}`).join(', ')}${vulns.some(hasRealVuln) ? ` · ${vulns.filter(hasRealVuln).length} vulnerable dependencies` : ''}${vulns.some((v) => !hasRealVuln(v)) ? ` · ${vulns.filter((v) => !hasRealVuln(v)).length} unmaintained` : ''}`)

  let fail = false
  if (failOn) {
    const limit = SEVERITIES.indexOf(failOn)
    const hits = sec.findings.filter((f) => SEVERITIES.indexOf(f.severity) <= limit && !f.inTest)
    if (hits.length) { fail = true; log(`\n✖ ${hits.length} finding(s) at or above "${failOn}":`); for (const f of hits.slice(0, 20)) log(`  [${f.severity}] ${f.title} — ${f.path}:${f.line}`) }
  }
  if (minScore != null && health.score < minScore) { fail = true; log(`\n✖ health score ${health.score} is below --min-score ${minScore}`) }
  process.exitCode = fail ? 1 : 0
} catch (e) {
  log(`error: ${(e as Error).message}`)
  process.exitCode = 2
}
