import { describe, expect, it } from 'vitest'
import { analyzeRepo, type RepoSource } from '../src/lib/analyze'
import { mergedHealth, mergedSecurity, toJSON, toMarkdown, toSarif } from '../src/lib/audit/report'
import type { Finding } from '../src/lib/audit/types'
import type { RepoMeta } from '../src/lib/types'

const META: RepoMeta = {
  owner: 'acme', name: 'shop', branch: 'main', description: 'A tiny shop API', stars: 0, forks: 0, openIssues: 0,
  url: 'https://github.com/acme/shop', topics: [], license: null, updatedAt: '2026-01-01T00:00:00Z', avatar: '', truncated: false,
}

// a small Express app with a handful of deliberate problems
const FILES: Record<string, string> = {
  // no "Install" heading on purpose: the install command alone should satisfy the README check
  'README.md': '# Shop\n\nA tiny shop API used to test Strata. It exposes products and orders over HTTP.\n\n```bash\nnpm install shop\n```\n',
  'package.json': JSON.stringify({ name: 'shop', main: 'src/server.js', scripts: { test: 'vitest' }, dependencies: { express: '^4.17.1' }, devDependencies: { vitest: '^2.0.0' } }),
  'src/server.js': [
    "const express = require('express')",
    "const { exec } = require('child_process')",
    "const db = require('./db')",
    "const orders = require('./orders')",
    'const app = express()',
    "app.get('/ping', (req, res) => exec(`ping -c 1 ${req.query.host}`))",
    "app.get('/go', (req, res) => res.redirect(req.query.next))",
    'app.listen(3000)',
  ].join('\n'),
  'src/db.js': "const orders = require('./orders')\nmodule.exports = { find: (id) => conn.query(`SELECT * FROM orders WHERE id = ${id}`) }",
  'src/orders.js': "const db = require('./db')\nfunction total(items) {\n  items.forEach(async (i) => { await db.find(i) })\n  try { return 1 } catch (e) {}\n}\nmodule.exports = { total }",
  '.github/workflows/ci.yml': 'on: issues\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo "${{ github.event.issue.title }}"\n',
  'Dockerfile': 'FROM node\nCOPY . .\nCMD ["node", "src/server.js"]\n',
}

const source: RepoSource = {
  repo: async () => ({ meta: META, isPrivate: false, tree: Object.entries(FILES).map(([path, c]) => ({ path, type: 'blob' as const, size: c.length })) }),
  raw: async (_m, p) => FILES[p] ?? null,
}

describe('full audit of a sample app', async () => {
  const a = await analyzeRepo('acme', 'shop', undefined, undefined, () => {}, source)
  const rules = new Set(a.audit.security.findings.map((f) => f.rule))
  const h = a.audit.health

  it('finds the planted security problems across code, CI and Docker', () => {
    for (const r of ['js-command-injection', 'js-open-redirect', 'js-sql-injection', 'gha-script-injection', 'docker-root-user', 'docker-unpinned-base', 'no-lockfile', 'express-no-helmet']) expect(rules).toContain(r)
    expect(a.audit.security.findings.find((f) => f.rule === 'js-command-injection')!.severity).toBe('critical')
    expect(a.audit.security.grade).toBe('F')
  })

  it('finds the planted health problems', () => {
    expect(h.cycles).toEqual([['src/db.js', 'src/orders.js']])
    expect(h.smells.map((s) => s.rule)).toEqual(expect.arrayContaining(['async-foreach', 'empty-catch']))
    expect(h.testing.testFiles).toBe(0)
    expect(h.issues[0].severity).toBe('critical')
    expect(h.issues.map((i) => i.title)).toContain('No automated tests')
    expect(h.hygiene.find((c) => c.id === 'license')!.ok).toBe(false)
    expect(h.hygiene.find((c) => c.id === 'readme-usage')!.ok).toBe(true)
  })

  it('extracts dependencies from the manifest when there is no lockfile', () => {
    expect(a.audit.deps.map((d) => `${d.name}@${d.version}`)).toEqual(['express@4.17.1', 'vitest@2.0.0'])
  })

  it('exports Markdown with scorecard, fixes and code health', () => {
    const md = toMarkdown(a)
    expect(md).toContain('# Strata audit: acme/shop')
    expect(md).toContain('| **Overall** |')
    expect(md).toContain('## Fix first')
    expect(md).toContain('`src/server.js:6`')
    expect(md).toContain('Circular import')
  })

  it('exports valid SARIF 2.1.0 with security-severity and CWE tags', () => {
    const s = toSarif(a) as any
    expect(s.version).toBe('2.1.0')
    const run = s.runs[0]
    const rule = run.tool.driver.rules.find((r: any) => r.id === 'js-command-injection')
    expect(rule.properties.tags).toContain('external/cwe/cwe-78')
    expect(Number(rule.properties['security-severity'])).toBeGreaterThan(7)
    const res = run.results.find((r: any) => r.ruleId === 'js-command-injection')
    expect(res.locations[0].physicalLocation).toMatchObject({ artifactLocation: { uri: 'src/server.js' }, region: { startLine: 6 } })
    expect(run.results.every((r: any) => run.tool.driver.rules[r.ruleIndex].id === r.ruleId)).toBe(true)
  })

  it('merges dependency advisories into the scores', () => {
    const vf: Finding = { rule: 'vulnerable-dependency', kind: 'supply-chain', severity: 'critical', title: 'x', path: 'package.json', line: 1, snippet: '', message: '', fix: '', confidence: 'high', owasp: 'A06' }
    const sec = mergedSecurity(a, [vf])
    expect(sec.findings.length).toBe(a.audit.security.findings.length + 1)
    expect(sec.findings[0].severity).toBe('critical')
    expect(mergedHealth(a, sec).score).toBeLessThanOrEqual(h.score)
    const j = toJSON(a, [], [vf]) as any
    expect(j.scores.overall).toBe(mergedHealth(a, sec).score)
    expect(j.security.findings.length).toBe(sec.findings.length)
  })
})
