import type { FileEntry, GraphLink, GraphNode, ParsedFile, StackItem } from '../types'
import { functionMetrics, lineCounts } from './complexity'
import { isGenerated } from './generated'
import { applySuppressions, parseIgnoreFile, pathIgnored } from './suppress'
import { findCycles, runtimeLinks } from './graph'
import { findMarkers, findSmells } from './smells'
import { findDuplicates } from './duplicates'

export { findCycles, onlyLocalPyImport, runtimeLinks } from './graph'
export { findMarkers, findSmells } from './smells'
export { findDuplicates } from './duplicates'
import { isTestLike } from './security'
import {
  gradeOf, type FileMetric, type FunctionMetric, type HealthCategory, type HealthReport, type HygieneCheck,
  type Issue, type Marker, type SecurityReport, type Severity, type Smell,
} from './types'

export interface HealthInput {
  files: FileEntry[]
  parsed: Record<string, ParsedFile>
  nodes: GraphNode[]
  links: GraphLink[]
  entryPoints: string[]
  stack: StackItem[]
  readme: string | null
  texts: Map<string, string>
  allPaths: string[]
  security: SecurityReport
  /** true when Strata could not read every source file, so "unused" and "untested" are less certain */
  partial: boolean
}

const CODE_EXT = /\.(ts|tsx|js|jsx|mjs|cjs|mts|cts|vue|svelte|py|go|rs|java|kt|scala|cs|php|rb|swift|dart|c|cc|cpp|h|hpp)$/
const isSource = (f: FileEntry) => CODE_EXT.test(f.path) && !['tests', 'docs', 'config'].includes(f.layer) && !isTestLike(f.path) && !/\.d\.ts$/.test(f.path)

/* ---------------- test mapping ---------------- */

function stemOf(path: string) {
  const name = path.split('/').pop()!.replace(/\.[^.]+$/, '')
  if (/^(index|__init__|mod|main|lib)$/.test(name)) return path.split('/').slice(-2, -1)[0] ?? name
  return name
}

function testStem(path: string) {
  const name = path.split('/').pop()!.replace(/\.[^.]+$/, '')
  return name.replace(/([._-](test|spec|tests|specs|stories))$/i, '').replace(/^(test_|tests?_)/i, '').replace(/(Tests?|Spec|IT)$/, '').replace(/_test$/, '')
}

export function mapTests(files: FileEntry[], parsed: Record<string, ParsedFile>): Map<string, boolean> {
  const tests = files.filter((f) => CODE_EXT.test(f.path) && (f.layer === 'tests' || isTestLike(f.path)) && !/(^|\/)(examples?|docs?|demos?|samples?)\//.test(f.path))
  const stems = new Set(tests.map((t) => testStem(t.path).toLowerCase()))
  const importedByTests = new Set<string>()
  for (const t of tests) for (const imp of parsed[t.path]?.imports ?? []) importedByTests.add(imp)
  const goTestDirs = new Set(tests.filter((t) => t.path.endsWith('_test.go')).map((t) => t.dir))
  const out = new Map<string, boolean>()
  for (const f of files) {
    if (!isSource(f)) continue
    // Rust keeps unit tests in the same file, in a #[cfg(test)] module
    const inlineRust = f.ext === 'rs' && /#\[cfg\(test\)\]|#\[test\]/.test(parsed[f.path]?.content ?? '')
    out.set(f.path, inlineRust || importedByTests.has(f.path) || stems.has(stemOf(f.path).toLowerCase()) || (f.ext === 'go' && goTestDirs.has(f.dir)))
  }
  return out
}

/* ---------------- hygiene ---------------- */

function hygieneChecks(input: HealthInput, ciRunsTests: boolean, testFiles: number, commentRatio: number): HygieneCheck[] {
  const p = input.allPaths
  const has = (re: RegExp) => p.some((x) => re.test(x))
  const readme = input.readme ?? ''
  // strict mode can live in any tsconfig (tsconfig.base.json in monorepos, or a nested app's own config)
  const tsconfigs = [...input.texts].filter(([path]) => /(^|\/)[tj]sconfig[\w.-]*\.json$/.test(path)).map(([, t]) => t)
  const ciText = [...input.texts].filter(([path]) => CI_FILES.test(path)).map(([, t]) => t).join('\n')
  const pkgScripts = [...input.texts].filter(([path]) => /(^|\/)package\.json$/.test(path))
    .map(([, t]) => { try { return JSON.stringify(JSON.parse(t).scripts ?? {}) } catch { return '' } }).join(' ')
  // linters are often run from CI or an npm script rather than configured with a dotfile
  const lintRun = /\b(cargo clippy|eslint|next lint|biome (check|lint)|oxlint|ruff check|flake8|pylint|golangci-lint|rubocop|swiftlint|ktlint|detekt)\b/.test(`${ciText} ${pkgScripts}`) || /"lint"\s*:/.test(pkgScripts)
  const isTS = input.files.some((f) => /\.(ts|tsx)$/.test(f.path))
  const isPy = input.files.some((f) => f.ext === 'py')
  const checks: HygieneCheck[] = [
    { id: 'readme', label: 'README', ok: readme.length > 200, detail: readme ? `${readme.length.toLocaleString()} characters` : 'missing', weight: 30, category: 'documentation' },
    { id: 'readme-usage', label: 'README explains install and usage', ok: /#+\s*(install|getting started|setup|quick ?start|usage|run|how to use)/i.test(readme) || /\b(npm (i|install)|yarn add|pnpm add|pip install|poetry add|go (get|install)|cargo (add|install)|gem install|composer require|brew install|docker run)\b/.test(readme), detail: 'looks for Install / Usage / Getting started sections', weight: 15, category: 'documentation' },
    { id: 'license', label: 'License file', ok: has(/^(LICEN[SC]E|COPYING)(\.\w+)?$/i), detail: 'without a license nobody can legally reuse the code', weight: 15, category: 'documentation' },
    { id: 'contributing', label: 'Contributing guide', ok: has(/(^|\/)CONTRIBUTING(\.\w+)?$/i), detail: 'CONTRIBUTING.md', weight: 8, category: 'documentation' },
    { id: 'changelog', label: 'Changelog or releases notes', ok: has(/(^|\/)(CHANGELOG|CHANGES|HISTORY|RELEASES)(\.\w+)?$/i), detail: 'CHANGELOG.md', weight: 5, category: 'documentation' },
    { id: 'comments', label: 'Code is commented', ok: commentRatio >= 0.06, detail: `${(commentRatio * 100).toFixed(1)}% of lines are comments or docstrings`, weight: 10, category: 'documentation' },
    { id: 'tests', label: 'Automated tests', ok: testFiles > 0, detail: `${testFiles} test file${testFiles === 1 ? '' : 's'}`, weight: 0, category: 'testing' },
    { id: 'ci', label: 'Continuous integration', ok: has(/^\.github\/workflows\/.+\.ya?ml$|^\.gitlab-ci\.yml$|^\.circleci\/|^\.travis\.yml$|^azure-pipelines\.yml$|^Jenkinsfile$|^bitbucket-pipelines\.yml$/), detail: 'GitHub Actions, GitLab CI, CircleCI…', weight: 0, category: 'testing' },
    { id: 'ci-tests', label: 'CI runs the tests', ok: ciRunsTests, detail: 'a CI config mentions a test command', weight: 0, category: 'testing' },
    { id: 'lint', label: 'Linter configured', ok: lintRun || has(/(^|\/)(\.eslintrc(\.\w+)?|eslint\.config\.\w+|biome\.jsonc?|\.ruff\.toml|ruff\.toml|\.flake8|\.pylintrc|\.golangci\.ya?ml|clippy\.toml|\.rubocop\.yml|phpcs\.xml|\.swiftlint\.yml|detekt\.yml|\.oxlintrc\.json)$/) || /\[tool\.(ruff|pylint|flake8)\]/.test(input.texts.get('pyproject.toml') ?? '') || /"eslintConfig"/.test(input.texts.get('package.json') ?? ''), detail: 'ESLint, Biome, Ruff, golangci-lint, RuboCop…', weight: 0, category: 'maintainability' },
    { id: 'format', label: 'Formatter configured', ok: has(/(^|\/)(\.prettierrc(\.\w+)?|prettier\.config\.\w+|biome\.jsonc?|\.editorconfig|rustfmt\.toml|\.rustfmt\.toml|\.clang-format)$/) || /\[tool\.(black|ruff)/.test(input.texts.get('pyproject.toml') ?? '') || input.files.some((f) => f.ext === 'go'), detail: 'Prettier, Biome, Black, gofmt, rustfmt…', weight: 0, category: 'maintainability' },
    { id: 'gitignore', label: '.gitignore', ok: has(/^\.gitignore$/), detail: 'keeps build output and secrets out of git', weight: 0, category: 'maintainability' },
  ]
  if (isTS) checks.push({ id: 'ts-strict', label: 'TypeScript strict mode', ok: tsconfigs.some((t) => /"strict"\s*:\s*true/.test(t)), detail: 'compilerOptions.strict catches null and any bugs at compile time', weight: 0, category: 'maintainability' })
  if (isPy) checks.push({ id: 'py-types', label: 'Python type checking', ok: has(/(^|\/)(mypy\.ini|\.mypy\.ini|pyrightconfig\.json|py\.typed)$/) || /\[tool\.(mypy|pyright)\]/.test(input.texts.get('pyproject.toml') ?? ''), detail: 'mypy or pyright configured', weight: 0, category: 'maintainability' })
  return checks
}

/* ---------------- main ---------------- */

const CATEGORY_LABEL: Record<HealthCategory, string> = {
  architecture: 'Architecture', maintainability: 'Maintainability', testing: 'Testing', documentation: 'Documentation', security: 'Security',
}
export const CATEGORY_WEIGHT: Record<HealthCategory, number> = { architecture: 0.2, maintainability: 0.25, testing: 0.2, documentation: 0.1, security: 0.25 }

const clamp = (n: number) => Math.max(0, Math.min(100, Math.round(n)))
const SMELL_WEIGHT: Record<Severity, number> = { critical: 6, high: 4, medium: 2, low: 0.6, info: 0.15 }
const LAYER_RANK: Record<string, number> = { interface: 0, api: 1, logic: 2, data: 3, utils: 4 }

/** Intermediate results shared by the scoring and issue-building stages. */
interface Measured {
  input: HealthInput
  byPath: Map<string, FileEntry>
  fanIn: Map<string, number>
  fanOut: Map<string, number>
  cycles: string[][]
  layerViolations: HealthReport['layerViolations']
  perFile: Map<string, { lines: number; code: number; comments: number; fns: FunctionMetric[] }>
  functions: FunctionMetric[]
  markers: Marker[]
  smells: Smell[]
  codeLines: number
  commentLines: number
  dup: ReturnType<typeof findDuplicates>
  dupPct: number
  orphans: string[]
  godFiles: HealthReport['godFiles']
  files: FileMetric[]
  testing: HealthReport['testing']
  hubCount: number
  hygiene: HygieneCheck[]
  notes: string[]
}

const ISSUE_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
const BUG_SMELLS = new Set(['async-foreach', 'async-promise-executor', 'mutable-default', 'bare-except', 'empty-catch', 'swallowed-exception', 'debugger-statement', 'debug-breakpoint', 'go-empty-err', 'rust-todo'])
const plural = (n: number, word: string, many = word + 's') => `${n} ${n === 1 ? word : many}`

export function analyzeHealth(input: HealthInput): HealthReport {
  const m = measure(input)
  const categories = scoreCategories(m)
  const score = overallScore(categories)
  m.notes.push('Complexity is estimated from the source text (1 + branches per function), not from a compiler, so treat the numbers as relative.')
  if (m.cycles.length) m.notes.push('TypeScript type-only imports are left out of the cycle check because they disappear at runtime.')
  return {
    score, grade: gradeOf(score), categories, cycles: m.cycles, orphans: m.orphans, layerViolations: m.layerViolations.slice(0, 30), godFiles: m.godFiles,
    functions: [...m.functions].sort((a, b) => b.complexity - a.complexity).slice(0, 60),
    files: m.files.slice(0, 80), markers: m.markers.slice(0, 120), smells: m.smells.slice(0, 150), duplicates: m.dup.blocks,
    duplication: { duplicatedLines: m.dup.duplicatedLines, totalLines: m.dup.totalLines, pct: Math.round(m.dupPct * 10) / 10 },
    testing: m.testing, hygiene: m.hygiene, issues: buildIssues(m), notes: m.notes,
  }
}

/* ---------- stage 1: measure ---------- */

function measure(input: HealthInput): Measured {
  const byPath = new Map(input.files.map((f) => [f.path, f]))
  const notes: string[] = []
  const ignore = parseIgnoreFile(input.texts.get('.strataignore'))
  const fanIn = new Map<string, number>(), fanOut = new Map<string, number>()
  for (const l of input.links) { fanIn.set(l.target, (fanIn.get(l.target) ?? 0) + 1); fanOut.set(l.source, (fanOut.get(l.source) ?? 0) + 1) }

  const files = measureFiles(input, byPath, ignore)
  const dup = findDuplicates(files.sources)
  const tested = mapTests(input.files, input.parsed)
  const orphans = findOrphans(input)
  if (input.partial) notes.push('Strata did not read every source file in this repo, so it skipped the unused-module check: a file could be imported by one it did not read.')
  const fileMetrics = riskMetrics(input, byPath, files.perFile, tested, fanIn, fanOut)
  const testing = testingSummary(input, tested, fileMetrics)
  const commentRatio = files.codeLines + files.commentLines ? files.commentLines / (files.codeLines + files.commentLines) : 0

  return {
    input, byPath, fanIn, fanOut, notes, orphans, dup, files: fileMetrics, ...files,
    cycles: findCycles(input.nodes, runtimeLinks(input.links, input.parsed)),
    layerViolations: findLayerViolations(input.links, byPath),
    dupPct: dup.totalLines ? (dup.duplicatedLines / dup.totalLines) * 100 : 0,
    godFiles: findGodFiles(files.perFile, fanOut),
    testing: testing.summary, hubCount: testing.hubCount,
    hygiene: hygieneChecks(input, testing.summary.ciRunsTests, testing.summary.testFiles, commentRatio),
  }
}

function measureFiles(input: HealthInput, byPath: Map<string, FileEntry>, ignore: ReturnType<typeof parseIgnoreFile>) {
  const functions: FunctionMetric[] = [], markers: Marker[] = [], found: Smell[] = []
  const sources: { path: string; ext: string; text: string }[] = []
  const perFile: Measured['perFile'] = new Map()
  let codeLines = 0, commentLines = 0
  for (const pf of Object.values(input.parsed)) {
    const f = byPath.get(pf.path)
    if (!f || !CODE_EXT.test(f.path) || isGenerated(f.path, pf.content) || pathIgnored(f.path, ignore)) continue
    const fns = functionMetrics(f.path, f.ext, pf.content)
    const lc = lineCounts(f.ext, pf.content)
    perFile.set(f.path, { lines: pf.lines, ...lc, fns })
    if (!isTestLike(f.path) && f.layer !== 'docs') {
      functions.push(...fns)
      codeLines += lc.code
      commentLines += lc.comments
      sources.push({ path: f.path, ext: f.ext, text: pf.content })
    }
    markers.push(...findMarkers(f.path, pf.content))
    found.push(...findSmells(f.path, f.ext, pf.content))
  }
  const smells = applySuppressions(found, new Map(Object.values(input.parsed).map((p) => [p.path, p.content])), ignore).kept
  return { functions, markers, smells, sources, perFile, codeLines, commentLines }
}

function findLayerViolations(links: GraphLink[], byPath: Map<string, FileEntry>): HealthReport['layerViolations'] {
  const out: HealthReport['layerViolations'] = []
  for (const l of links) {
    const a = byPath.get(l.source)?.layer, b = byPath.get(l.target)?.layer
    if (!a || !b || !(a in LAYER_RANK) || !(b in LAYER_RANK)) continue
    // only the clear case: data or utility code importing UI components. Layers come from path heuristics,
    // and "api" in particular catches anything under server/ or named index.*, so it is too fuzzy to judge.
    const upward = LAYER_RANK[a] >= 3 && b === 'interface'
    if (upward) out.push({ from: l.source, to: l.target, fromLayer: a, toLayer: b })
  }
  return out
}

// orphans: only where import resolution is precise (JS/TS, Python)
const ORPHAN_OK = /\.(ts|tsx|js|jsx|mjs|cjs|mts|py)$/
const ROUTED = /(^|\/)(pages|app|routes|views|api)\/|\.(config|setup|stories)\.[a-z]+$|(^|\/)(index|main|__init__|__main__|conftest|setup|manage|wsgi|asgi|cli|server|app|worker|middleware|instrumentation|global)\.[a-z]+$|(^|\/)(scripts?|bin|migrations?|tools?|e2e|plugins?|workers?|bench)\//i

function findOrphans(input: HealthInput): string[] {
  if (input.partial) return []
  let pkgExports = ''
  try { const j = JSON.parse(input.texts.get('package.json') ?? '{}'); pkgExports = JSON.stringify([j.main, j.module, j.exports, j.bin, j.types, j.browser]) } catch { /* not JSON: no exports to honour */ }
  // files run by package.json scripts ("tsx src/bot.ts", "node server/db/migrate.js") are entry points too
  const scripts: string[] = []
  for (const [p, t] of input.texts) {
    if (!/(^|\/)package\.json$/.test(p)) continue
    try { scripts.push(...Object.values<string>(JSON.parse(t).scripts ?? {}).filter((s) => typeof s === 'string')) } catch { /* not JSON */ }
  }
  const runByScript = (path: string) => { const tail = path.split('/').slice(-2).join('/'); return scripts.some((s) => s.includes(tail) || s.includes(path)) }
  // Python files with a __main__ guard are scripts, not modules waiting to be imported
  const isPyScript = (path: string) => path.endsWith('.py') && /__name__\s*==\s*["']__main__["']/.test(input.parsed[path]?.content ?? '')
  // so are standalone Node scripts (a shebang, or reading process.argv / exiting the process)
  const isNodeScript = (path: string) => /\.(mjs|cjs|js|ts)$/.test(path) && /^#!.*node|process\.argv|process\.exit\(/m.test(input.parsed[path]?.content ?? '')
  return input.nodes
    .filter((n) => ORPHAN_OK.test(n.id) && n.inDeg === 0 && !input.entryPoints.includes(n.id))
    .filter((n) => !['tests', 'docs', 'config'].includes(n.layer) && !isTestLike(n.id) && !ROUTED.test(n.id) && !pkgExports.includes(stemOf(n.id)))
    .filter((n) => !runByScript(n.id) && !isPyScript(n.id) && !isNodeScript(n.id))
    .map((n) => n.id)
    .slice(0, 40)
}

function findGodFiles(perFile: Measured['perFile'], fanOut: Map<string, number>): HealthReport['godFiles'] {
  const out: HealthReport['godFiles'] = []
  for (const [path, m] of perFile) {
    if (isTestLike(path)) continue
    const reasons: string[] = []
    if (m.code > 600) reasons.push(`${m.code.toLocaleString()} lines of code`)
    if (m.fns.length > 40) reasons.push(`${m.fns.length} functions`)
    if ((fanOut.get(path) ?? 0) > 20) reasons.push(`imports ${fanOut.get(path)} internal modules`)
    if (reasons.length) out.push({ path, reasons })
  }
  return out
}

const FINDING_RISK: Record<Severity, number> = { critical: 30, high: 15, medium: 6, low: 2, info: 0 }

function riskMetrics(
  input: HealthInput, byPath: Map<string, FileEntry>, perFile: Measured['perFile'], tested: Map<string, boolean>,
  fanIn: Map<string, number>, fanOut: Map<string, number>,
): FileMetric[] {
  const secPerFile = new Map<string, number>()
  for (const f of input.security.findings) secPerFile.set(f.path, (secPerFile.get(f.path) ?? 0) + FINDING_RISK[f.severity])
  const out: FileMetric[] = []
  for (const [path, m] of perFile) {
    if (isTestLike(path) || byPath.get(path)?.layer === 'docs') continue
    const complexity = m.fns.reduce((s, f) => s + f.complexity, 0)
    const maxC = m.fns.reduce((s, f) => Math.max(s, f.complexity), 0)
    const t = tested.has(path) ? tested.get(path)! : null
    const fi = fanIn.get(path) ?? 0
    const testFactor = t === false ? 1.35 : t ? 0.75 : 1
    const raw = (Math.log2(1 + maxC) * 9 + Math.log2(1 + m.code) * 3) * (1 + Math.log2(1 + fi) * 0.45) * testFactor + (secPerFile.get(path) ?? 0)
    // absolute, saturating scale: a simple file stays low even when it is the riskiest one in a tidy repo
    const risk = Math.round(100 * (1 - Math.exp(-raw / 150)))
    out.push({ path, lines: m.lines, code: m.code, comments: m.comments, functions: m.fns.length, complexity, maxComplexity: maxC, fanIn: fi, fanOut: fanOut.get(path) ?? 0, tested: t, risk })
  }
  return out.sort((a, b) => b.risk - a.risk)
}

const CI_FILES = /^\.github\/workflows\/|^\.gitlab-ci\.yml$|^\.circleci\/|^\.travis\.yml$|^azure-pipelines\.yml$|^Jenkinsfile$/
const TEST_COMMAND = /\b(npm (run )?test|npm t\b|yarn test|pnpm (run )?test|bun test|vitest|jest|mocha|pytest|tox|nox|python -m unittest|go test|cargo test|cargo nextest|rspec|rake test|bundle exec rake|phpunit|pest|mvn[^\n]*(test|verify)|gradle[^\n]*(test|check|build)|dotnet test|swift test|flutter test|make test|npm run ci|npm run coverage)\b/

function testingSummary(input: HealthInput, tested: Map<string, boolean>, files: FileMetric[]) {
  const testFiles = input.files.filter((f) => CODE_EXT.test(f.path) && (f.layer === 'tests' || isTestLike(f.path)) && !/(^|\/)(examples?|docs?|demos?)\//.test(f.path)).length
  const sourceFiles = tested.size
  const testedFiles = [...tested.values()].filter(Boolean).length
  // hubs with real logic: a file of one-line components or constants is not where bugs hide
  const maxCx = new Map(files.map((f) => [f.path, f.maxComplexity]))
  const hubs = input.nodes.filter((n) => n.inDeg >= 3 && tested.has(n.id) && (maxCx.get(n.id) ?? 0) > 2).sort((a, b) => b.inDeg - a.inDeg)
  const untestedHubs = hubs.filter((n) => !tested.get(n.id)).map((n) => n.id).slice(0, 12)
  const ciText = [...input.texts].filter(([p]) => CI_FILES.test(p)).map(([, t]) => t).join('\n')
  const summary: HealthReport['testing'] = {
    testFiles, sourceFiles, testedFiles, untestedHubs,
    ratio: sourceFiles ? Math.round((testFiles / sourceFiles) * 100) / 100 : 0,
    frameworks: input.stack.filter((s) => /test/i.test(s.category)).map((s) => s.name),
    ciRunsTests: TEST_COMMAND.test(ciText),
  }
  return { summary, hubCount: hubs.length }
}

/* ---------- stage 2: score ---------- */

function scoreCategories(m: Measured): HealthReport['categories'] {
  const ok = (id: string) => m.hygiene.find((h) => h.id === id)?.ok ?? false
  const { cycles, layerViolations, testing: t, input } = m

  const meaningfulGraph = input.nodes.length >= 4 && input.links.length >= 3
  if (!meaningfulGraph) m.notes.push('Too few internal imports were found to judge the architecture, so it gets a neutral score.')
  const cyclePenalty = Math.min(40, cycles.reduce((s, c) => s + 6 + c.length * 1.5, 0))
  const orphanPenalty = Math.min(12, (m.orphans.length / Math.max(1, input.nodes.length)) * 60)
  const arch = meaningfulGraph ? clamp(100 - cyclePenalty - Math.min(20, layerViolations.length * 3) - Math.min(20, m.godFiles.length * 4) - orphanPenalty) : 75

  const fnCount = Math.max(1, m.functions.length)
  const complexFns = m.functions.filter((f) => f.complexity > 15).length / fnCount
  const longFns = m.functions.filter((f) => f.lines > 80).length / fnCount
  const kloc = Math.max(0.5, m.codeLines / 1000)
  const smellPenalty = m.smells.filter((s) => !isTestLike(s.path)).reduce((s, x) => s + SMELL_WEIGHT[x.severity], 0) / Math.sqrt(kloc)
  const strictOff = m.hygiene.some((h) => h.id === 'ts-strict' && !h.ok)
  const maint = clamp(100 - Math.min(25, complexFns * 160) - Math.min(15, longFns * 120) - Math.min(20, m.dupPct * 1.2)
    - Math.min(10, (m.markers.length / kloc) * 1.5) - Math.min(25, smellPenalty * 2.2) - (ok('lint') ? 0 : 5) - (strictOff ? 4 : 0))

  const hubCoverage = m.hubCount ? 1 - t.untestedHubs.length / Math.min(m.hubCount, 12) : t.testedFiles / Math.max(1, t.sourceFiles)
  const test = t.testFiles === 0 ? (ok('ci') ? 10 : 0)
    : clamp(30 + 25 * Math.min(1, t.ratio / 0.5) + 25 * Math.max(0, hubCoverage) + (t.frameworks.length ? 8 : 0) + (t.ciRunsTests ? 12 : 0))

  const docChecks = m.hygiene.filter((h) => h.category === 'documentation')
  const readmeLen = input.readme?.length ?? 0
  const docs = clamp(docChecks.reduce((s, h) => s + (h.ok ? h.weight : 0), 0) + (readmeLen > 2000 ? 17 : readmeLen > 800 ? 8 : 0))

  const sec = input.security
  const archSummary = (cycles.length ? plural(cycles.length, 'import cycle') : 'No import cycles') + (layerViolations.length ? `, ${plural(layerViolations.length, 'upward layer import')}` : '')
  const rows: [HealthCategory, number, string][] = [
    ['architecture', arch, archSummary],
    ['maintainability', maint, `${(complexFns * 100).toFixed(0)}% of functions are complex, ${m.dupPct.toFixed(1)}% duplicated lines, ${plural(m.smells.length, 'code smell')}`],
    ['testing', test, t.testFiles ? `${plural(t.testFiles, 'test file')}, ${t.testedFiles}/${t.sourceFiles} source files have a matching test` : 'No automated tests found'],
    ['documentation', docs, `${docChecks.filter((h) => h.ok).length}/${docChecks.length} documentation checks pass`],
    ['security', sec.score, `${sec.counts.critical} critical, ${sec.counts.high} high, ${sec.counts.medium} medium findings`],
  ]
  return rows.map(([id, score, summary]) => ({ id, label: CATEGORY_LABEL[id], score, grade: gradeOf(score), summary }))
}

/* ---------- stage 3: prioritised to-do list ---------- */

function buildIssues(m: Measured): Issue[] {
  const ok = (id: string) => m.hygiene.find((h) => h.id === id)?.ok ?? false
  const issues: Issue[] = [
    ...securityIssues(m.input.security),
    ...testingIssues(m, ok),
    ...m.cycles.slice(0, 3).map((c): Issue => ({
      severity: 'medium', category: 'architecture', title: `Circular import between ${c.length} files`, path: c[0],
      detail: [...c, c[0]].map((p) => p.split('/').pop()).join(' → '),
      fix: 'Move the shared piece into its own module that both sides import, or invert one dependency with an interface or callback.',
    })),
    ...maintainabilityIssues(m),
    ...documentationIssues(ok),
  ]
  if (m.layerViolations.length) {
    const v = m.layerViolations[0]
    issues.push({ severity: 'low', category: 'architecture', title: `${plural(m.layerViolations.length, 'upward import')} between layers`, path: v.from,
      detail: `e.g. ${v.from} (${v.fromLayer}) imports ${v.to} (${v.toLayer}).`,
      fix: 'Lower layers (data, utilities) should not depend on UI or request handlers. Move the shared code down a layer.' })
  }
  if (!ok('lint')) issues.push({ severity: 'low', category: 'maintainability', title: 'No linter configured', detail: 'Linters catch unused variables, unsafe patterns and many bugs before review.', fix: 'Add ESLint/Biome (JS/TS), Ruff (Python), golangci-lint (Go) or the equivalent.' })
  if (m.hygiene.some((h) => h.id === 'ts-strict' && !h.ok)) issues.push({ severity: 'low', category: 'maintainability', title: 'TypeScript strict mode is off', detail: 'Null and undefined bugs, implicit any and unsafe calls go unchecked.', fix: 'Set "strict": true in tsconfig.json and fix the errors gradually.' })
  return issues.sort((a, b) => ISSUE_RANK[a.severity] - ISSUE_RANK[b.severity])
}

function securityIssues(sec: SecurityReport): Issue[] {
  const serious = sec.findings.filter((f) => f.severity === 'critical' || f.severity === 'high')
  if (!serious.length) return []
  return [{
    severity: sec.counts.critical ? 'critical' : 'high', category: 'security', title: `${plural(serious.length, 'critical/high security finding')}`,
    detail: [...new Set(serious.map((f) => f.title))].slice(0, 3).join('; '), fix: 'Open the Security tab and fix these first.',
    path: serious[0].path, line: serious[0].line,
  }]
}

function testingIssues(m: Measured, ok: (id: string) => boolean): Issue[] {
  const out: Issue[] = []
  const t = m.testing
  if (!t.testFiles) {
    const runner = m.input.files.some((f) => f.ext === 'py') ? 'pytest' : m.input.files.some((f) => f.ext === 'go') ? 'go test' : 'Vitest or Jest'
    out.push({ severity: 'high', category: 'testing', title: 'No automated tests', detail: 'Nothing checks that the code keeps working as it changes.', fix: `Add a test runner (${runner}) and start with the most-imported modules.` })
  }
  for (const h of t.untestedHubs.slice(0, 3)) {
    out.push({ severity: 'medium', category: 'testing', title: `Heavily used file has no test: ${h.split('/').pop()}`, path: h, detail: `${m.fanIn.get(h)} files import it, so a bug here spreads widely.`, fix: 'Add unit tests that pin down its public behaviour.' })
  }
  if (!ok('ci')) out.push({ severity: 'medium', category: 'testing', title: 'No continuous integration', detail: 'Nothing runs the build or tests automatically on each push or pull request.', fix: 'Add a GitHub Actions workflow that installs dependencies, builds and runs the tests.' })
  else if (t.testFiles && !t.ciRunsTests) out.push({ severity: 'low', category: 'testing', title: 'CI does not appear to run the tests', detail: 'A CI config exists but no test command was found in it.', fix: 'Add the test step to the workflow so regressions block merges.' })
  return out
}

function maintainabilityIssues(m: Measured): Issue[] {
  const out: Issue[] = []
  const complex = [...m.functions].sort((a, b) => b.complexity - a.complexity).filter((f) => f.complexity > 20).slice(0, 4)
  for (const f of complex) {
    out.push({
      severity: f.complexity > 35 ? 'high' : 'medium', category: 'maintainability', title: `Very complex function ${f.name}() (complexity ${f.complexity})`, path: f.path, line: f.line,
      detail: `${f.lines} lines, nesting depth ${f.maxNesting}${f.params > 5 ? `, ${f.params} parameters` : ''}. Code this branchy is hard to test and easy to break.`,
      fix: 'Split it into smaller functions, replace nested conditionals with early returns, and use lookup tables for long if/else chains.',
    })
  }
  for (const list of groupBy(m.smells.filter((s) => BUG_SMELLS.has(s.rule)), (s) => s.rule).values()) {
    const s = list[0]
    out.push({ severity: 'medium', category: 'maintainability', title: `${s.title}${list.length > 1 ? ` (${list.length}×)` : ''}`, detail: s.message, fix: s.fix, path: s.path, line: s.line })
  }
  for (const g of m.godFiles.slice(0, 2)) out.push({ severity: 'low', category: 'maintainability', title: `Oversized file: ${g.path.split('/').pop()}`, detail: g.reasons.join(', '), fix: 'Split it by responsibility into smaller modules.', path: g.path })
  const block = m.dup.blocks[0]
  if (m.dupPct >= 5 && block) {
    out.push({ severity: m.dupPct > 12 ? 'medium' : 'low', category: 'maintainability', title: `${m.dupPct.toFixed(1)}% of code is duplicated`, path: block.a.path, line: block.a.start,
      detail: `Largest copy: ${block.lines} lines shared by ${block.a.path.split('/').pop()} and ${block.b.path.split('/').pop()}.`, fix: 'Extract the repeated logic into a shared function or module.' })
  }
  const fixmes = m.markers.filter((k) => ['FIXME', 'HACK', 'BUG', 'XXX'].includes(k.tag))
  if (fixmes.length) {
    out.push({ severity: 'low', category: 'maintainability', title: `${plural(fixmes.length, 'FIXME/HACK note')} in the code`, path: fixmes[0].path, line: fixmes[0].line,
      detail: `e.g. "${fixmes[0].text || fixmes[0].tag}"`, fix: 'Turn them into tracked issues, or fix them.' })
  }
  return out
}

function documentationIssues(ok: (id: string) => boolean): Issue[] {
  const out: Issue[] = []
  if (!ok('license')) out.push({ severity: 'medium', category: 'documentation', title: 'No license', detail: 'Without a license, others cannot legally use, modify or share the code.', fix: 'Add a LICENSE file (MIT, Apache-2.0 and GPL-3.0 are common choices).' })
  if (!ok('readme')) out.push({ severity: 'medium', category: 'documentation', title: 'README missing or very short', detail: 'Newcomers have no explanation of what the project does or how to run it.', fix: 'Write a README with a summary, install steps, usage and how to run the tests.' })
  else if (!ok('readme-usage')) out.push({ severity: 'low', category: 'documentation', title: 'README has no install/usage section', detail: 'Readers cannot tell how to set up or run the project.', fix: 'Add "Getting started" and "Usage" sections with copy-pasteable commands.' })
  return out
}

export function overallScore(categories: { id: HealthCategory; score: number }[]) {
  return clamp(categories.reduce((s, c) => s + c.score * CATEGORY_WEIGHT[c.id], 0))
}

function groupBy<T>(items: T[], key: (t: T) => string) {
  const m = new Map<string, T[]>()
  for (const it of items) m.set(key(it), [...(m.get(key(it)) ?? []), it])
  return m
}
