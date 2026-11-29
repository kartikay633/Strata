import { fetchRaw, fetchRepo, pool, type RawTreeItem } from './github'
import {
  CODE_LANGS, FILE_STACK, IGNORED_DIRS, IGNORED_FILES, LANG_BY_EXT, LAYERS, LAYER_BY_ID, NPM_STACK, PY_STACK,
  classifyLayer, folderRole, langColor,
} from './knowledge'
import { buildParsed, dirname, joinPath, type ResolveCtx } from './parse'
import { DEP_FILES, extractDependencies } from './audit/deps'
import { analyzeHealth } from './audit/health'
import { scanSecurity } from './audit/security'
import type {
  Analysis, FileEntry, FolderInsight, GraphLink, GraphNode, KeyFile, LayerId, ParsedFile, RepoMeta, ScanProgress, StackItem,
  TourStep, TreeNode,
} from './types'

const MAX_PARSE = 450
const MAX_PARSE_BYTES = 150_000
const MAX_TREE_FILES = 6000

/** Lower is more central. Real source beats tests, docs, fixtures and examples; `src/` folders win ties. */
const SIDE_DIRS = /(^|\/)(fixtures?|__fixtures__|examples?|samples?|demos?|benchmarks?|bench|playground|vendor|third[_-]party|e2e|tests?|__tests__|docs?)\//i
function centrality(f: FileEntry) {
  return (f.layer === 'tests' || f.layer === 'docs' ? 2 : 0) + (SIDE_DIRS.test(f.path) ? 1 : 0) - (/(^|\/)src\//.test(f.path) ? 1 : 0)
}

/** Non-code files the security audit reads: CI, containers, infrastructure, env files and lockfiles. */
const AUDIT_FILES: [RegExp, number][] = [
  [/^\.github\/workflows\/[^/]+\.ya?ml$/, 20],
  [/^(\.gitlab-ci\.yml|\.travis\.yml|azure-pipelines\.yml|Jenkinsfile|bitbucket-pipelines\.yml|\.circleci\/config\.ya?ml)$/, 5],
  [/(^|\/)(Dockerfile|Containerfile)([.-][\w.-]+)?$|\.dockerfile$/i, 8],
  [/(^|\/)(docker-)?compose[\w.-]*\.ya?ml$/i, 4],
  [/(^|\/)\.env(\.[\w-]+)?$/, 6],
  [/\.tf$/, 12],
  [/(^|\/)(k8s|kubernetes|deploy|deployment|manifests|helm|charts|infra|kustomize)\/.*\.ya?ml$/i, 12],
  [/(^|\/)\.(npmrc|pypirc|yarnrc\.yml)$/, 3],
  [/^\.github\/dependabot\.ya?ml$|^renovate\.json5?$/, 2],
  [/^\.strataignore$/, 1],
]
const MAX_AUDIT_BYTES = 6_000_000

const MANIFEST_RE = /(^|\/)(package\.json|requirements[^/]*\.txt|pyproject\.toml|setup\.py|go\.mod|Cargo\.toml|Gemfile|composer\.json|[tj]sconfig[\w.-]*\.json)$/
const PARSEABLE = new Set([...CODE_LANGS, 'CSS', 'SCSS', 'Less'])

const ENTRY_RE = [
  /^((src|source|lib)\/)?(main|index|app|server|cli)\.(ts|tsx|js|jsx|mjs|cjs)$/,
  /^(src\/)?app\/layout\.(tsx|jsx|js)$/, /^(src\/)?pages\/_app\.(tsx|jsx|js)$/,
  /(^|\/)(manage|app|main|wsgi|asgi|__main__|run|server)\.py$/,
  /^(cmd\/[^/]+\/)?main\.go$/, /^src\/(main|lib)\.rs$/, /(^|\/)Main\.(java|kt)$/, /^(bin|exe)\/[^/]+$/,
  /^(lib\/)?[\w-]+\.rb$/, /^index\.php$/,
]

/** Where repo data comes from. Defaults to GitHub; tests and the accuracy harness pass a local checkout. */
export interface RepoSource {
  repo: () => Promise<{ meta: RepoMeta; tree: RawTreeItem[]; isPrivate: boolean }>
  raw: (meta: RepoMeta, path: string) => Promise<string | null>
}

export async function analyzeRepo(
  owner: string, name: string, branch: string | undefined, token: string | undefined,
  onProgress: (p: ScanProgress) => void,
  source?: RepoSource,
): Promise<Analysis> {
  const prog: ScanProgress = { stage: 0, label: 'Connecting to GitHub', discovered: 0, parsed: 0, toParse: 0, imports: 0, recent: [] }
  const emit = (patch: Partial<ScanProgress> = {}) => { Object.assign(prog, patch); onProgress({ ...prog, recent: [...prog.recent] }) }
  // the counters animate in the browser; the CLI, tests and accuracy harness (which pass a source) skip the pauses
  const pause = (ms: number) => (source ? Promise.resolve() : new Promise((r) => setTimeout(r, ms)))
  const tick = async (steps: number, ms: number, set: (fraction: number) => Partial<ScanProgress>) => {
    if (source) { emit(set(1)); return }
    for (let i = 1; i <= steps; i++) { emit(set(i / steps)); await pause(ms) }
  }
  emit()

  /* 1. Fetch repo + tree */
  const { meta: meta0, tree: rawTree, isPrivate } = source ? await source.repo() : await fetchRepo(owner, name, branch, token)
  const meta: RepoMeta = { ...meta0, private: isPrivate }

  /* 2. Map the tree */
  emit({ stage: 1, label: 'Mapping the file tree' })
  const allPaths = rawTree.filter((t) => t.type === 'blob').map((t) => t.path)
  const { files, totalFiles } = mapTree(rawTree)
  await tick(12, 35, (k) => ({ discovered: Math.round(files.length * k) }))

  /* 3. Choose + read files */
  emit({ stage: 2, label: 'Reading source files' })
  const plan = chooseReads(files, rawTree)
  emit({ toParse: plan.toRead.length })
  const contents = new Map<string, string>()
  let done = 0
  await pool(plan.toRead, 16, async (f) => {
    const text = source ? await source.raw(meta, f.path) : await fetchRaw(meta, f.path, token, isPrivate)
    if (text != null) contents.set(f.path, text)
    done++
    prog.recent = [{ path: f.path, lang: f.lang }, ...prog.recent].slice(0, 7)
    if (done % 2 === 0 || done === plan.toRead.length) emit({ parsed: done })
  })

  /* 4. Resolve imports */
  emit({ stage: 3, label: 'Tracing imports' })
  const ctx = buildResolveCtx(files, plan.extras, contents)
  const parsed = parseAll(plan.candidates, contents, ctx)
  const importCount = Object.values(parsed).reduce((s, p) => s + p.imports.length, 0)
  await tick(10, 40, (k) => ({ imports: Math.round(importCount * k) }))
  // keep content for non-code files too (readme, manifests, CI config) so the inspector can show them
  for (const f of [...plan.extras, ...(plan.readme ? [plan.readme] : []), ...plan.auditReads.filter((x) => !LOCKFILE.test(x.path) && ctx.files.has(x.path))]) {
    const text = contents.get(f.path)
    if (text != null && !parsed[f.path]) parsed[f.path] = { path: f.path, lines: text.split('\n').length, imports: [], externals: [], symbols: [], content: text }
  }

  /* 5. Architecture */
  emit({ stage: 4, label: 'Detecting architecture' })
  const fileByPath = new Map(files.map((f) => [f.path, f]))
  const { nodes, links } = buildGraph(parsed, fileByPath)
  const layerCounts = Object.fromEntries(LAYERS.map((l) => [l.id, 0])) as Record<LayerId, number>
  for (const f of files) layerCounts[f.layer]++
  const stack = detectStack(files, contents)
  const entries = findEntryPoints(files, contents.get('package.json'), ctx.files)
  const folders = folderInsights(files)
  const externals = externalsOf(parsed)
  const readmeText = plan.readme ? contents.get(plan.readme.path) ?? null : null
  const tour = buildTour({ readmePath: plan.readme?.path, readmeText, stack, entries, nodes, parsed, layerCounts, folders, extras: plan.extras.map((e) => e.path), externals })

  /* 6. Audit */
  emit({ stage: 5, label: 'Auditing security & code health' })
  await pause(30)
  const security = scanSecurity({ files, texts: contents, allPaths, stack })
  emit({ findings: security.findings.length })
  const health = analyzeHealth({
    files, parsed, nodes, links, entryPoints: entries, stack, readme: readmeText, texts: contents, allPaths, security,
    partial: plan.candidates.length < plan.parseable.length,
  })

  await pause(450)
  emit({ stage: 6, label: 'Ready' })

  return {
    meta, files, parsed, languages: languagesOf(files), stack, tree: buildTree(files, meta.name), nodes, links,
    layerFlows: layerFlowsOf(links, nodes), layerCounts, folders, entryPoints: entries, keyFiles: rankKeyFiles(nodes, parsed, entries),
    externals, tour, readme: readmeText, totalLines: Object.values(parsed).reduce((s, p) => s + p.lines, 0),
    limits: { totalFiles, mappedFiles: files.length, codeFiles: plan.parseable.length, parsedFiles: plan.candidates.length },
    audit: { security, health, deps: extractDependencies(contents) }, allPaths,
  }
}

/* ---------------- pipeline stages ---------------- */

const LOCKFILE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Pipfile\.lock|Cargo\.lock|Gemfile\.lock|composer\.lock)$/
const depth = (p: string) => p.split('/').length
const inIgnoredDir = (p: string) => IGNORED_DIRS.some((d) => p.startsWith(d) || p.includes('/' + d))

function entryFor(path: string, size: number): FileEntry {
  const fname = path.split('/').pop()!
  const ext = fname.includes('.') ? fname.split('.').pop()!.toLowerCase() : ''
  const lang = LANG_BY_EXT[ext] ?? (/^(Dockerfile|Makefile|Procfile)$/.test(fname) ? 'Config' : 'Other')
  return { path, name: fname, dir: dirname(path), ext, size, lang, layer: classifyLayer(path, lang) }
}

/** Turn the raw git tree into mapped files, keeping the most central ones in huge repos. */
function mapTree(rawTree: RawTreeItem[]): { files: FileEntry[]; totalFiles: number } {
  const all = rawTree
    .filter((t) => t.type === 'blob' && !inIgnoredDir(t.path) && !IGNORED_FILES.some((re) => re.test(t.path)))
    .map((t) => entryFor(t.path, t.size ?? 0))
  if (all.length <= MAX_TREE_FILES) return { files: all, totalFiles: all.length }
  // keep the most central files instead of the first N in alphabetical order
  const keep = new Set(
    all.map((f, i) => ({ f, i, k: (PARSEABLE.has(f.lang) ? 0 : 3) + centrality(f) }))
      .sort((x, y) => x.k - y.k || x.i - y.i).slice(0, MAX_TREE_FILES).map((x) => x.f),
  )
  return { files: all.filter((f) => keep.has(f)), totalFiles: all.length }
}

/** Decide what to download: central source files, manifests, the README and the audit's config/lock files. */
function chooseReads(files: FileEntry[], rawTree: RawTreeItem[]) {
  const parseable = files.filter((f) => PARSEABLE.has(f.lang) && f.size < MAX_PARSE_BYTES && !/\.d\.ts$/.test(f.path))
  const candidates = [...parseable]
    .sort((a, b) => centrality(a) - centrality(b) || depth(a.path) - depth(b.path) || a.size - b.size)
    .slice(0, MAX_PARSE)
  const extras = files.filter((f) => MANIFEST_RE.test(f.path) && depth(f.path) <= 3).slice(0, 14)
  const readme = files.find((f) => /^readme(\.(md|mdx|rst|txt))?$/i.test(f.path))
  // audit inputs come from the raw tree, because lockfiles and env files are not part of the mapped files
  const mapped = new Map(files.map((f) => [f.path, f]))
  const blobs = rawTree.filter((t) => t.type === 'blob' && !inIgnoredDir(t.path))
  const pick = (re: RegExp, max: number) => blobs.filter((t) => re.test(t.path) && (t.size ?? 0) < MAX_AUDIT_BYTES).slice(0, max)
  const auditReads = [...pick(DEP_FILES, 12), ...AUDIT_FILES.flatMap(([re, max]) => pick(re, max))]
    .map((t) => mapped.get(t.path) ?? { ...entryFor(t.path, t.size ?? 0), lang: 'Config', layer: 'config' as const })
  const toRead = [...new Map([...candidates, ...extras, ...(readme ? [readme] : []), ...auditReads].map((f) => [f.path, f])).values()]
  return { parseable, candidates, extras, readme, auditReads, toRead }
}

/** Everything import resolution needs: file indexes, tsconfig/package aliases, Go module and Python roots. */
function buildResolveCtx(files: FileEntry[], extras: FileEntry[], contents: Map<string, string>): ResolveCtx {
  const byBasename = new Map<string, string[]>()
  const dirFiles = new Map<string, string[]>()
  for (const f of files) {
    byBasename.set(f.name, [...(byBasename.get(f.name) ?? []), f.path])
    dirFiles.set(f.dir, [...(dirFiles.get(f.dir) ?? []), f.path])
  }
  const goModule = contents.get('go.mod')?.match(/^module\s+(\S+)/m)?.[1] ?? null
  const pyRoots = ['', 'src', 'lib', ...files.filter((f) => /(^|\/)(setup\.py|pyproject\.toml)$/.test(f.path) && f.dir).map((f) => f.dir)]
  const pyFiles = files.filter((f) => f.ext === 'py')
  const pyTops = new Set<string>()
  for (const f of pyFiles) {
    for (const r of pyRoots) {
      if (r && !f.path.startsWith(r + '/')) continue
      pyTops.add((r ? f.path.slice(r.length + 1) : f.path).split('/')[0].replace(/\.py$/, ''))
    }
  }
  const pyAnywhere = new Set(pyFiles.flatMap((f) => [f.name.replace(/\.py$/, ''), ...(f.name === '__init__.py' ? [f.dir.split('/').pop()!] : [])]))
  return { files: new Set(files.map((f) => f.path)), byBasename, goModule, jsAliases: jsAliasesFrom(extras, contents), pyRoots, pyTops, pyAnywhere, dirFiles }
}

/** Path aliases from tsconfig/jsconfig `paths` + `baseUrl`, monorepo package names and common conventions. */
function jsAliasesFrom(extras: FileEntry[], contents: Map<string, string>): ResolveCtx['jsAliases'] {
  const out: ResolveCtx['jsAliases'] = []
  for (const f of extras) {
    const text = contents.get(f.path)
    if (!text) continue
    if (/[tj]sconfig\.json$/.test(f.path)) out.push(...tsconfigAliases(f.dir, text))
    if (/package\.json$/.test(f.path)) {
      try {
        const pkgName = JSON.parse(text).name
        const base = f.dir ? f.dir + '/' : ''
        if (pkgName) out.push(
          { prefix: pkgName + '/', target: base + 'src' }, { prefix: pkgName + '/', target: f.dir },
          { prefix: pkgName, target: base + 'src' }, { prefix: pkgName, target: f.dir },
        )
      } catch { /* malformed package.json: no package alias */ }
    }
  }
  out.push({ prefix: '@/', target: 'src' }, { prefix: '~/', target: 'src' }, { prefix: '@/', target: '' }, { prefix: 'src/', target: 'src' })
  return out
}

function tsconfigAliases(dir: string, text: string): ResolveCtx['jsAliases'] {
  try {
    const json = parseJsonc(text)
    const baseUrl: string | undefined = json.compilerOptions?.baseUrl
    const base = joinPath(dir, baseUrl ?? '.')
    const out: ResolveCtx['jsAliases'] = []
    for (const [k, v] of Object.entries<string[]>(json.compilerOptions?.paths ?? {})) {
      const prefix = k.replace(/\*$/, '')
      for (const t of v) out.push({ prefix, target: joinPath(base, t.replace(/\*$/, '')) })
    }
    // with baseUrl, bare specifiers like 'types' or 'lib/db' may be repo files
    if (baseUrl !== undefined) out.push({ prefix: '', target: base })
    return out
  } catch { return [] /* malformed tsconfig */ }
}

function parseAll(candidates: FileEntry[], contents: Map<string, string>, ctx: ResolveCtx): Record<string, ParsedFile> {
  const parsed: Record<string, ParsedFile> = {}
  for (const f of candidates) {
    const text = contents.get(f.path)
    if (text != null) parsed[f.path] = buildParsed(f.path, f.ext, text, ctx)
  }
  return parsed
}

function buildGraph(parsed: Record<string, ParsedFile>, fileByPath: Map<string, FileEntry>): { nodes: GraphNode[]; links: GraphLink[] } {
  const nodeMap = new Map<string, GraphNode>()
  for (const pf of Object.values(parsed)) {
    const f = fileByPath.get(pf.path)
    if (f && PARSEABLE.has(f.lang)) nodeMap.set(pf.path, { id: pf.path, layer: f.layer, group: groupOf(pf.path), inDeg: 0, outDeg: 0 })
  }
  const links: GraphLink[] = []
  for (const pf of Object.values(parsed)) {
    const from = nodeMap.get(pf.path)
    if (!from) continue
    for (const t of pf.imports) {
      const to = nodeMap.get(t)
      if (!to) continue
      links.push({ source: pf.path, target: t })
      from.outDeg++
      to.inDeg++
    }
  }
  return { nodes: [...nodeMap.values()], links }
}

function layerFlowsOf(links: GraphLink[], nodes: GraphNode[]): Analysis['layerFlows'] {
  const layerOf = new Map(nodes.map((n) => [n.id, n.layer]))
  const flowMap = new Map<string, number>()
  for (const l of links) {
    const a = layerOf.get(l.source)!, b = layerOf.get(l.target)!
    if (a !== b) flowMap.set(`${a}>${b}`, (flowMap.get(`${a}>${b}`) ?? 0) + 1)
  }
  return [...flowMap.entries()].map(([k, count]) => {
    const [from, to] = k.split('>') as [LayerId, LayerId]
    return { from, to, count }
  }).sort((a, b) => b.count - a.count)
}

/** Language mix by bytes of real source files, computed locally to save an API call. */
const LANG_OK = new Set([...PARSEABLE, 'HTML', 'Shell', 'SQL', 'GraphQL', 'Prisma', 'Terraform'])
function languagesOf(files: FileEntry[]): Analysis['languages'] {
  return aggregate(files.filter((f) => (LANG_OK.has(f.lang) && f.layer !== 'docs') || f.lang === 'MDX'), (f) => f.lang, (f) => f.size)
    .map(([n, bytes]) => ({ name: n, bytes, color: langColor(n) }))
    .sort((a, b) => b.bytes - a.bytes)
}

function findEntryPoints(files: FileEntry[], pkgJson: string | undefined, fileSet: Set<string>): string[] {
  const found = new Set<string>()
  if (pkgJson) {
    try {
      const pkg = JSON.parse(pkgJson)
      const cands = [pkg.main, pkg.module, ...(typeof pkg.bin === 'string' ? [pkg.bin] : Object.values(pkg.bin ?? {}))]
      for (const c of cands) if (typeof c === 'string' && fileSet.has(c.replace(/^\.\//, ''))) found.add(c.replace(/^\.\//, ''))
    } catch { /* malformed package.json: fall back to file-name conventions */ }
  }
  for (const f of files) if (f.layer !== 'tests' && f.layer !== 'docs' && PARSEABLE.has(f.lang) && ENTRY_RE.some((re) => re.test(f.path))) found.add(f.path)
  return [...found].sort((a, b) => depth(a) - depth(b)).slice(0, 6)
}

function rankKeyFiles(nodes: GraphNode[], parsed: Record<string, ParsedFile>, entries: string[]): KeyFile[] {
  return nodes.map((n) => {
    const pf = parsed[n.id]
    const reasons: string[] = []
    let score = (n.inDeg * 3 + n.outDeg * 0.6 + Math.log10(pf.lines + 1)) * (n.layer === 'tests' || n.layer === 'docs' ? 0.35 : 1)
    if (n.inDeg >= 2) reasons.push(`Imported by ${n.inDeg} files`)
    if (entries.includes(n.id)) { score += 10; reasons.push('Entry point') }
    if (n.outDeg >= 5) reasons.push(`Pulls together ${n.outDeg} modules`)
    if (pf.lines > 400) reasons.push(`${pf.lines.toLocaleString()} lines`)
    if (pf.symbols.length >= 8) reasons.push(`Defines ${pf.symbols.length} symbols`)
    return { path: n.id, score, reasons }
  }).filter((k) => k.reasons.length).sort((a, b) => b.score - a.score).slice(0, 12)
}

function externalsOf(parsed: Record<string, ParsedFile>): Analysis['externals'] {
  const count = new Map<string, number>()
  for (const pf of Object.values(parsed)) for (const e of pf.externals) count.set(e, (count.get(e) ?? 0) + 1)
  return [...count.entries()].map(([n, c]) => ({ name: n, count: c })).sort((a, b) => b.count - a.count).slice(0, 24)
}

/* ---------------- helpers ---------------- */

// Parse JSON with comments and trailing commas (tsconfig.json). Comment markers inside strings, like the
// globs in "include" or "@/*" path aliases, are left alone.
export function parseJsonc(text: string): any {
  let out = ''
  let i = 0
  while (i < text.length) {
    const c = text[i]
    if (c === '"') {
      let j = i + 1
      while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1
      out += text.slice(i, j + 1)
      i = j + 1
    } else if (c === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') i++
    } else if (c === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2)
      i = end === -1 ? text.length : end + 2
    } else {
      out += c
      i++
    }
  }
  return JSON.parse(out.replace(/,(\s*[}\]])/g, '$1'))
}

function groupOf(path: string) {
  const parts = path.split('/')
  if (parts.length === 1) return '(root)'
  if (['src', 'lib', 'app', 'packages', 'apps', 'internal', 'pkg'].includes(parts[0]) && parts.length > 2) return parts[0] + '/' + parts[1]
  return parts[0]
}

function aggregate<T>(items: T[], key: (t: T) => string, val: (t: T) => number): [string, number][] {
  const m = new Map<string, number>()
  for (const it of items) m.set(key(it), (m.get(key(it)) ?? 0) + val(it))
  return [...m.entries()]
}

function buildTree(files: FileEntry[], rootName: string): TreeNode {
  const root: TreeNode = { name: rootName, path: '', size: 0, children: [] }
  for (const f of files) {
    const parts = f.path.split('/')
    let node = root
    for (let i = 0; i < parts.length - 1; i++) {
      const p = parts.slice(0, i + 1).join('/')
      let child = node.children!.find((c) => c.path === p && c.children)
      if (!child) { child = { name: parts[i], path: p, size: 0, children: [] }; node.children!.push(child) }
      node = child
    }
    node.children!.push({ name: f.name, path: f.path, size: Math.max(f.size, 400), file: f })
  }
  return root
}

function folderInsights(files: FileEntry[]): FolderInsight[] {
  const tops = new Map<string, FileEntry[]>()
  for (const f of files) {
    const parts = f.path.split('/')
    if (parts.length === 1) continue
    let key = parts[0]
    // if a single source folder dominates, look one level deeper
    if (['src', 'lib', 'app', 'packages', 'apps'].includes(parts[0]) && parts.length > 2) key = parts[0] + '/' + parts[1]
    tops.set(key, [...(tops.get(key) ?? []), f])
  }
  return [...tops.entries()].map(([path, fs]) => {
    const langs = aggregate(fs.filter((f) => f.lang !== 'Other'), (f) => f.lang, (f) => f.size).sort((a, b) => b[1] - a[1])
    const layers = aggregate(fs, (f) => f.layer, () => 1).sort((a, b) => b[1] - a[1])
    const layer = (layers[0]?.[0] ?? 'other') as LayerId
    return {
      path, files: fs.length, bytes: fs.reduce((s, f) => s + f.size, 0), topLang: langs[0]?.[0] ?? 'Other', layer,
      role: folderRole(path.split('/').pop()!, layer),
    }
  }).sort((a, b) => b.files - a.files).slice(0, 18)
}

function detectStack(files: FileEntry[], contents: Map<string, string>): StackItem[] {
  const found = new Map<string, StackItem>()
  const add = (name: string, category: string, source: string) => { if (!found.has(name)) found.set(name, { name, category, source }) }
  for (const [path, text] of contents) {
    if (/package\.json$/.test(path)) {
      try {
        const pkg = JSON.parse(text)
        for (const dep of Object.keys({ ...pkg.dependencies, ...pkg.devDependencies, ...pkg.peerDependencies })) {
          const def = NPM_STACK[dep]
          if (def) add(def[0], def[1], path)
        }
      } catch { /* ignore */ }
    } else if (/requirements[^/]*\.txt$|pyproject\.toml$|setup\.py$/.test(path)) {
      for (const m of text.toLowerCase().matchAll(/^[\s"']*([a-z0-9_.-]+)/gm)) {
        const def = PY_STACK[m[1]]
        if (def) add(def[0], def[1], path)
      }
      for (const [k, def] of Object.entries(PY_STACK)) if (new RegExp(`["'\\s]${k.replace(/[.-]/g, '[.-]')}[\\s"'=<>~\\[]`, 'i').test(text)) add(def[0], def[1], path)
    } else if (/go\.mod$/.test(path)) {
      const GO: Record<string, [string, string]> = { 'gin-gonic/gin': ['Gin', 'Backend'], 'labstack/echo': ['Echo', 'Backend'], 'gofiber/fiber': ['Fiber', 'Backend'], 'gorm.io/gorm': ['GORM', 'Database'], 'spf13/cobra': ['Cobra', 'CLI'], 'stretchr/testify': ['Testify', 'Testing'], 'go-chi/chi': ['chi', 'Backend'], 'grpc': ['gRPC', 'API'] }
      for (const [k, d] of Object.entries(GO)) if (text.includes(k)) add(d[0], d[1], path)
    } else if (/Cargo\.toml$/.test(path)) {
      const RS: Record<string, [string, string]> = { tokio: ['Tokio', 'Async runtime'], axum: ['Axum', 'Backend'], 'actix-web': ['Actix', 'Backend'], serde: ['Serde', 'Serialization'], clap: ['clap', 'CLI'], sqlx: ['SQLx', 'Database'], diesel: ['Diesel', 'Database'], reqwest: ['reqwest', 'HTTP'] }
      for (const [k, d] of Object.entries(RS)) if (new RegExp(`^\\s*${k}\\s*=`, 'm').test(text)) add(d[0], d[1], path)
    } else if (/Gemfile$/.test(path)) {
      if (/['"]rails['"]/.test(text)) add('Ruby on Rails', 'Framework', path)
      if (/['"]rspec/.test(text)) add('RSpec', 'Testing', path)
      if (/['"]sinatra['"]/.test(text)) add('Sinatra', 'Backend', path)
    } else if (/composer\.json$/.test(path)) {
      if (text.includes('laravel/framework')) add('Laravel', 'Framework', path)
      if (text.includes('symfony/')) add('Symfony', 'Framework', path)
    }
  }
  for (const f of files) for (const [re, def] of FILE_STACK) if (re.test(f.path)) add(def[0], def[1], f.path)
  return [...found.values()]
}

export function readmeSummary(text: string) {
  const paras = text
    .replace(/```[\s\S]*?```/g, '')
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<[^>]+>/g, ' ')
    .replace(/!\[[^\]]*\]\([^)]*\)/g, '')
    .replace(/!\[[^\]]*\]\[[^\]]*\]/g, '')
    .replace(/\[\s*\](\([^)]*\)|\[[^\]]*\])/g, '')
    .replace(/^\s*>\s*\[![A-Z]+\]\s*$/gm, '')
    .replace(/^\s*>\s?/gm, '')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/^\s*\[[^\]]+\]:\s*\S+.*$/gm, '')
    .replace(/\[([^\]]+)\]\[[^\]]*\]/g, '$1')
    .replace(/\[(?!!)([^\]\r\n]+)\](?!\()/g, '$1')
    .split(/\n\s*\n/)
    .map((p) => p.split('\n').map((l) => l.trim()).join(' ').replace(/\s+/g, ' ').trim())
    .filter((p) => p && !p.startsWith('#') && !p.startsWith('|') && !/^([-*+]|\d+\.)\s/.test(p) && !/^[-=*_]{3,}$/.test(p) && !/^\[!?/.test(p) && p.replace(/[*_`]/g, '').length > 40)
    .map((p) => p.replace(/^>\s*/, '').replace(/[*_`]/g, ''))
  let out = paras.slice(0, 2).join(' ')
  if (out.length > 340) {
    const cut = out.slice(0, 340)
    const end = Math.max(cut.lastIndexOf('. '), cut.lastIndexOf('! '), cut.lastIndexOf('? '))
    out = end > 120 ? cut.slice(0, end + 1) : cut.replace(/\s+\S*$/, '') + '…'
  }
  return (out || 'The README is the project’s front door — it explains what this is and how to run it.')
}

function buildTour(o: {
  readmePath?: string; readmeText: string | null; stack: StackItem[]; entries: string[]; nodes: GraphNode[]
  parsed: Record<string, ParsedFile>; layerCounts: Record<LayerId, number>; folders: FolderInsight[]; extras: string[]
  externals: { name: string; count: number }[]
}): TourStep[] {
  const steps: TourStep[] = []
  if (o.readmePath && o.readmeText) steps.push({ kind: 'readme', title: 'Start with the README', path: o.readmePath, body: readmeSummary(o.readmeText) })

  const manifest = o.extras.find((p) => !p.includes('/') && /package\.json|pyproject\.toml|requirements\.txt|go\.mod|Cargo\.toml|Gemfile|composer\.json/.test(p)) ?? o.extras.find((p) => !/[tj]sconfig/.test(p))
  if (manifest) {
    const top = o.stack.slice(0, 6).map((s) => s.name)
    const ext = o.externals.slice(0, 5).map((e) => e.name)
    steps.push({
      kind: 'manifest', title: 'Check what it is built with', path: manifest,
      body: top.length
        ? `This manifest reveals the toolkit: ${top.join(', ')}. Knowing the stack tells you which conventions the rest of the code follows.`
        : ext.length ? `The most-used outside packages are ${ext.join(', ')}. These are the building blocks the project leans on.` : 'This manifest lists dependencies and scripts — how the project is installed, built and run.',
    })
  }

  const byId = new Map(o.nodes.map((n) => [n.id, n]))
  for (const e of o.entries.slice(0, 2)) {
    const pf = o.parsed[e]
    const imports = pf?.imports.slice(0, 4).map((p) => p.split('/').pop()).join(', ')
    steps.push({
      kind: 'entry', title: steps.some((s) => s.kind === 'entry') ? 'Another way in' : 'Find where it starts', path: e,
      body: `Execution begins here.${imports ? ` From this file the program reaches out to ${imports}${(pf?.imports.length ?? 0) > 4 ? ' and more' : ''}.` : ''} Follow its imports to trace the main flow.`,
    })
  }

  const hubs = [...o.nodes].filter((n) => !o.entries.includes(n.id) && n.inDeg >= 2 && n.layer !== 'tests' && n.layer !== 'docs').sort((a, b) => b.inDeg - a.inDeg).slice(0, 3)
  for (const h of hubs) {
    const syms = o.parsed[h.id]?.symbols.slice(0, 4).map((s) => s.name)
    steps.push({
      kind: 'hub', title: `Meet a hub: ${h.id.split('/').pop()}`, path: h.id,
      body: `${h.inDeg} other files depend on this one, so changes here ripple widely.${syms?.length ? ` It defines ${syms.join(', ')}.` : ''} It sits in the ${LAYER_BY_ID[h.layer].label.toLowerCase()} layer.`,
    })
  }
  void byId

  const present = LAYERS.filter((l) => o.layerCounts[l.id] > 0 && l.id !== 'other').map((l) => `${l.label.toLowerCase()} (${o.layerCounts[l.id]})`)
  steps.push({ kind: 'layer', title: 'See the layers', body: `Files fall into ${present.length} layers: ${present.join(', ')}. Open the Layers view to watch how they call each other.` })

  const side = (f: FolderInsight) => ['tests', 'docs', 'config', 'other'].includes(f.layer)
  const big = [...o.folders.filter((f) => !side(f)), ...o.folders.filter(side)].slice(0, 3)
  if (big.length) steps.push({ kind: 'folder', title: 'Where most code lives', path: big[0].path, body: big.map((f) => `${f.path}/ — ${f.role}`).join(' · ') })
  return steps
}
