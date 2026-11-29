import { maskC, maskPy } from '../parse'
import type { FileEntry, GraphLink, GraphNode, ParsedFile, StackItem } from '../types'
import { functionMetrics, lineCounts } from './complexity'
import { isGenerated } from './generated'
import { applySuppressions, parseIgnoreFile, pathIgnored } from './suppress'
import { isTestLike } from './security'
import {
  gradeOf, type DuplicateBlock, type FileMetric, type FunctionMetric, type HealthCategory, type HealthReport, type HygieneCheck,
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

/* ---------------- circular dependencies (Tarjan's SCC, iterative) ---------------- */

export function findCycles(nodes: { id: string }[], links: GraphLink[]): string[][] {
  const adj = new Map<string, string[]>()
  for (const n of nodes) adj.set(n.id, [])
  for (const l of links) if (adj.has(l.source) && adj.has(l.target)) adj.get(l.source)!.push(l.target)
  let index = 0
  const idx = new Map<string, number>(), low = new Map<string, number>(), onStack = new Set<string>()
  const stack: string[] = []
  const sccs: string[][] = []
  for (const start of adj.keys()) {
    if (idx.has(start)) continue
    const work: { v: string; i: number }[] = [{ v: start, i: 0 }]
    idx.set(start, index); low.set(start, index); index++; stack.push(start); onStack.add(start)
    while (work.length) {
      const top = work[work.length - 1]
      const edges = adj.get(top.v)!
      if (top.i < edges.length) {
        const w = edges[top.i++]
        if (!idx.has(w)) {
          idx.set(w, index); low.set(w, index); index++; stack.push(w); onStack.add(w)
          work.push({ v: w, i: 0 })
        } else if (onStack.has(w)) low.set(top.v, Math.min(low.get(top.v)!, idx.get(w)!))
      } else {
        work.pop()
        if (work.length) { const p = work[work.length - 1].v; low.set(p, Math.min(low.get(p)!, low.get(top.v)!)) }
        if (low.get(top.v) === idx.get(top.v)) {
          const comp: string[] = []
          let w: string
          do { w = stack.pop()!; onStack.delete(w); comp.push(w) } while (w !== top.v)
          if (comp.length > 1 || edges.includes(top.v)) sccs.push(comp)
        }
      }
    }
  }
  // for each strongly connected group, report one concrete shortest loop so it can be read
  return sccs.map((comp) => shortestLoop(comp, adj)).sort((a, b) => a.length - b.length).slice(0, 20)
}

function shortestLoop(comp: string[], adj: Map<string, string[]>): string[] {
  const inComp = new Set(comp)
  let best: string[] | null = null
  for (const s of comp.slice(0, 12)) {
    const prev = new Map<string, string>()
    const q = [s]
    const seen = new Set([s])
    let found: string[] | null = null
    while (q.length && !found) {
      const v = q.shift()!
      for (const w of adj.get(v) ?? []) {
        if (!inComp.has(w)) continue
        if (w === s) { const path = [v]; let c = v; while (c !== s) { c = prev.get(c)!; path.push(c) } found = path.reverse(); break }
        if (!seen.has(w)) { seen.add(w); prev.set(w, v); q.push(w) }
      }
    }
    if (found && (!best || found.length < best.length)) best = found
  }
  if (!best) return comp
  // start the loop at its alphabetically first file so the same cycle always reads the same way
  const k = best.indexOf([...best].sort()[0])
  return [...best.slice(k), ...best.slice(0, k)]
}

/**
 * Drop TypeScript `import type` edges: they are erased at compile time, so a "cycle" made only of type
 * imports cannot cause load-order bugs. Matching is by the specifier's last path segment.
 */
export function runtimeLinks(links: GraphLink[], parsed: Record<string, ParsedFile>): GraphLink[] {
  const typeOnly = new Map<string, Set<string>>()
  const seg = (spec: string) => spec.replace(/\/(index)?$/, '').split('/').pop()!.replace(/\.(d\.ts|tsx?|jsx?|mjs|cjs|mts|cts)$/, '')
  for (const pf of Object.values(parsed)) {
    if (!/\.(ts|tsx|mts|cts)$/.test(pf.path) || !/import\s+type\b|import\s*\{\s*type\b/.test(pf.content)) continue
    const types = new Set<string>(), values = new Set<string>()
    for (const m of pf.content.matchAll(/^\s*(import|export)\s+(type\s+)?([^'";]*?)\s*from\s*['"]([^'"]+)['"]/gm)) {
      const isType = !!m[2] || /^\{\s*(type\s+[\w$]+\s*(as\s+[\w$]+\s*)?,?\s*)+\}$/.test(m[3].trim())
      ;(isType ? types : values).add(seg(m[4]))
    }
    for (const v of values) types.delete(v)
    if (types.size) typeOnly.set(pf.path, types)
  }
  const stem = (p: string) => { const s = p.split('/').pop()!.replace(/\.[^.]+$/, ''); return s === 'index' ? p.split('/').slice(-2, -1)[0] : s }
  return links.filter((l) => !typeOnly.get(l.source)?.has(stem(l.target)))
}

/* ---------------- markers & smells ---------------- */

const MARKER_RE = /(?:\/\/+|#|\/\*+|^\s*\*|<!--|--)\s*@?(TODO|FIXME|HACK|XXX|BUG|OPTIMIZE|DEPRECATED)\b[\s:(\-\]]*([^\n]{0,140})/gm

export function findMarkers(path: string, text: string): Marker[] {
  const out: Marker[] = []
  for (const m of text.matchAll(MARKER_RE)) {
    const line = text.slice(0, m.index!).split('\n').length
    out.push({ path, line, tag: m[1].toUpperCase(), text: m[2].replace(/\*\/\s*$|-->\s*$/, '').trim() })
    if (out.length >= 60) break
  }
  return out
}

interface SmellRule {
  rule: string; title: string; severity: Severity; exts: RegExp; re: RegExp; message: string; fix: string
  /** match may start inside a comment (for directives like @ts-ignore) */
  inComments?: boolean
  check?: (m: RegExpMatchArray, text: string, path: string) => boolean
  skipPaths?: RegExp
}

const JS_EXT = /^(ts|tsx|js|jsx|mjs|cjs|mts|cts|vue|svelte)$/
const CLI_PATH = /(^|\/)(scripts?|bin|cli|tools?|examples?|demo|benchmarks?|e2e|playground)\/|(^|\/)(cli|main|__main__|manage|setup|conftest|gulpfile|gruntfile|webpack\.config|vite\.config|rollup\.config)\.[a-z]+$/i

const SMELL_RULES: SmellRule[] = [
  { rule: 'debug-console', title: 'console.log left in source', severity: 'low', exts: JS_EXT, re: /\bconsole\.(?:log|debug|trace|dir)\s*\(/g, skipPaths: CLI_PATH,
    message: 'Debug logging in shipped code leaks internal data to the browser console or server logs and adds noise.', fix: 'Remove it, or route through a logger with levels so debug output is off in production.' },
  { rule: 'debugger-statement', title: 'debugger statement', severity: 'medium', exts: JS_EXT, re: /(?:^|[;{}])[ \t]*debugger\b/gm,
    message: 'A debugger statement pauses execution whenever devtools are open.', fix: 'Delete it before committing; an ESLint no-debugger rule prevents this.' },
  { rule: 'empty-catch', title: 'Empty catch block swallows errors', severity: 'medium', exts: /^(ts|tsx|js|jsx|mjs|cjs|mts|cts|java|kt|cs|php|scala|dart|swift)$/, re: /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/g,
    check: (m, text) => !/\/\/|\/\*/.test(text.slice(m.index!, m.index! + m[0].length + 40).split('}')[0]),
    message: 'Errors disappear silently, so failures surface later as confusing wrong behaviour that is hard to debug.', fix: 'Handle the error, log it with context, or rethrow. If ignoring is intentional, leave a comment explaining why.' },
  { rule: 'swallowed-promise', title: 'Promise rejection silently ignored', severity: 'low', exts: JS_EXT, re: /\.catch\s*\(\s*(?:\(\s*\w*\s*\)|\w+)\s*=>\s*(?:\{\s*\}|null|undefined|void 0)\s*\)|\.catch\s*\(\s*(?:noop|\(\)\s*=>\s*\{\s*\})\s*\)/g,
    message: 'Failures in this async chain are dropped with no trace.', fix: 'At least log the error, or let it propagate to a central handler.' },
  { rule: 'async-foreach', title: 'async callback inside forEach', severity: 'medium', exts: JS_EXT, re: /\.forEach\s*\(\s*async\b/g,
    message: 'forEach ignores the promises its callback returns, so the loop finishes before the work does and errors become unhandled rejections. A very common source of race conditions.', fix: 'Use for…of with await for sequential work, or await Promise.all(items.map(async …)) for parallel work.' },
  { rule: 'async-promise-executor', title: 'async function passed to new Promise', severity: 'medium', exts: JS_EXT, re: /new\s+Promise\s*\(\s*async\b/g,
    message: 'If the async executor throws, the error is lost and the promise never settles.', fix: 'Make the outer function async and drop the Promise wrapper, or keep the executor synchronous.' },
  { rule: 'ts-ignore', title: '@ts-ignore / @ts-nocheck suppresses type errors', severity: 'low', exts: /^(ts|tsx|mts|cts|js|jsx)$/, re: /@ts-(?:ignore|nocheck)\b/g, inComments: true,
    message: 'Type errors are hidden instead of fixed; the suppression stays even after the code changes underneath it.', fix: 'Fix the type, or use @ts-expect-error with a reason so it fails once it is no longer needed.' },
  { rule: 'eslint-disable-all', title: 'ESLint disabled for the whole file', severity: 'low', exts: JS_EXT, re: /\/\*\s*eslint-disable\s*\*\//g, inComments: true,
    message: 'All lint rules, including bug-catching ones, are off for this file.', fix: 'Disable only the specific rule on the specific line, with a reason.' },
  { rule: 'interval-leak', title: 'setInterval in a React effect without clearInterval', severity: 'low', exts: /^(tsx|jsx|ts|js)$/, re: /\bsetInterval\s*\(/g,
    check: (_m, text) => /useEffect/.test(text) && !/clearInterval/.test(text),
    message: 'The interval keeps running after the component unmounts, leaking memory and updating unmounted state.', fix: 'Return a cleanup from the effect: return () => clearInterval(id).' },
  { rule: 'listener-leak', title: 'Event listener added without removal', severity: 'low', exts: /^(tsx|jsx|ts|js|vue|svelte)$/, re: /\b(?:window|document)\.addEventListener\s*\(/g,
    check: (_m, text) => /useEffect|onMounted|componentDidMount|onMount/.test(text) && !/removeEventListener|AbortController|signal\s*:/.test(text),
    message: 'Listeners added on mount and never removed pile up each time the component remounts.', fix: 'Remove the listener in the cleanup function (or pass an AbortSignal).' },
  { rule: 'bare-except', title: 'Bare except: catches everything', severity: 'medium', exts: /^py$/, re: /^\s*except\s*:/gm,
    message: 'A bare except also catches KeyboardInterrupt and SystemExit, so Ctrl-C and clean shutdowns stop working, and real bugs are hidden.', fix: 'Catch the specific exceptions you expect, or at least `except Exception:` and log it.' },
  { rule: 'swallowed-exception', title: 'Exception caught and ignored', severity: 'medium', exts: /^py$/, re: /^\s*except(?:\s+[\w.,() ]+)?(?:\s+as\s+\w+)?\s*:\s*(?:\n\s*)?pass\b/gm,
    message: 'The error is discarded without a trace, which makes failures very hard to debug.', fix: 'Log the exception (logger.exception) or narrow the except to the case you really want to ignore, with a comment.' },
  { rule: 'debug-breakpoint', title: 'Debugger breakpoint left in code', severity: 'medium', exts: /^py$/, re: /\b(?:breakpoint\s*\(\s*\)|i?pdb\.set_trace\s*\(\s*\)|import\s+i?pdb\b)/g,
    message: 'The program will stop and wait for a debugger at this line.', fix: 'Remove it before committing.' },
  { rule: 'mutable-default', title: 'Mutable default argument', severity: 'medium', exts: /^py$/, re: /\bdef\s+\w+\s*\([^)]*?\w+\s*(?::\s*[\w\[\], |.]+)?=\s*(?:\[\s*\]|\{\s*\}|set\(\s*\)|list\(\s*\)|dict\(\s*\))/g,
    message: 'Python evaluates defaults once, so the same list or dict is shared between every call. Items added in one call show up in the next — a classic, confusing bug.', fix: 'Default to None and create the object inside: `def f(items=None): items = items or []`.' },
  { rule: 'none-comparison', title: 'Comparison to None with == / !=', severity: 'info', exts: /^py$/, re: /[!=]=\s*None\b/g,
    message: '== can be overridden by __eq__; identity checks are the reliable way to test for None.', fix: 'Use `is None` / `is not None`.' },
  { rule: 'debug-print', title: 'print() in library code', severity: 'info', exts: /^py$/, re: /^\s*print\s*\(/gm, skipPaths: CLI_PATH,
    check: (_m, text) => !/__name__\s*==\s*["']__main__["']|argparse|click|typer/.test(text),
    message: 'print() in a library writes to the caller\'s stdout with no way to silence it.', fix: 'Use the logging module.' },
  { rule: 'go-empty-err', title: 'Error checked but not handled', severity: 'medium', exts: /^go$/, re: /if\s+err\s*!=\s*nil\s*\{\s*\}/g,
    message: 'The error is detected and then ignored.', fix: 'Return it (wrapped with context: fmt.Errorf("doing x: %w", err)) or log it.' },
  { rule: 'go-panic', title: 'panic() outside main', severity: 'low', exts: /^go$/, re: /\bpanic\s*\(/g,
    check: (_m, text) => !/^package\s+main\b/m.test(text),
    message: 'Library code that panics crashes the caller\'s whole program instead of letting it handle the problem.', fix: 'Return an error instead.' },
  { rule: 'rust-unwrap', title: '.unwrap() can panic', severity: 'low', exts: /^rs$/, re: /\.unwrap\s*\(\s*\)/g,
    check: (_m, text) => (text.match(/\.unwrap\s*\(\s*\)/g)?.length ?? 0) >= 5 && !/#\[cfg\(test\)\]/.test(text.slice(0, 400)),
    message: 'unwrap() panics on None/Err. Used widely, it turns recoverable errors into crashes.', fix: 'Propagate with ? or handle the error; use expect("reason") where a panic really is a bug.' },
  { rule: 'rust-todo', title: 'todo!() / unimplemented!() in code', severity: 'medium', exts: /^rs$/, re: /\b(?:todo|unimplemented)!\s*\(/g,
    message: 'These panic at runtime if the code path is reached.', fix: 'Implement the branch or return an error.' },
  { rule: 'rust-dbg', title: 'dbg!() left in code', severity: 'low', exts: /^rs$/, re: /\bdbg!\s*\(/g,
    message: 'dbg! prints to stderr and is meant for local debugging only.', fix: 'Remove it or use the log/tracing crates.' },
  { rule: 'java-print-stack', title: 'printStackTrace() instead of logging', severity: 'low', exts: /^(java|kt|scala)$/, re: /\.printStackTrace\s*\(\s*\)/g,
    message: 'Stack traces go to stderr with no context and bypass the logging configuration.', fix: 'Log with the project logger: log.error("context", e).' },
]

export function findSmells(path: string, ext: string, text: string): Smell[] {
  const out: Smell[] = []
  if (text.length > 400_000) return out
  const masked = ext === 'py' || ext === 'rb' ? maskPy(text) : JS_EXT.test(ext) || /^(go|rs|java|kt|scala|cs|php|swift|dart|c|cc|cpp|h|hpp)$/.test(ext) ? maskC(text) : text
  const test = isTestLike(path)
  for (const r of SMELL_RULES) {
    if (!r.exts.test(ext)) continue
    if (test && r.rule !== 'empty-catch' && r.rule !== 'async-foreach') continue
    if (r.skipPaths?.test(path)) continue
    const src = r.inComments ? text : masked
    let n = 0
    for (const m of src.matchAll(new RegExp(r.re.source, r.re.flags))) {
      // directives only count inside comments (masked to spaces), not in strings or regex literals
      if (r.inComments && masked !== text && masked[m.index!] !== ' ') continue
      if (r.check && !r.check(m, text, path)) continue
      const line = src.slice(0, m.index!).split('\n').length
      out.push({ rule: r.rule, title: r.title, severity: r.severity, path, line, snippet: (text.split('\n')[line - 1] ?? '').trim().slice(0, 160), message: r.message, fix: r.fix })
      if (++n >= 4) break
    }
  }
  // explicit any: report once per file when it is widespread
  if (/^(ts|tsx|mts|cts)$/.test(ext) && !test) {
    const anys = masked.match(/:\s*any\b|\bas\s+any\b|<any>/g)?.length ?? 0
    if (anys >= 6) {
      const first = masked.search(/:\s*any\b|\bas\s+any\b|<any>/)
      const line = masked.slice(0, first).split('\n').length
      out.push({ rule: 'explicit-any', title: `${anys} uses of \`any\``, severity: 'info', path, line, snippet: (text.split('\n')[line - 1] ?? '').trim().slice(0, 160), message: 'Each `any` turns the type checker off for that value, so mistakes flow through unchecked.', fix: 'Replace with real types or `unknown` plus narrowing.' })
    }
  }
  return out
}

/* ---------------- duplicate code (token-normalised rolling windows) ---------------- */

const WINDOW = 6

function fnv1a(s: string) {
  let h = 0x811c9dc5
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) }
  return h >>> 0
}

export function findDuplicates(sources: { path: string; ext: string; text: string }[]): { blocks: DuplicateBlock[]; duplicatedLines: number; totalLines: number } {
  type Sig = { path: string; lines: number[]; norm: string[] }
  const sigs: Sig[] = []
  let totalLines = 0
  for (const s of sources) {
    if (s.text.length > 300_000) continue
    const masked = s.ext === 'py' || s.ext === 'rb' ? maskPy(s.text) : maskC(s.text)
    const lines: number[] = [], norm: string[] = []
    masked.split('\n').forEach((l, i) => {
      const t = l.replace(/\s+/g, ' ').trim()
      // skip blank, brace-only, import and decorator lines: they repeat everywhere without being real duplication
      if (!t || /^[{}()[\];,]+$/.test(t) || /^(import|from|export \{|#include|using|package|require\(|use )\b/.test(t) || /^@\w+/.test(t)) return
      lines.push(i + 1); norm.push(t)
    })
    totalLines += norm.length
    sigs.push({ path: s.path, lines, norm })
  }
  const occ = new Map<number, { f: number; i: number }[]>()
  sigs.forEach((sig, f) => {
    for (let i = 0; i + WINDOW <= sig.norm.length; i++) {
      const win = sig.norm.slice(i, i + WINDOW)
      if (win.join('').replace(/[\s_]/g, '').length < 90) continue // too little real code to matter
      const h = fnv1a(win.join('\n'))
      const list = occ.get(h)
      if (list) { if (list.length < 6) list.push({ f, i }) } else occ.set(h, [{ f, i }])
    }
  })
  // pair up occurrences and merge consecutive windows into blocks
  const pairs = new Map<string, { ai: number; bi: number }[]>()
  for (const list of occ.values()) {
    if (list.length < 2) continue
    const a = list[0]
    for (const b of list.slice(1)) {
      if (a.f === b.f && Math.abs(a.i - b.i) < WINDOW) continue
      const key = `${a.f}|${b.f}`
      const arr = pairs.get(key) ?? []
      arr.push({ ai: a.i, bi: b.i })
      pairs.set(key, arr)
    }
  }
  const blocks: DuplicateBlock[] = []
  const dupLines = new Map<number, Set<number>>()
  for (const [key, arr] of pairs) {
    const [fa, fb] = key.split('|').map(Number)
    arr.sort((x, y) => x.ai - y.ai)
    let start = arr[0], prev = arr[0]
    const flush = (s: typeof start, e: typeof start) => {
      const A = sigs[fa], B = sigs[fb]
      const aEnd = e.ai + WINDOW - 1, bEnd = e.bi + WINDOW - 1
      blocks.push({
        a: { path: A.path, start: A.lines[s.ai], end: A.lines[aEnd] },
        b: { path: B.path, start: B.lines[s.bi], end: B.lines[bEnd] },
        lines: aEnd - s.ai + 1,
      })
      for (const [f, from, to] of [[fa, s.ai, aEnd], [fb, s.bi, bEnd]] as const) {
        const set = dupLines.get(f) ?? new Set<number>()
        for (let k = from; k <= to; k++) set.add(k)
        dupLines.set(f, set)
      }
    }
    for (const cur of arr.slice(1)) {
      if (cur.ai === prev.ai + 1 && cur.bi === prev.bi + 1) { prev = cur; continue }
      flush(start, prev); start = prev = cur
    }
    flush(start, prev)
  }
  const duplicatedLines = [...dupLines.values()].reduce((s, set) => s + set.size, 0)
  return { blocks: blocks.sort((x, y) => y.lines - x.lines).slice(0, 40), duplicatedLines, totalLines }
}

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
    out.set(f.path, importedByTests.has(f.path) || stems.has(stemOf(f.path).toLowerCase()) || (f.ext === 'go' && goTestDirs.has(f.dir)))
  }
  return out
}

/* ---------------- hygiene ---------------- */

function hygieneChecks(input: HealthInput, ciRunsTests: boolean, testFiles: number, commentRatio: number): HygieneCheck[] {
  const p = input.allPaths
  const has = (re: RegExp) => p.some((x) => re.test(x))
  const readme = input.readme ?? ''
  const tsconfig = input.texts.get('tsconfig.json') ?? ''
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
    { id: 'lint', label: 'Linter configured', ok: has(/(^|\/)(\.eslintrc(\.\w+)?|eslint\.config\.\w+|biome\.jsonc?|\.ruff\.toml|ruff\.toml|\.flake8|\.pylintrc|\.golangci\.ya?ml|clippy\.toml|\.rubocop\.yml|phpcs\.xml|\.swiftlint\.yml|detekt\.yml|\.oxlintrc\.json)$/) || /\[tool\.(ruff|pylint|flake8)\]/.test(input.texts.get('pyproject.toml') ?? '') || /"eslintConfig"/.test(input.texts.get('package.json') ?? ''), detail: 'ESLint, Biome, Ruff, golangci-lint, RuboCop…', weight: 0, category: 'maintainability' },
    { id: 'format', label: 'Formatter configured', ok: has(/(^|\/)(\.prettierrc(\.\w+)?|prettier\.config\.\w+|biome\.jsonc?|\.editorconfig|rustfmt\.toml|\.rustfmt\.toml|\.clang-format)$/) || /\[tool\.(black|ruff)/.test(input.texts.get('pyproject.toml') ?? '') || input.files.some((f) => f.ext === 'go'), detail: 'Prettier, Biome, Black, gofmt, rustfmt…', weight: 0, category: 'maintainability' },
    { id: 'gitignore', label: '.gitignore', ok: has(/^\.gitignore$/), detail: 'keeps build output and secrets out of git', weight: 0, category: 'maintainability' },
  ]
  if (isTS) checks.push({ id: 'ts-strict', label: 'TypeScript strict mode', ok: /"strict"\s*:\s*true/.test(tsconfig), detail: 'compilerOptions.strict catches null and any bugs at compile time', weight: 0, category: 'maintainability' })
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

export function analyzeHealth(input: HealthInput): HealthReport {
  const byPath = new Map(input.files.map((f) => [f.path, f]))
  const nodeIds = new Set(input.nodes.map((n) => n.id))
  const notes: string[] = []
  const ignore = parseIgnoreFile(input.texts.get('.strataignore'))

  /* architecture */
  const cycles = findCycles(input.nodes, runtimeLinks(input.links, input.parsed))
  const layerViolations: HealthReport['layerViolations'] = []
  for (const l of input.links) {
    const a = byPath.get(l.source)?.layer, b = byPath.get(l.target)?.layer
    if (!a || !b || !(a in LAYER_RANK) || !(b in LAYER_RANK)) continue
    // lower layers (data, utils) should not reach up into the UI or request handlers
    if (LAYER_RANK[a] > LAYER_RANK[b] && (b === 'interface' || (b === 'api' && LAYER_RANK[a] >= 3))) layerViolations.push({ from: l.source, to: l.target, fromLayer: a, toLayer: b })
  }

  const fanIn = new Map<string, number>(), fanOut = new Map<string, number>()
  for (const l of input.links) { fanIn.set(l.target, (fanIn.get(l.target) ?? 0) + 1); fanOut.set(l.source, (fanOut.get(l.source) ?? 0) + 1) }

  /* per-file metrics */
  const functions: FunctionMetric[] = []
  const markers: Marker[] = []
  const smells: Smell[] = []
  const sources: { path: string; ext: string; text: string }[] = []
  let codeLines = 0, commentLines = 0
  const perFile = new Map<string, { lines: number; code: number; comments: number; fns: FunctionMetric[] }>()
  for (const pf of Object.values(input.parsed)) {
    const f = byPath.get(pf.path)
    if (!f || !CODE_EXT.test(f.path) || isGenerated(f.path, pf.content) || pathIgnored(f.path, ignore)) continue
    const fns = functionMetrics(f.path, f.ext, pf.content)
    const lc = lineCounts(f.ext, pf.content)
    perFile.set(f.path, { lines: pf.lines, ...lc, fns })
    if (!isTestLike(f.path) && f.layer !== 'docs') {
      functions.push(...fns)
      codeLines += lc.code; commentLines += lc.comments
      sources.push({ path: f.path, ext: f.ext, text: pf.content })
    }
    markers.push(...findMarkers(f.path, pf.content))
    smells.push(...findSmells(f.path, f.ext, pf.content))
  }

  const kept = applySuppressions(smells, new Map(Object.values(input.parsed).map((p) => [p.path, p.content])), ignore).kept
  smells.length = 0
  smells.push(...kept)
  const tested = mapTests(input.files, input.parsed)
  const dup = findDuplicates(sources)

  // orphans: only where import resolution is precise (JS/TS, Python)
  const ORPHAN_OK = /\.(ts|tsx|js|jsx|mjs|cjs|mts|py)$/
  const ROUTED = /(^|\/)(pages|app|routes|views|api)\/|\.(config|setup|stories)\.[a-z]+$|(^|\/)(index|main|__init__|__main__|conftest|setup|manage|wsgi|asgi|cli|server|app|worker|middleware|instrumentation|global)\.[a-z]+$|(^|\/)(scripts?|bin|migrations?|tools?|e2e|plugins?|workers?|bench)\//i
  let pkgExports = ''
  try { const j = JSON.parse(input.texts.get('package.json') ?? '{}'); pkgExports = JSON.stringify([j.main, j.module, j.exports, j.bin, j.types, j.browser]) } catch { /* ignore */ }
  const orphans = input.partial ? [] : input.nodes
    .filter((n) => ORPHAN_OK.test(n.id) && n.inDeg === 0 && !input.entryPoints.includes(n.id) && !['tests', 'docs', 'config'].includes(n.layer) && !isTestLike(n.id) && !ROUTED.test(n.id))
    .filter((n) => !pkgExports.includes(stemOf(n.id)))
    .map((n) => n.id)
    .slice(0, 40)
  if (input.partial) notes.push('Strata did not read every source file in this repo, so it skipped the unused-module check: a file could be imported by one it did not read.')

  const godFiles: HealthReport['godFiles'] = []
  for (const [path, m] of perFile) {
    if (isTestLike(path)) continue
    const reasons: string[] = []
    if (m.code > 600) reasons.push(`${m.code.toLocaleString()} lines of code`)
    if (m.fns.length > 40) reasons.push(`${m.fns.length} functions`)
    if ((fanOut.get(path) ?? 0) > 20) reasons.push(`imports ${fanOut.get(path)} internal modules`)
    if (reasons.length) godFiles.push({ path, reasons })
  }

  const secPerFile = new Map<string, number>()
  for (const f of input.security.findings) if (f.severity !== 'info') secPerFile.set(f.path, (secPerFile.get(f.path) ?? 0) + ({ critical: 30, high: 15, medium: 6, low: 2, info: 0 }[f.severity]))

  const files: FileMetric[] = []
  for (const [path, m] of perFile) {
    if (isTestLike(path) || byPath.get(path)?.layer === 'docs') continue
    const complexity = m.fns.reduce((s, f) => s + f.complexity, 0)
    const maxC = m.fns.reduce((s, f) => Math.max(s, f.complexity), 0)
    const t = tested.has(path) ? tested.get(path)! : null
    const fi = fanIn.get(path) ?? 0
    const raw = (Math.log2(1 + maxC) * 9 + Math.log2(1 + m.code) * 3) * (1 + Math.log2(1 + fi) * 0.45) * (t === false ? 1.35 : t ? 0.75 : 1) + (secPerFile.get(path) ?? 0)
    files.push({ path, lines: m.lines, code: m.code, comments: m.comments, functions: m.fns.length, complexity, maxComplexity: maxC, fanIn: fi, fanOut: fanOut.get(path) ?? 0, tested: t, risk: raw })
  }
  // absolute, saturating scale: a simple file stays low even when it is the riskiest one in a tidy repo
  for (const f of files) f.risk = Math.round(100 * (1 - Math.exp(-f.risk / 150)))
  files.sort((a, b) => b.risk - a.risk)

  /* testing */
  const testFileList = input.files.filter((f) => CODE_EXT.test(f.path) && (f.layer === 'tests' || isTestLike(f.path)) && !/(^|\/)(examples?|docs?|demos?)\//.test(f.path))
  const sourceFiles = [...tested.keys()].length
  const testedFiles = [...tested.values()].filter(Boolean).length
  // hubs with real logic: a file of one-line components or constants is not where bugs hide
  const maxCx = new Map(files.map((f) => [f.path, f.maxComplexity]))
  const hubs = input.nodes.filter((n) => n.inDeg >= 3 && tested.has(n.id) && (maxCx.get(n.id) ?? 0) > 2).sort((a, b) => b.inDeg - a.inDeg)
  const untestedHubs = hubs.filter((n) => !tested.get(n.id)).map((n) => n.id).slice(0, 12)
  const ciTexts = [...input.texts.entries()].filter(([p]) => /^\.github\/workflows\/|^\.gitlab-ci\.yml$|^\.circleci\/|^\.travis\.yml$|^azure-pipelines\.yml$|^Jenkinsfile$/.test(p)).map(([, t]) => t).join('\n')
  const ciRunsTests = /\b(npm (run )?test|npm t\b|yarn test|pnpm (run )?test|bun test|vitest|jest|mocha|pytest|tox|nox|python -m unittest|go test|cargo test|cargo nextest|rspec|rake test|bundle exec rake|phpunit|pest|mvn[^\n]*(test|verify)|gradle[^\n]*(test|check|build)|dotnet test|swift test|flutter test|make test|npm run ci)\b/.test(ciTexts)
  const frameworks = input.stack.filter((s) => /test/i.test(s.category)).map((s) => s.name)

  /* hygiene */
  const commentRatio = codeLines + commentLines ? commentLines / (codeLines + commentLines) : 0
  const hygiene = hygieneChecks(input, ciRunsTests, testFileList.length, commentRatio)
  const ok = (id: string) => hygiene.find((h) => h.id === id)?.ok ?? false

  /* scores */
  const meaningfulGraph = input.nodes.length >= 4 && input.links.length >= 3
  const archScore = meaningfulGraph
    ? clamp(100 - Math.min(40, cycles.reduce((s, c) => s + 6 + c.length * 1.5, 0)) - Math.min(20, layerViolations.length * 3) - Math.min(20, godFiles.length * 4) - Math.min(12, (orphans.length / Math.max(1, nodeIds.size)) * 60))
    : 75
  if (!meaningfulGraph) notes.push('Too few internal imports were found to judge the architecture, so it gets a neutral score.')

  const fnCount = Math.max(1, functions.length)
  const complexFns = functions.filter((f) => f.complexity > 15).length / fnCount
  const longFns = functions.filter((f) => f.lines > 80).length / fnCount
  const kloc = Math.max(0.5, codeLines / 1000)
  const dupPct = dup.totalLines ? (dup.duplicatedLines / dup.totalLines) * 100 : 0
  const smellPenalty = smells.filter((s) => !isTestLike(s.path)).reduce((s, x) => s + SMELL_WEIGHT[x.severity], 0) / Math.sqrt(kloc)
  const maintScore = clamp(100 - Math.min(25, complexFns * 160) - Math.min(15, longFns * 120) - Math.min(20, dupPct * 1.2) - Math.min(10, (markers.length / kloc) * 1.5) - Math.min(25, smellPenalty * 2.2) - (ok('lint') ? 0 : 5) - (hygiene.some((h) => h.id === 'ts-strict' && !h.ok) ? 4 : 0))

  const ratio = sourceFiles ? testFileList.length / sourceFiles : 0
  const hubCoverage = hubs.length ? 1 - untestedHubs.length / Math.min(hubs.length, 12) : (testedFiles / Math.max(1, sourceFiles))
  const testScore = testFileList.length === 0 ? (ok('ci') ? 10 : 0) : clamp(30 + 25 * Math.min(1, ratio / 0.5) + 25 * Math.max(0, hubCoverage) + (frameworks.length ? 8 : 0) + (ciRunsTests ? 12 : 0))

  const docScore = clamp(hygiene.filter((h) => h.category === 'documentation').reduce((s, h) => s + (h.ok ? h.weight : 0), 0) + (input.readme && input.readme.length > 2000 ? 17 : input.readme && input.readme.length > 800 ? 8 : 0))

  const categories: HealthReport['categories'] = ([
    ['architecture', archScore, cycles.length ? `${cycles.length} import cycle${cycles.length > 1 ? 's' : ''}, ${layerViolations.length} upward layer import${layerViolations.length === 1 ? '' : 's'}` : `No import cycles${layerViolations.length ? `, ${layerViolations.length} upward layer import${layerViolations.length === 1 ? '' : 's'}` : ''}`],
    ['maintainability', maintScore, `${(complexFns * 100).toFixed(0)}% of functions are complex, ${dupPct.toFixed(1)}% duplicated lines, ${smells.length} code smells`],
    ['testing', testScore, testFileList.length ? `${testFileList.length} test files, ${testedFiles}/${sourceFiles} source files have a matching test` : 'No automated tests found'],
    ['documentation', docScore, `${hygiene.filter((h) => h.category === 'documentation' && h.ok).length}/${hygiene.filter((h) => h.category === 'documentation').length} documentation checks pass`],
    ['security', input.security.score, `${input.security.counts.critical} critical, ${input.security.counts.high} high, ${input.security.counts.medium} medium findings`],
  ] as [HealthCategory, number, string][]).map(([id, score, summary]) => ({ id, label: CATEGORY_LABEL[id], score, grade: gradeOf(score), summary }))

  const score = overallScore(categories)

  /* prioritised issues */
  const issues: Issue[] = []
  const sec = input.security
  if (sec.counts.critical + sec.counts.high) issues.push({ severity: sec.counts.critical ? 'critical' : 'high', category: 'security', title: `${sec.counts.critical + sec.counts.high} critical/high security finding${sec.counts.critical + sec.counts.high > 1 ? 's' : ''}`, detail: [...new Set(sec.findings.filter((f) => f.severity === 'critical' || f.severity === 'high').map((f) => f.title))].slice(0, 3).join('; '), fix: 'Open the Security tab and fix these first.', path: sec.findings[0]?.path, line: sec.findings[0]?.line })
  if (!testFileList.length) issues.push({ severity: 'high', category: 'testing', title: 'No automated tests', detail: 'Nothing checks that the code keeps working as it changes.', fix: `Add a test runner (${input.files.some((f) => f.ext === 'py') ? 'pytest' : input.files.some((f) => f.ext === 'go') ? 'go test' : 'Vitest or Jest'}) and start with the most-imported modules.` })
  for (const c of cycles.slice(0, 3)) issues.push({ severity: 'medium', category: 'architecture', title: `Circular import between ${c.length} files`, detail: [...c, c[0]].map((p) => p.split('/').pop()).join(' → '), fix: 'Move the shared piece into its own module that both sides import, or invert one dependency with an interface or callback.', path: c[0] })
  for (const h of untestedHubs.slice(0, 3)) issues.push({ severity: 'medium', category: 'testing', title: `Heavily used file has no test: ${h.split('/').pop()}`, detail: `${fanIn.get(h)} files import it, so a bug here spreads widely.`, fix: 'Add unit tests that pin down its public behaviour.', path: h })
  for (const f of [...functions].sort((a, b) => b.complexity - a.complexity).filter((f) => f.complexity > 20).slice(0, 4)) issues.push({ severity: f.complexity > 35 ? 'high' : 'medium', category: 'maintainability', title: `Very complex function ${f.name}() (complexity ${f.complexity})`, detail: `${f.lines} lines, nesting depth ${f.maxNesting}${f.params > 5 ? `, ${f.params} parameters` : ''}. Code this branchy is hard to test and easy to break.`, fix: 'Split it into smaller functions, replace nested conditionals with early returns, and use lookup tables for long if/else chains.', path: f.path, line: f.line })
  const bugSmells = smells.filter((s) => ['async-foreach', 'async-promise-executor', 'mutable-default', 'bare-except', 'empty-catch', 'swallowed-exception', 'debugger-statement', 'debug-breakpoint', 'go-empty-err', 'rust-todo'].includes(s.rule))
  for (const list of groupBy(bugSmells, (s) => s.rule).values()) issues.push({ severity: 'medium', category: 'maintainability', title: `${list[0].title}${list.length > 1 ? ` (${list.length}×)` : ''}`, detail: list[0].message, fix: list[0].fix, path: list[0].path, line: list[0].line })
  if (!ok('ci')) issues.push({ severity: 'medium', category: 'testing', title: 'No continuous integration', detail: 'Nothing runs the build or tests automatically on each push or pull request.', fix: 'Add a GitHub Actions workflow that installs dependencies, builds and runs the tests.' })
  else if (testFileList.length && !ciRunsTests) issues.push({ severity: 'low', category: 'testing', title: 'CI does not appear to run the tests', detail: 'A CI config exists but no test command was found in it.', fix: 'Add the test step to the workflow so regressions block merges.' })
  if (!ok('license')) issues.push({ severity: 'medium', category: 'documentation', title: 'No license', detail: 'Without a license, others cannot legally use, modify or share the code.', fix: 'Add a LICENSE file (MIT, Apache-2.0 and GPL-3.0 are common choices).' })
  if (!ok('readme')) issues.push({ severity: 'medium', category: 'documentation', title: 'README missing or very short', detail: 'Newcomers have no explanation of what the project does or how to run it.', fix: 'Write a README with a summary, install steps, usage and how to run the tests.' })
  else if (!ok('readme-usage')) issues.push({ severity: 'low', category: 'documentation', title: 'README has no install/usage section', detail: 'Readers cannot tell how to set up or run the project.', fix: 'Add "Getting started" and "Usage" sections with copy-pasteable commands.' })
  for (const g of godFiles.slice(0, 2)) issues.push({ severity: 'low', category: 'maintainability', title: `Oversized file: ${g.path.split('/').pop()}`, detail: g.reasons.join(', '), fix: 'Split it by responsibility into smaller modules.', path: g.path })
  if (dupPct >= 5 && dup.blocks[0]) issues.push({ severity: dupPct > 12 ? 'medium' : 'low', category: 'maintainability', title: `${dupPct.toFixed(1)}% of code is duplicated`, detail: `Largest copy: ${dup.blocks[0].lines} lines shared by ${dup.blocks[0].a.path.split('/').pop()} and ${dup.blocks[0].b.path.split('/').pop()}.`, fix: 'Extract the repeated logic into a shared function or module.', path: dup.blocks[0].a.path, line: dup.blocks[0].a.start })
  const fixmes = markers.filter((m) => m.tag === 'FIXME' || m.tag === 'HACK' || m.tag === 'BUG' || m.tag === 'XXX')
  if (fixmes.length) issues.push({ severity: 'low', category: 'maintainability', title: `${fixmes.length} FIXME/HACK note${fixmes.length > 1 ? 's' : ''} in the code`, detail: `e.g. "${fixmes[0].text || fixmes[0].tag}"`, fix: 'Turn them into tracked issues, or fix them.', path: fixmes[0].path, line: fixmes[0].line })
  if (layerViolations.length) issues.push({ severity: 'low', category: 'architecture', title: `${layerViolations.length} upward import${layerViolations.length > 1 ? 's' : ''} between layers`, detail: `e.g. ${layerViolations[0].from} (${layerViolations[0].fromLayer}) imports ${layerViolations[0].to} (${layerViolations[0].toLayer}).`, fix: 'Lower layers (data, utilities) should not depend on UI or request handlers. Move the shared code down a layer.', path: layerViolations[0].from })
  if (!ok('lint')) issues.push({ severity: 'low', category: 'maintainability', title: 'No linter configured', detail: 'Linters catch unused variables, unsafe patterns and many bugs before review.', fix: 'Add ESLint/Biome (JS/TS), Ruff (Python), golangci-lint (Go) or the equivalent.' })
  if (hygiene.some((h) => h.id === 'ts-strict' && !h.ok)) issues.push({ severity: 'low', category: 'maintainability', title: 'TypeScript strict mode is off', detail: 'Null and undefined bugs, implicit any and unsafe calls go unchecked.', fix: 'Set "strict": true in tsconfig.json and fix the errors gradually.' })
  const rank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
  issues.sort((a, b) => rank[a.severity] - rank[b.severity])

  notes.push('Complexity is estimated from the source text (1 + branches per function), not from a compiler, so treat the numbers as relative.')
  if (cycles.length) notes.push('Import cycles include type-only imports, which are harmless at runtime in TypeScript.')

  return {
    score, grade: gradeOf(score), categories, cycles, orphans, layerViolations: layerViolations.slice(0, 30), godFiles,
    functions: functions.sort((a, b) => b.complexity - a.complexity).slice(0, 60),
    files: files.slice(0, 80), markers: markers.slice(0, 120), smells: smells.slice(0, 150), duplicates: dup.blocks,
    duplication: { duplicatedLines: dup.duplicatedLines, totalLines: dup.totalLines, pct: Math.round(dupPct * 10) / 10 },
    testing: { testFiles: testFileList.length, sourceFiles, ratio: Math.round(ratio * 100) / 100, testedFiles, untestedHubs, frameworks, ciRunsTests },
    hygiene, issues, notes,
  }
}

export function overallScore(categories: { id: HealthCategory; score: number }[]) {
  return clamp(categories.reduce((s, c) => s + c.score * CATEGORY_WEIGHT[c.id], 0))
}

function groupBy<T>(items: T[], key: (t: T) => string) {
  const m = new Map<string, T[]>()
  for (const it of items) m.set(key(it), [...(m.get(key(it)) ?? []), it])
  return m
}
