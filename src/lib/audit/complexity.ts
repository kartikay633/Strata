import { maskC, maskPy } from '../parse'
import type { FunctionMetric } from './types'

/**
 * Function-level metrics without a full parser.
 *
 * Function heads are found with per-language patterns on a masked copy of the file (comments and
 * strings blanked), bodies by brace matching (or indentation for Python), and cyclomatic complexity
 * is estimated as 1 + the number of decision points (if, loops, case, catch, &&, ||, ??, ternaries).
 * Nested functions are measured on their own and also count toward their parent.
 */

const C_FAMILY = new Set(['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs', 'mts', 'cts', 'vue', 'svelte', 'go', 'java', 'kt', 'scala', 'cs', 'php', 'rs', 'swift', 'dart', 'c', 'cc', 'cpp', 'h', 'hpp'])
const JSLIKE = new Set(['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs', 'mts', 'cts', 'vue', 'svelte'])

const KEYWORDS = new Set(['if', 'for', 'while', 'switch', 'catch', 'function', 'return', 'new', 'else', 'do', 'try', 'synchronized', 'using', 'foreach', 'lock', 'fixed', 'sizeof', 'typeof', 'await', 'yield', 'match', 'loop', 'when', 'with', 'elif', 'case', 'throw', 'delete', 'void', 'in', 'of', 'import', 'export', 'super', 'this', 'assert', 'defer', 'go', 'select', 'unsafe', 'where', 'guard', 'repeat', 'print', 'echo', 'list', 'array', 'isset', 'empty', 'unset'])

/** Line-level head patterns; each must end right after the opening parenthesis and capture the name. */
function headPatterns(ext: string): { re: RegExp; arrow?: boolean }[] {
  if (JSLIKE.has(ext)) return [
    { re: /\b(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*(?:<[^>()]*>)?\s*\(/g },
    { re: /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:<[^>()]*>\s*)?\(/g, arrow: true },
    { re: /^\s*(?:(?:public|private|protected|static|readonly|override)\s+)*([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(/gm, arrow: true },
    { re: /^\s*(?:(?:public|private|protected|static|async|override|get|set|abstract)\s+)*\*?\s*([A-Za-z_$][\w$]*)\s*(?:<[^>()]*>)?\s*\(/gm },
  ]
  switch (ext) {
    case 'go': return [{ re: /^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(/gm }]
    case 'rs': return [{ re: /\bfn\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\(/g }]
    case 'kt': return [{ re: /\bfun\s+(?:<[^>]*>\s*)?(?:[\w.]+\.)?([A-Za-z_]\w*)\s*\(/g }]
    case 'swift': return [{ re: /\bfunc\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\(/g }]
    case 'php': return [{ re: /\bfunction\s+&?([A-Za-z_]\w*)\s*\(/g }]
    case 'scala': return [{ re: /\bdef\s+([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(/g }]
    default: return [{ re: /^[ \t]*(?:[\w<>[\],?@*&:~.]+[ \t]+)+\*?&?([A-Za-z_~]\w*)\s*\(/gm }]
  }
}

function matchClose(s: string, open: number, o: string, c: string): number {
  let depth = 0
  for (let i = open; i < s.length; i++) {
    const ch = s[i]
    if (ch === o) depth++
    else if (ch === c && --depth === 0) return i
  }
  return -1
}

const lineAt = (s: string, idx: number) => { let n = 1; for (let i = 0; i < idx; i++) if (s.charCodeAt(i) === 10) n++; return n }

function countParams(list: string, ext: string): number {
  const t = list.replace(/\s+/g, ' ').trim()
  if (!t) return 0
  let depth = 0, n = 1
  for (const ch of t) {
    if ('([{<'.includes(ch)) depth++
    else if (')]}>'.includes(ch)) depth--
    else if (ch === ',' && depth === 0) n++
  }
  if (t.endsWith(',')) n--
  if ((ext === 'py') && /^(self|cls)\b/.test(t)) n--
  return Math.max(0, n)
}

/** Decision points in a masked body. */
export function decisionPoints(body: string, ext: string): number {
  let n = 0
  const count = (re: RegExp) => { const m = body.match(re); n += m ? m.length : 0 }
  if (ext === 'py') {
    count(/\b(?:if|elif|for|while|except|and|or|case)\b/g)
    return n
  }
  count(/\b(?:if|for|while|case|catch)\b/g)
  count(/&&|\|\|/g)
  if (JSLIKE.has(ext) || ext === 'php' || ext === 'cs' || ext === 'swift' || ext === 'dart' || ext === 'kt') count(/\?\?/g)
  count(/\s\?\s/g) // ternary
  if (ext === 'go') count(/\bselect\b/g)
  if (ext === 'rs') count(/\b(?:loop|match)\b/g)
  if (ext === 'kt') count(/\bwhen\b/g)
  return n
}

function maxDepth(body: string): number {
  let d = 0, max = 0
  for (const ch of body) {
    if (ch === '{') { d++; if (d > max) max = d } else if (ch === '}') d--
  }
  return Math.max(0, max - 1)
}

export function functionMetrics(path: string, ext: string, text: string): FunctionMetric[] {
  if (text.length > 400_000) return []
  if (ext === 'py') return pythonFunctions(path, text)
  if (!C_FAMILY.has(ext)) return []
  const masked = maskC(text)
  type Found = FunctionMetric & { open: number; close: number; total: number }
  const out: Found[] = []
  const seenBody = new Set<number>()
  // anonymous bodies (callbacks, IIFEs, closures): not reported, but their branches belong to them, not to the
  // enclosing named function — the same way ESLint's `complexity` rule counts every function separately
  const anon: { open: number; close: number; total: number }[] = []
  if (JSLIKE.has(ext) || ext === 'php' || ext === 'kt' || ext === 'swift' || ext === 'dart' || ext === 'scala' || ext === 'cs' || ext === 'java') {
    for (const m of masked.matchAll(/=>\s*\{|\bfunction\s*\*?\s*\([^()]*\)\s*(?::[^{;]*)?\{|->\s*\{/g)) {
      const open = m.index! + m[0].length - 1
      const close = matchClose(masked, open, '{', '}')
      if (close !== -1) anon.push({ open, close, total: decisionPoints(masked.slice(open, close + 1), ext) })
    }
  }
  for (const { re, arrow } of headPatterns(ext)) {
    re.lastIndex = 0
    for (const m of masked.matchAll(re)) {
      const name = m[1]
      if (!name || KEYWORDS.has(name)) continue
      const open = m.index! + m[0].length - 1
      if (masked[open] !== '(') continue
      const close = matchClose(masked, open, '(', ')')
      if (close === -1) continue
      // find the body's opening brace: only return types, throws clauses, `const`, `=>` may sit in between
      const rest = masked.slice(close + 1, close + 240)
      const bm = arrow
        // curried arrows: (a) => (b) => { … }
        ? rest.match(/^\s*(?::[^=;{}]*?)?=>\s*(?:(?:async\s*)?(?:\([^()]*\)|[A-Za-z_$][\w$]*)\s*(?::[^=;{}]*?)?=>\s*)*\{/)
        : rest.match(/^[^;{}=]*?(?:=>\s*)?\{/)
      if (!bm) continue
      const between = bm[0].slice(0, -1)
      if (!arrow && ((between.match(/\n/g)?.length ?? 0) > 2 || /\b(?:if|for|while|return|else|switch|case)\b/.test(between))) continue
      if (!arrow && JSLIKE.has(ext) && /=>/.test(between)) continue // that is a call with an arrow callback, not a declaration
      const bodyOpen = close + 1 + bm[0].length - 1
      if (seenBody.has(bodyOpen)) continue
      const bodyClose = matchClose(masked, bodyOpen, '{', '}')
      if (bodyClose === -1) continue
      seenBody.add(bodyOpen)
      const body = masked.slice(bodyOpen, bodyClose + 1)
      const line = lineAt(masked, m.index! + (m[0].length - m[0].trimStart().length))
      const lines = lineAt(masked, bodyClose) - lineAt(masked, bodyOpen) + 1
      const total = decisionPoints(body, ext)
      out.push({
        path, name, line, lines, complexity: 1 + total, open: bodyOpen, close: bodyClose, total,
        params: countParams(masked.slice(open + 1, close), ext),
        maxNesting: maxDepth(body),
      })
    }
  }
  // subtract the branches of directly nested functions (named or anonymous) from each function
  const all = [...out, ...anon.filter((x) => !seenBody.has(x.open))].sort((a, b) => a.open - b.open)
  const parentOf = new Map<number, number>()
  const stack: number[] = []
  all.forEach((b, i) => {
    while (stack.length && all[stack[stack.length - 1]].close < b.open) stack.pop()
    if (stack.length) parentOf.set(i, stack[stack.length - 1])
    stack.push(i)
  })
  const childSum = new Map<number, number>()
  parentOf.forEach((p, i) => childSum.set(p, (childSum.get(p) ?? 0) + all[i].total))
  all.forEach((b, i) => { if ('name' in b) (b as Found).complexity = 1 + Math.max(0, b.total - (childSum.get(i) ?? 0)) })
  return out.map(({ open: _o, close: _c, total: _t, ...f }) => f).sort((a, b) => a.line - b.line)
}

function pythonFunctions(path: string, text: string): FunctionMetric[] {
  const masked = maskPy(text)
  const lines = masked.split('\n')
  const out: FunctionMetric[] = []
  const indentOf = (l: string) => l.length - l.trimStart().length
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/)
    if (!m) continue
    const ind = m[1].length
    // parameters may span lines
    const startIdx = lines.slice(0, i).reduce((s, l) => s + l.length + 1, 0) + lines[i].indexOf('(')
    const close = matchClose(masked, startIdx, '(', ')')
    const params = close === -1 ? 0 : countParams(masked.slice(startIdx + 1, close), 'py')
    let j = close === -1 ? i + 1 : lineAt(masked, close)
    let maxInd = ind
    const bodyLines: string[] = []
    for (; j < lines.length; j++) {
      const l = lines[j]
      if (!l.trim()) continue
      if (indentOf(l) <= ind) break
      maxInd = Math.max(maxInd, indentOf(l))
      bodyLines.push(l)
    }
    const body = bodyLines.join('\n')
    const unit = (() => { const first = bodyLines[0]; return first ? Math.max(1, indentOf(first) - ind) : 4 })()
    out.push({
      path, name: m[2], line: i + 1, lines: Math.max(1, j - i),
      complexity: 1 + decisionPoints(body, 'py'), params,
      maxNesting: Math.max(0, Math.round((maxInd - ind) / unit) - 1),
    })
  }
  return out
}

/** Count code and comment lines. A line is a comment line when it has text but nothing survives masking. */
export function lineCounts(ext: string, text: string): { code: number; comments: number } {
  const masked = ext === 'py' || ext === 'rb' ? maskPy(text) : C_FAMILY.has(ext) ? maskC(text) : null
  if (!masked) return { code: text.split('\n').filter((l) => l.trim()).length, comments: 0 }
  const o = text.split('\n'), m = masked.split('\n')
  let code = 0, comments = 0
  for (let i = 0; i < o.length; i++) {
    if (!o[i].trim()) continue
    // strings are blanked to `_` by maskC and to spaces by maskPy; a line of only a string still counts as code
    const mm = (m[i] ?? '').replace(/_+/g, 'x').trim()
    if (!mm) comments++
    else code++
  }
  return { code, comments }
}
