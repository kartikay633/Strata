/**
 * Suppressing accepted findings, the way `# nosec`, `// eslint-disable-line` or `.semgrepignore` work.
 *
 * Inline: a `strata-ignore` comment on the flagged line or the line above it.
 *   eval(trustedTemplate) // strata-ignore: js-eval  -- reviewed, input is a build-time constant
 *   // strata-ignore            (no rule list: suppresses every rule on the next line)
 *
 * File: `.strataignore` in the repo root, one pattern per line, gitignore-style globs.
 *   vendor/**                  skip the whole path
 *   tests/fixtures/** secret-generic,secret-jwt     skip only these rules there
 *
 * Suppressed findings are counted, not silently dropped, so a report always shows how many were hidden.
 */

export interface IgnoreRule { re: RegExp; rules: Set<string> | null; pattern: string }

/** gitignore-flavoured glob → RegExp. `*` stays within a folder, `**` crosses folders, a trailing `/` means "everything inside". */
export function globToRegExp(glob: string): RegExp {
  let g = glob.trim().replace(/^\.\//, '')
  const anchored = g.startsWith('/') || g.slice(0, -1).includes('/')
  g = g.replace(/^\//, '')
  if (g.endsWith('/')) g += '**'
  let re = ''
  for (let i = 0; i < g.length; i++) {
    const c = g[i]
    if (c === '*' && g[i + 1] === '*') {
      i++
      if (g[i + 1] === '/') { i++; re += '(?:.*/)?' } else re += '.*'
    } else if (c === '*') re += '[^/]*'
    else if (c === '?') re += '[^/]'
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&')
  }
  // unanchored patterns like "*.min.js" or "fixtures" match at any depth, as in .gitignore
  return new RegExp(`${anchored ? '^' : '(^|/)'}${re}(/.*)?$`)
}

export function parseIgnoreFile(text: string | undefined): IgnoreRule[] {
  if (!text) return []
  const out: IgnoreRule[] = []
  for (const raw of text.split('\n')) {
    const line = raw.replace(/\s+#.*$/, '').trim()
    if (!line || line.startsWith('#')) continue
    const [pattern, ruleList] = line.split(/\s+/, 2)
    out.push({ pattern, re: globToRegExp(pattern), rules: ruleList ? new Set(ruleList.split(',').map((r) => r.trim()).filter(Boolean)) : null })
  }
  return out
}

/** True when the whole file is excluded (a pattern without a rule list). */
export function pathIgnored(path: string, rules: IgnoreRule[]): boolean {
  return rules.some((r) => !r.rules && r.re.test(path))
}

export function fileSuppresses(path: string, rule: string, rules: IgnoreRule[]): boolean {
  return rules.some((r) => r.re.test(path) && (!r.rules || r.rules.has(rule)))
}

const INLINE = /strata-ignore(?:\s*:\s*([\w,\s-]+))?/

/** True when the flagged line, or the line just above it, carries a matching `strata-ignore` comment. */
export function inlineSuppressed(lines: string[], line: number, rule: string): boolean {
  const above = lines[line - 2]
  // the line above only counts when it is a comment by itself, not a trailing comment on other code
  const candidates = [lines[line - 1], above && /^\s*(\/\/|#|\/\*|\*|<!--|--)/.test(above) ? above : undefined]
  for (const l of candidates) {
    if (!l) continue
    const m = l.match(INLINE)
    if (!m) continue
    if (!m[1]) return true
    const ids = m[1].split(/[,\s]+/).filter(Boolean)
    // a free-text reason may follow the rule ids ("-- reviewed"), so only keep id-shaped tokens
    if (ids.some((id) => id === rule)) return true
  }
  return false
}

/** Split items into kept and suppressed using inline comments and the ignore file. */
export function applySuppressions<T extends { path: string; line: number; rule: string }>(
  items: T[], texts: Map<string, string>, rules: IgnoreRule[],
): { kept: T[]; suppressed: number } {
  const linesCache = new Map<string, string[]>()
  const lines = (p: string) => {
    let l = linesCache.get(p)
    if (!l) { l = (texts.get(p) ?? '').split('\n'); linesCache.set(p, l) }
    return l
  }
  const kept: T[] = []
  let suppressed = 0
  for (const it of items) {
    if (fileSuppresses(it.path, it.rule, rules) || inlineSuppressed(lines(it.path), it.line, it.rule)) suppressed++
    else kept.push(it)
  }
  return { kept, suppressed }
}
