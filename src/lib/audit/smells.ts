import { maskC, maskPy } from '../parse'
import { isTestLike } from './security'
import type { Marker, Severity, Smell } from './types'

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
    // in Node servers and CLI scripts console output is the logging, not a leftover
    check: (_m, text) => !/process\.(argv|exit|stdout)|\.listen\(|from ['"]node:|require\(['"](node:)?(fs|http|path|child_process)['"]\)|^#!.*node|createServer\(|express\(\)|WebSocketServer/m.test(text),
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
  { rule: 'mutable-default', title: 'Mutable default argument', severity: 'medium', exts: /^py$/, re: /\bdef\s+\w+\s*\([^)]*?\w+\s*(?::\s*[\w[\], |.]+)?=\s*(?:\[\s*\]|\{\s*\}|set\(\s*\)|list\(\s*\)|dict\(\s*\))/g,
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
    // only unwraps outside the file's #[cfg(test)] module count: in tests, unwrap is the idiomatic way to fail
    check: (m, text) => {
      const cut = text.search(/#\[cfg\(test\)\]/)
      const prod = cut === -1 ? text : text.slice(0, cut)
      return (cut === -1 || m.index! < cut) && (prod.match(/\.unwrap\s*\(\s*\)/g)?.length ?? 0) >= 5
    },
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
