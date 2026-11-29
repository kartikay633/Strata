import { describe, expect, it } from 'vitest'
import { applySuppressions, globToRegExp, inlineSuppressed, parseIgnoreFile, pathIgnored } from '../src/lib/audit/suppress'
import { scanSecurity } from '../src/lib/audit/security'
import type { FileEntry } from '../src/lib/types'

describe('globs', () => {
  it('follow gitignore semantics', () => {
    expect(globToRegExp('vendor/**').test('vendor/a/b.js')).toBe(true)
    expect(globToRegExp('vendor/').test('vendor/x.js')).toBe(true)
    expect(globToRegExp('*.min.js').test('static/js/app.min.js')).toBe(true)
    expect(globToRegExp('src/*.ts').test('src/a.ts')).toBe(true)
    expect(globToRegExp('src/*.ts').test('src/deep/a.ts')).toBe(false)
    expect(globToRegExp('**/fixtures/**').test('tests/fixtures/x.json')).toBe(true)
    expect(globToRegExp('fixtures').test('a/fixtures/x.json')).toBe(true)
    expect(globToRegExp('/docs').test('a/docs/x.md')).toBe(false)
  })
})

describe('ignore file', () => {
  const rules = parseIgnoreFile('# comment\nvendor/**\ntests/fixtures/** secret-generic,secret-jwt  # fake keys\n')
  it('parses patterns with optional rule lists', () => {
    expect(rules).toHaveLength(2)
    expect(pathIgnored('vendor/x.js', rules)).toBe(true)
    expect(pathIgnored('tests/fixtures/k.ts', rules)).toBe(false) // rule-limited, not whole-file
  })
  it('suppresses only the listed rules', () => {
    const items = [{ path: 'tests/fixtures/k.ts', line: 1, rule: 'secret-generic' }, { path: 'tests/fixtures/k.ts', line: 2, rule: 'js-eval' }]
    const r = applySuppressions(items, new Map(), rules)
    expect(r.suppressed).toBe(1)
    expect(r.kept.map((x) => x.rule)).toEqual(['js-eval'])
  })
})

describe('inline comments', () => {
  const lines = ['eval(a) // strata-ignore: js-eval -- reviewed', '// strata-ignore', 'eval(b)', 'eval(c) // strata-ignore: js-new-function']
  it('match the same line, the line above, and rule ids', () => {
    expect(inlineSuppressed(lines, 1, 'js-eval')).toBe(true)
    expect(inlineSuppressed(lines, 3, 'js-eval')).toBe(true)
    expect(inlineSuppressed(lines, 4, 'js-eval')).toBe(false)
  })
})

describe('scanSecurity with suppressions', () => {
  const fe = (path: string): FileEntry => ({ path, name: path.split('/').pop()!, dir: path.split('/').slice(0, -1).join('/'), ext: path.split('.').pop()!, size: 1, lang: 'JavaScript', layer: 'logic' })
  it('counts suppressed findings and drops them from the score', () => {
    const texts = new Map([
      ['src/a.js', 'eval(x) // strata-ignore: js-eval\neval(y)'],
      ['vendor/lib.js', 'eval(z)'],
      ['.strataignore', 'vendor/\n'],
      ['SECURITY.md', 'x'],
    ])
    const r = scanSecurity({ files: [fe('src/a.js'), fe('vendor/lib.js')], texts, allPaths: [...texts.keys()], stack: [] })
    expect(r.findings.filter((f) => f.rule === 'js-eval').map((f) => `${f.path}:${f.line}`)).toEqual(['src/a.js:2'])
    expect(r.suppressed).toBe(1)
  })
})
