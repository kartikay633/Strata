import { describe, expect, it } from 'vitest'
import { decisionPoints, functionMetrics, lineCounts } from '../src/lib/audit/complexity'
import { findCycles, findDuplicates, findMarkers, findSmells, mapTests, runtimeLinks } from '../src/lib/audit/health'
import type { FileEntry, ParsedFile } from '../src/lib/types'

const fe = (path: string, layer: FileEntry['layer'] = 'logic'): FileEntry => ({ path, name: path.split('/').pop()!, dir: path.split('/').slice(0, -1).join('/'), ext: path.split('.').pop()!, size: 100, lang: 'TypeScript', layer })
const pf = (path: string, content: string, imports: string[] = []): ParsedFile => ({ path, content, imports, externals: [], symbols: [], lines: content.split('\n').length })

describe('cyclomatic complexity', () => {
  it('counts branches per function in TypeScript', () => {
    const src = `export function grade(score: number): string {
  if (score > 90) return 'A'
  else if (score > 80) return 'B'
  for (const x of [1]) { if (x && score) return 'C' }
  return score > 50 ? 'D' : 'F'
}
const tiny = (a: number) => {
  return a + 1
}
class Store {
  update(next: State, force?: boolean) {
    if (!force && next === this.state) return
    this.state = next ?? this.state
  }
}`
    const fns = functionMetrics('src/a.ts', 'ts', src)
    const by = Object.fromEntries(fns.map((f) => [f.name, f]))
    // if, else-if, for, if, &&, ternary → 1 + 6
    expect(by.grade.complexity).toBe(7)
    expect(by.grade.params).toBe(1)
    expect(by.tiny.complexity).toBe(1)
    expect(by.update.complexity).toBe(4) // if, &&, ??
    expect(by.update.params).toBe(2)
  })

  it('does not count branches of nested callbacks toward the parent', () => {
    const src = `function outer(items) {
  items.forEach((x) => {
    if (x) { if (x > 1) console.log(x) }
  })
  return items.length > 0 ? 1 : 0
}`
    const [outer] = functionMetrics('a.js', 'js', src)
    expect(outer.complexity).toBe(2) // only its own ternary
  })

  it('ignores keywords in strings and comments', () => {
    const src = 'function f() {\n  // if this && that\n  const s = "for while if"\n  return s\n}'
    expect(functionMetrics('a.js', 'js', src)[0].complexity).toBe(1)
  })

  it('handles curried arrow functions and Go and Python', () => {
    expect(functionMetrics('a.ts', 'ts', 'const mw = (cfg) => (set, get) => {\n  if (cfg) set(1)\n}')[0]).toMatchObject({ name: 'mw', complexity: 2 })
    const go = functionMetrics('a.go', 'go', 'func (s *Srv) Handle(w http.ResponseWriter, r *http.Request) {\n\tif r == nil || w == nil {\n\t\treturn\n\t}\n}')
    expect(go[0]).toMatchObject({ name: 'Handle', complexity: 3, params: 2 })
    const py = functionMetrics('a.py', 'py', 'class A:\n    def run(self, x, y=None):\n        """if this"""\n        if x and y:\n            for i in x:\n                pass\n        return x\n')
    expect(py[0]).toMatchObject({ name: 'run', complexity: 4, params: 2 })
  })

  it('decision points and line counts', () => {
    expect(decisionPoints('if (a || b) { } while (c) {}', 'ts')).toBe(3)
    expect(lineCounts('ts', '// comment\nconst a = 1\n\n/* block */\nconst b = "x"')).toEqual({ code: 2, comments: 2 })
    expect(lineCounts('py', '# c\n"""doc"""\nx = 1')).toEqual({ code: 1, comments: 2 })
  })
})

describe('circular dependencies', () => {
  it('finds strongly connected groups and reports the shortest loop', () => {
    const nodes = ['a', 'b', 'c', 'd', 'e'].map((id) => ({ id }))
    const links = [['a', 'b'], ['b', 'c'], ['c', 'a'], ['c', 'd'], ['d', 'e']].map(([source, target]) => ({ source, target }))
    expect(findCycles(nodes, links)).toEqual([['a', 'b', 'c']])
    expect(findCycles(nodes, links.slice(3))).toEqual([])
  })

  it('ignores TypeScript type-only imports', () => {
    const parsed = {
      'src/Dash.tsx': pf('src/Dash.tsx', "import Tour from './Tour'"),
      'src/Tour.tsx': pf('src/Tour.tsx', "import type { Nav } from './Dash'\nimport { motion } from 'framer-motion'"),
    }
    const links = [{ source: 'src/Dash.tsx', target: 'src/Tour.tsx' }, { source: 'src/Tour.tsx', target: 'src/Dash.tsx' }]
    expect(runtimeLinks(links, parsed)).toEqual([links[0]])
    expect(findCycles([{ id: 'src/Dash.tsx' }, { id: 'src/Tour.tsx' }], runtimeLinks(links, parsed))).toEqual([])
  })
})

describe('smells and markers', () => {
  const smells = (path: string, src: string) => findSmells(path, path.split('.').pop()!, src).map((s) => s.rule)

  it('JS: async forEach, async executor, empty catch, debugger, console.log', () => {
    expect(smells('src/a.ts', 'items.forEach(async (i) => { await save(i) })')).toEqual(['async-foreach'])
    expect(smells('src/a.ts', 'new Promise(async (res) => res(1))')).toEqual(['async-promise-executor'])
    expect(smells('src/a.ts', 'try { x() } catch (e) {}')).toEqual(['empty-catch'])
    expect(smells('src/a.ts', 'try { x() } catch { /* ignore: optional */ }')).toEqual([])
    expect(smells('src/a.ts', 'debugger;')).toEqual(['debugger-statement'])
    expect(smells('src/a.ts', 'console.log(user)')).toEqual(['debug-console'])
    expect(smells('scripts/build.ts', 'console.log("done")')).toEqual([])
    expect(smells('src/a.ts', 'const s = "console.log(x)"')).toEqual([])
  })

  it('Python: mutable defaults, bare except, swallowed exceptions, breakpoints', () => {
    expect(smells('pkg/a.py', 'def add(item, bucket=[]):\n    bucket.append(item)')).toEqual(['mutable-default'])
    expect(smells('pkg/a.py', 'try:\n    x()\nexcept:\n    log()')).toEqual(['bare-except'])
    expect(smells('pkg/a.py', 'try:\n    x()\nexcept Exception:\n    pass')).toEqual(['swallowed-exception'])
    expect(smells('pkg/a.py', 'breakpoint()')).toEqual(['debug-breakpoint'])
  })

  it('finds TODO / FIXME notes only in comments', () => {
    const m = findMarkers('a.ts', '// TODO: handle retries\nconst s = "TODO not a note"\n/* FIXME broken on Windows */')
    expect(m.map((x) => [x.tag, x.line, x.text])).toEqual([['TODO', 1, 'handle retries'], ['FIXME', 3, 'broken on Windows']])
  })
})

describe('duplicate code', () => {
  it('finds a copied block across files and merges overlapping windows', () => {
    const block = Array.from({ length: 10 }, (_, i) => `  const value${i} = computeSomething(input${i}, options.flag${i}) + offset`).join('\n')
    const r = findDuplicates([
      { path: 'a.ts', ext: 'ts', text: `function a() {\n${block}\n}` },
      { path: 'b.ts', ext: 'ts', text: `function b() {\n  other()\n${block}\n}` },
      { path: 'c.ts', ext: 'ts', text: 'function c() {\n  return unique()\n}' },
    ])
    expect(r.blocks).toHaveLength(1)
    expect(r.blocks[0]).toMatchObject({ a: { path: 'a.ts', start: 2, end: 11 }, b: { path: 'b.ts', start: 3, end: 12 }, lines: 10 })
    expect(r.duplicatedLines).toBe(20)
  })
})

describe('test mapping', () => {
  it('links source files to tests by name and by import', () => {
    const files = [fe('src/cart.ts'), fe('src/user/index.ts'), fe('src/pay.ts'), fe('src/orphan.ts'), fe('tests/cart.test.ts', 'tests'), fe('tests/user.spec.ts', 'tests'), fe('tests/flows.test.ts', 'tests'), fe('pkg/svc.go'), fe('pkg/svc_test.go', 'tests')]
    const parsed = { 'tests/flows.test.ts': pf('tests/flows.test.ts', '', ['src/pay.ts']) }
    const m = mapTests(files, parsed)
    expect(Object.fromEntries(m)).toEqual({ 'src/cart.ts': true, 'src/user/index.ts': true, 'src/pay.ts': true, 'src/orphan.ts': false, 'pkg/svc.go': true })
  })
})
