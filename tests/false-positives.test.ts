/**
 * Regression tests for false positives found by auditing real projects (a Rust/Tauri app, a TypeScript
 * monorepo and a JS + Python ML app). Each case reproduces the pattern that was wrongly flagged.
 */
import { describe, expect, it } from 'vitest'
import { findCycles, findSmells, mapTests, onlyLocalPyImport, runtimeLinks } from '../src/lib/audit/health'
import { toVulnerability, vulnFindings } from '../src/lib/audit/osv'
import { scanCode, scanCompose, scanPackageJson, scanSecurity } from '../src/lib/audit/security'
import type { Dependency } from '../src/lib/audit/types'
import type { FileEntry, ParsedFile } from '../src/lib/types'

const fe = (path: string, layer: FileEntry['layer'] = 'logic'): FileEntry => ({ path, name: path.split('/').pop()!, dir: path.split('/').slice(0, -1).join('/'), ext: path.split('.').pop()!, size: 10, lang: 'X', layer })
const pf = (path: string, content: string, imports: string[] = []): ParsedFile => ({ path, content, imports, externals: [], symbols: [], lines: content.split('\n').length })
const rules = (fs: { rule: string }[]) => fs.map((f) => f.rule)

describe('Rust', () => {
  const lib = 'pub fn parse(b: &[u8]) -> Frame { decode(b) }\n\n#[cfg(test)]\nmod tests {\n  use super::*;\n  #[test]\n  fn roundtrip() {\n' + '    let f = parse(&[]).unwrap();\n'.repeat(8) + '  }\n}\n'

  it('counts inline #[cfg(test)] modules as tests', () => {
    const m = mapTests([fe('core/src/frame.rs'), fe('core/src/other.rs')], { 'core/src/frame.rs': pf('core/src/frame.rs', lib), 'core/src/other.rs': pf('core/src/other.rs', 'pub fn x() {}') })
    expect(m.get('core/src/frame.rs')).toBe(true)
    expect(m.get('core/src/other.rs')).toBe(false)
  })

  it('ignores .unwrap() inside the test module', () => {
    expect(rules(findSmells('core/src/frame.rs', 'rs', lib))).not.toContain('rust-unwrap')
    const prod = 'fn main() {\n' + '  let x = read().unwrap();\n'.repeat(6) + '}\n'
    expect(rules(findSmells('cli/src/main.rs', 'rs', prod))).toContain('rust-unwrap')
  })

  it('does not report module cycles inside a crate', () => {
    const links = [{ source: 'core/src/identity.rs', target: 'core/src/secure.rs' }, { source: 'core/src/secure.rs', target: 'core/src/identity.rs' }]
    expect(findCycles([{ id: 'core/src/identity.rs' }, { id: 'core/src/secure.rs' }], runtimeLinks(links, {}))).toEqual([])
  })
})

describe('Python cycles', () => {
  it('treats a function-local import as an intentional cycle break', () => {
    expect(onlyLocalPyImport('import os\n\ndef run():\n    from ml.news_features import load\n    return load()\n', 'news_features')).toBe(true)
    expect(onlyLocalPyImport('from ml.news_features import load\n', 'news_features')).toBe(false)
    const parsed = {
      'ml/pulse.py': pf('ml/pulse.py', 'def ablation():\n    from ml.news_features import load\n'),
      'ml/news_features.py': pf('ml/news_features.py', 'from ml.pulse import score\n'),
    }
    const links = [{ source: 'ml/pulse.py', target: 'ml/news_features.py' }, { source: 'ml/news_features.py', target: 'ml/pulse.py' }]
    expect(findCycles(Object.keys(parsed).map((id) => ({ id })), runtimeLinks(links, parsed))).toEqual([])
  })
})

describe('JavaScript rules', () => {
  it('dangerouslySetInnerHTML with a constant script string is not reported', () => {
    const src = "const themeScript = `(function(){var t=localStorage.getItem('theme')})()`\nexport default () => <script dangerouslySetInnerHTML={{ __html: themeScript }} />"
    expect(scanCode('app/layout.tsx', 'tsx', src)).toEqual([])
    const dyn = 'export default ({ html }) => <div dangerouslySetInnerHTML={{ __html: html }} />'
    expect(rules(scanCode('app/page.tsx', 'tsx', dyn))).toEqual(['react-dangerous-html'])
  })

  it('target="_blank" with rel on another line of the same tag is fine', () => {
    const src = '<a\n  href={url}\n  target="_blank"\n  rel="noopener noreferrer"\n  onMouseEnter={(e) => { e.currentTarget.style.color = "red" }}\n>x</a>'
    expect(scanCode('src/Card.jsx', 'jsx', src)).toEqual([])
  })

  it('SHA-1 used to build an id is informational', () => {
    expect(scanCode('server/wire.js', 'js', "const id = (s) => createHash('sha1').update(s).digest('hex')")[0].severity).toBe('info')
  })

  it('console.log in a Node server is logging, not a leftover', () => {
    expect(findSmells('apps/sync/src/index.ts', 'ts', "import { createServer } from 'node:http'\nconsole.log('listening')")).toEqual([])
    expect(rules(findSmells('src/ui/Button.tsx', 'tsx', 'console.log(props)'))).toEqual(['debug-console'])
  })
})

describe('escaping renderers', () => {
  it('downgrades HTML that comes from a module that escapes its output', () => {
    const texts = new Map([
      ['app/s/page.tsx', "import { fragmentHtml } from '@x/shared'\nconst html = fragmentHtml(doc)\nexport default () => <div dangerouslySetInnerHTML={{ __html: html }} />"],
      ['packages/shared/src/html.ts', "export const escapeHtml = (s) => s.replace(/</g, '&lt;')\nexport function fragmentHtml(f) { return escapeHtml(f.text) }"],
    ])
    const r = scanSecurity({ files: [fe('app/s/page.tsx'), fe('packages/shared/src/html.ts')], texts, allPaths: [...texts.keys(), 'SECURITY.md'], stack: [] })
    expect(r.findings.find((f) => f.rule === 'react-dangerous-html')!.severity).toBe('info')
  })
})

describe('Python rules', () => {
  it('loading your own model file is low severity, loading downloaded bytes is critical', () => {
    expect(scanCode('ml/v5.py', 'py', 'fin = joblib.load(MODELS / "final.joblib")')[0].severity).toBe('low')
    expect(scanCode('api/load.py', 'py', 'model = pickle.loads(requests.get(url).content)')[0].severity).toBe('critical')
  })
})

describe('config and supply chain', () => {
  it('"*" for workspace packages in a monorepo is not an unbounded dependency', () => {
    const pkg = JSON.stringify({ dependencies: { '@acme/shared': '*', lodash: '*' } })
    expect(scanPackageJson('apps/web/package.json', pkg, new Set(['@acme/shared'])).map((f) => f.title)).toEqual(['Dependency lodash accepts any version ("*")'])
  })

  it('local-development compose passwords are not reported', () => {
    expect(scanCompose('docker-compose.yml', 'environment:\n  POSTGRES_USER: shop\n  POSTGRES_PASSWORD: shop\n  POSTGRES_DB: shop')).toEqual([])
    expect(scanCompose('docker-compose.yml', 'environment:\n  POSTGRES_PASSWORD: marketpulse_dev')).toEqual([])
    expect(scanCompose('docker-compose.yml', 'environment:\n  POSTGRES_PASSWORD: Xk29fLq81z')[0]).toMatchObject({ rule: 'compose-hardcoded-secret', severity: 'low' })
  })

  it('RustSec "unmaintained" notices are not reported as vulnerabilities', () => {
    const dep: Dependency = { ecosystem: 'crates.io', name: 'proc-macro-error', version: '1.0.4', exact: true, direct: false, dev: false, source: 'Cargo.lock' }
    const v = toVulnerability({ id: 'RUSTSEC-2024-0370', summary: 'proc-macro-error is unmaintained', database_specific: { informational: 'unmaintained' } }, dep)
    expect(v).toMatchObject({ notice: 'unmaintained', severity: 'low' })
    const [f] = vulnFindings([{ dep, vulns: [v] }], new Map())
    expect(f).toMatchObject({ rule: 'unmaintained-dependency', severity: 'info', title: 'proc-macro-error is no longer maintained' })
  })
})
