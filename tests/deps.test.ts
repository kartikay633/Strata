import { describe, expect, it } from 'vitest'
import {
  extractDependencies, minVersion, parseCargoLock, parseGemfileLock, parseGoMod, parsePackageLock, parsePnpmLock, parsePoetryLock,
  parsePyproject, parseRequirements, parseYarnLock,
} from '../src/lib/audit/deps'
import { checkVulnerabilities, compareVersions, cvss3Score, severityFromScore, toVulnerability, vulnFindings } from '../src/lib/audit/osv'
import type { Dependency } from '../src/lib/audit/types'

describe('version ranges', () => {
  it('takes the lowest version a range allows', () => {
    expect(minVersion('^1.2.3')).toBe('1.2.3')
    expect(minVersion('~4.17')).toBe('4.17.0')
    expect(minVersion('>=2.0,<3')).toBe('2.0.0')
    expect(minVersion('1.x')).toBe('1.0.0')
    expect(minVersion('^2.0.0-beta.1')).toBe('2.0.0-beta.1')
    expect(minVersion('1.0 || 2.0')).toBe('1.0.0')
    for (const r of ['*', 'latest', 'github:a/b', 'file:../x', 'workspace:*', '']) expect(minVersion(r)).toBeNull()
  })
  it('compares versions', () => {
    expect(compareVersions('1.10.0', '1.9.9')).toBeGreaterThan(0)
    expect(compareVersions('v2.0.0', '2.0.0')).toBe(0)
    expect(compareVersions('2.0.0-rc.1', '2.0.0')).toBeLessThan(0)
  })
})

describe('lockfile and manifest parsers', () => {
  it('package-lock v3, including nested and dev packages', () => {
    const lock = JSON.stringify({ lockfileVersion: 3, packages: {
      '': { name: 'app' },
      'node_modules/react': { version: '18.3.1' },
      'node_modules/vitest': { version: '2.1.8', dev: true },
      'node_modules/a/node_modules/react': { version: '17.0.2' },
      'node_modules/local': { link: true },
    } })
    const d = parsePackageLock(lock, new Set(['react', 'vitest']), 'package-lock.json')
    expect(d.map((x) => [x.name, x.version, x.direct, x.dev])).toEqual([['react', '18.3.1', true, false], ['vitest', '2.1.8', true, true], ['react', '17.0.2', false, false]])
  })
  it('yarn classic and berry', () => {
    const classic = '"lodash@^4.17.0", lodash@^4.17.21:\n  version "4.17.21"\n  resolved "x"\n\n"@babel/core@^7.0.0":\n  version "7.24.0"\n'
    expect(parseYarnLock(classic, new Set(['lodash']), 'yarn.lock').map((x) => `${x.name}@${x.version}`)).toEqual(['lodash@4.17.21', '@babel/core@7.24.0'])
    const berry = '__metadata:\n  version: 6\n\n"lodash@npm:^4.17.21":\n  version: 4.17.21\n  resolution: "lodash@npm:4.17.21"\n'
    expect(parseYarnLock(berry, new Set(), 'yarn.lock').map((x) => `${x.name}@${x.version}`)).toEqual(['lodash@4.17.21'])
  })
  it('pnpm v6 and v9', () => {
    expect(parsePnpmLock('packages:\n  /lodash@4.17.21:\n    resolution: {}\n  /@types/node@20.1.0:\n    x: 1\n', new Set(), 'p').map((x) => `${x.name}@${x.version}`)).toEqual(['lodash@4.17.21', '@types/node@20.1.0'])
    expect(parsePnpmLock("packages:\n  'react@18.3.1':\n    resolution: {}\n  react-dom@18.3.1(react@18.3.1):\n    x: 1\n", new Set(), 'p').map((x) => `${x.name}@${x.version}`)).toEqual(['react@18.3.1', 'react-dom@18.3.1'])
  })
  it('Python requirements, poetry.lock and pyproject', () => {
    const r = parseRequirements('flask==2.0.1\nrequests>=2.31  # http\n-r base.txt\nDjango[argon2]~=4.2\nsix\nfoo<2\ngit+https://x/y.git', 'requirements.txt')
    expect(r.map((x) => [x.name, x.version, x.exact])).toEqual([['flask', '2.0.1', true], ['requests', '2.31.0', false], ['django', '4.2.0', false]])
    expect(parsePoetryLock('[[package]]\nname = "Jinja2"\nversion = "3.1.2"\n\n[[package]]\nname = "pytest"\nversion = "7.0.0"\ncategory = "dev"\n', 'poetry.lock').map((x) => [x.name, x.version, x.dev])).toEqual([['jinja2', '3.1.2', false], ['pytest', '7.0.0', true]])
    const py = parsePyproject('[project]\ndependencies = [\n  "httpx>=0.27",\n  "pydantic==2.7.0",\n]\n[tool.poetry.dependencies]\npython = "^3.11"\nrich = "^13.0"\n', 'pyproject.toml')
    expect(py.map((x) => `${x.name}@${x.version}`)).toEqual(['httpx@0.27.0', 'pydantic@2.7.0', 'rich@13.0.0'])
  })
  it('go.mod, Cargo.lock and Gemfile.lock', () => {
    const go = parseGoMod('module x\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n\tgolang.org/x/net v0.17.0 // indirect\n)\nrequire github.com/a/b v0.1.0\n', 'go.mod')
    expect(go.map((x) => [x.name, x.version, x.direct])).toEqual([['github.com/gin-gonic/gin', 'v1.9.1', true], ['golang.org/x/net', 'v0.17.0', false], ['github.com/a/b', 'v0.1.0', true]])
    expect(parseCargoLock('[[package]]\nname = "app"\nversion = "0.1.0"\n\n[[package]]\nname = "serde"\nversion = "1.0.200"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n', 'Cargo.lock').map((x) => x.name)).toEqual(['serde'])
    expect(parseGemfileLock('GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.1.3)\n      actionpack (= 7.1.3)\n    nokogiri (1.16.0-x86_64-linux)\n\nPLATFORMS\n', 'Gemfile.lock').map((x) => `${x.name}@${x.version}`)).toEqual(['rails@7.1.3', 'nokogiri@1.16.0'])
  })
  it('prefers lockfiles over manifest ranges', () => {
    const texts = new Map([
      ['package.json', JSON.stringify({ dependencies: { react: '^18.0.0' }, devDependencies: { vitest: '^2.0.0' } })],
      ['package-lock.json', JSON.stringify({ packages: { 'node_modules/react': { version: '18.3.1' }, 'node_modules/vitest': { version: '2.1.8', dev: true } } })],
    ])
    expect(extractDependencies(texts).map((d) => `${d.name}@${d.version}:${d.exact}:${d.dev}`)).toEqual(['react@18.3.1:true:false', 'vitest@2.1.8:true:true'])
    texts.delete('package-lock.json')
    expect(extractDependencies(texts).map((d) => `${d.name}@${d.version}:${d.exact}`)).toEqual(['react@18.0.0:false', 'vitest@2.0.0:false'])
  })
})

describe('CVSS v3', () => {
  it('matches published base scores', () => {
    expect(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBe(9.8) // e.g. log4shell-class
    expect(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H')).toBe(10)
    expect(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N')).toBe(6.1) // typical reflected XSS
    expect(cvss3Score('CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N')).toBe(5.5)
    expect(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N')).toBe(0)
    expect(cvss3Score('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toBeNull()
  })
  it('maps scores to severities', () => {
    expect([9.8, 7.5, 5.3, 2.1, 0].map(severityFromScore)).toEqual(['critical', 'high', 'medium', 'low', 'info'])
  })
})

describe('OSV client', () => {
  const dep: Dependency = { ecosystem: 'npm', name: 'lodash', version: '4.17.15', exact: true, direct: true, dev: false, source: 'package-lock.json' }

  it('parses an advisory: CVSS, fixed version, GitHub link', () => {
    const v = toVulnerability({
      id: 'GHSA-35jh-r3h4-6jhm', aliases: ['CVE-2021-23337'], summary: 'Command Injection in lodash',
      severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H' }],
      affected: [{ package: { name: 'lodash', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }] }],
    }, dep)
    expect(v).toMatchObject({ severity: 'high', cvss: 7.2, fixed: '4.17.21', url: 'https://github.com/advisories/GHSA-35jh-r3h4-6jhm' })
  })

  it('batches the query, fetches details and builds findings', async () => {
    const calls: string[] = []
    const fake = (async (url: string, init?: RequestInit) => {
      calls.push(url)
      if (url.endsWith('/querybatch')) {
        const body = JSON.parse(String(init!.body))
        expect(body.queries[0]).toEqual({ package: { name: 'lodash', ecosystem: 'npm' }, version: '4.17.15' })
        return new Response(JSON.stringify({ results: [{ vulns: [{ id: 'GHSA-1' }] }, {}] }))
      }
      return new Response(JSON.stringify({ id: 'GHSA-1', summary: 'Prototype pollution', database_specific: { severity: 'CRITICAL' }, affected: [{ package: { name: 'lodash' }, ranges: [{ type: 'SEMVER', events: [{ fixed: '4.17.19' }] }] }] }))
    }) as typeof fetch
    const other: Dependency = { ...dep, name: 'react', version: '18.3.1' }
    const res = await checkVulnerabilities([dep, other], { fetch: fake })
    expect(calls).toEqual(['https://api.osv.dev/v1/querybatch', 'https://api.osv.dev/v1/vulns/GHSA-1'])
    expect(res).toHaveLength(1)
    expect(res[0].vulns[0]).toMatchObject({ id: 'GHSA-1', severity: 'critical', fixed: '4.17.19' })
    const f = vulnFindings(res, new Map())
    expect(f[0]).toMatchObject({ rule: 'vulnerable-dependency', severity: 'critical', owasp: 'A06' })
    expect(f[0].fix).toContain('4.17.19')
    // dev-only dependencies are graded one step lower
    expect(vulnFindings([{ ...res[0], dep: { ...dep, dev: true } }], new Map())[0].severity).toBe('high')
  })
})
