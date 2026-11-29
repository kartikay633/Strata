import type { Dependency, Ecosystem } from './types'

/**
 * Reads dependency manifests and lockfiles into a flat list of (ecosystem, name, version).
 *
 * Lockfiles give the exact versions that actually get installed, including transitive packages.
 * When only a manifest exists, the lowest version a range allows is used and marked `exact: false`,
 * because that is the version a vulnerability check can say something definite about.
 */

const MAX_DEPS = 3000

/** "^1.2.3" → "1.2.3", ">=2.0,<3" → "2.0", "~> 5.1" → "5.1", "1.x" → "1.0.0". Returns null for tags and URLs. */
export function minVersion(range: string): string | null {
  const r = range.trim()
  if (!r || r === '*' || r === 'latest' || /^(git|github|https?|file|link|workspace|npm|portal|patch):/.test(r) || r.includes('/')) return null
  const first = r.split('||')[0].trim()
  const m = first.match(/(\d+)(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?([-+][\w.+-]*)?/)
  if (!m) return null
  const part = (s?: string) => (!s || /[xX*]/.test(s) ? '0' : s)
  const v = [m[1], part(m[2]), part(m[3])].join('.')
  return m[4] && !/[xX*]/.test(m[2] ?? '') ? v + m[4] : v
}

function push(out: Map<string, Dependency>, d: Dependency) {
  const key = `${d.ecosystem}:${d.name}@${d.version}`
  const prev = out.get(key)
  if (!prev) out.set(key, d)
  else if (d.direct && !prev.direct) out.set(key, { ...prev, direct: true, dev: prev.dev && d.dev })
}

/* ---------- npm ---------- */

function npmManifest(text: string) {
  try {
    const j = JSON.parse(text)
    return {
      deps: { ...(j.dependencies ?? {}), ...(j.optionalDependencies ?? {}), ...(j.peerDependencies ?? {}) } as Record<string, string>,
      dev: (j.devDependencies ?? {}) as Record<string, string>,
    }
  } catch { return null }
}

export function parsePackageLock(text: string, direct: Set<string>, source: string): Dependency[] {
  let j: any
  try { j = JSON.parse(text) } catch { return [] }
  const out: Dependency[] = []
  if (j.packages) {
    for (const [key, v] of Object.entries<any>(j.packages)) {
      if (!key || !v?.version || v.link) continue
      const name = v.name ?? key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length)
      out.push({ ecosystem: 'npm', name, version: v.version, exact: true, direct: direct.has(name) && key === `node_modules/${name}`, dev: !!v.dev, source })
    }
  } else if (j.dependencies) {
    const walk = (deps: Record<string, any>, top: boolean) => {
      for (const [name, v] of Object.entries<any>(deps)) {
        if (v?.version && !/^(file|link|git)/.test(v.version)) out.push({ ecosystem: 'npm', name, version: v.version, exact: true, direct: top && direct.has(name), dev: !!v.dev, source })
        if (v?.dependencies) walk(v.dependencies, false)
      }
    }
    walk(j.dependencies, true)
  }
  return out
}

export function parseYarnLock(text: string, direct: Set<string>, source: string): Dependency[] {
  const out: Dependency[] = []
  // classic:  "lodash@^4.17.0", lodash@^4.17.21:\n  version "4.17.21"
  // berry:    "lodash@npm:^4.17.21":\n  version: 4.17.21
  const re = /^"?((?:@[^@\s"/]+\/)?[^@\s",]+)@[^\n]*:\s*\n(?:[ \t]+[^\n]*\n)*?[ \t]+version:?\s+"?([^"\s]+)"?/gm
  for (const m of text.matchAll(re)) {
    if (m[1] === '__metadata' || /^0\.0\.0-use\.local$/.test(m[2])) continue
    out.push({ ecosystem: 'npm', name: m[1], version: m[2], exact: true, direct: direct.has(m[1]), dev: false, source })
  }
  return out
}

export function parsePnpmLock(text: string, direct: Set<string>, source: string): Dependency[] {
  const out: Dependency[] = []
  // v6: /lodash@4.17.21:   v9: lodash@4.17.21:   v5: /lodash/4.17.21:
  const re = /^\s{2}['"]?\/?((?:@[^@/\s'"]+\/)?[^@/\s'"(]+)[@/](\d[^:('"\s]*)(?:\([^)]*\))*['"]?:\s*$/gm
  const seen = new Set<string>()
  for (const m of text.matchAll(re)) {
    const k = m[1] + '@' + m[2]
    if (seen.has(k)) continue
    seen.add(k)
    out.push({ ecosystem: 'npm', name: m[1], version: m[2], exact: true, direct: direct.has(m[1]), dev: false, source })
  }
  return out
}

/* ---------- Python ---------- */

export function parseRequirements(text: string, source: string): Dependency[] {
  const out: Dependency[] = []
  for (const raw of text.split('\n')) {
    const line = raw.replace(/\s+#.*$/, '').trim()
    if (!line || line.startsWith('#') || line.startsWith('-') || /^(git\+|https?:|\.|\/)/.test(line)) continue
    const m = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(===?|>=|~=|>|<=|<|!=)?\s*([^\s;,]+)?/)
    if (!m) continue
    const [, name, op, ver] = m
    if (!ver || op === '<' || op === '<=' || op === '!=') continue
    const v = minVersion(ver)
    if (v) out.push({ ecosystem: 'PyPI', name: name.toLowerCase(), version: v, exact: op === '==' || op === '===', direct: true, dev: /dev|test|lint|doc/i.test(source), source })
  }
  return out
}

export function parsePoetryLock(text: string, source: string): Dependency[] {
  const out: Dependency[] = []
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = block.match(/^name\s*=\s*"([^"]+)"/m)?.[1]
    const version = block.match(/^version\s*=\s*"([^"]+)"/m)?.[1]
    if (name && version) out.push({ ecosystem: 'PyPI', name: name.toLowerCase(), version, exact: true, direct: false, dev: /^category\s*=\s*"dev"/m.test(block), source })
  }
  return out
}

export function parsePipfileLock(text: string, source: string): Dependency[] {
  let j: any
  try { j = JSON.parse(text) } catch { return [] }
  const out: Dependency[] = []
  for (const [section, dev] of [['default', false], ['develop', true]] as const) {
    for (const [name, v] of Object.entries<any>(j[section] ?? {})) {
      const ver = typeof v?.version === 'string' ? v.version.replace(/^==/, '') : null
      if (ver) out.push({ ecosystem: 'PyPI', name: name.toLowerCase(), version: ver, exact: true, direct: false, dev, source })
    }
  }
  return out
}

export function parsePyproject(text: string, source: string): Dependency[] {
  const out: Dependency[] = []
  // PEP 621: dependencies = ["requests>=2.31", ...]
  const arr = text.match(/^\s*dependencies\s*=\s*\[([\s\S]*?)\]/m)
  if (arr) for (const m of arr[1].matchAll(/["']([^"']+)["']/g)) out.push(...parseRequirements(m[1], source))
  // Poetry: [tool.poetry.dependencies] name = "^1.2"
  const poetry = text.match(/^\[tool\.poetry\.(?:group\.\w+\.)?dependencies\]\s*$([\s\S]*?)(?=^\[|$(?![\s\S]))/m)
  if (poetry) for (const m of poetry[1].matchAll(/^([A-Za-z0-9._-]+)\s*=\s*(?:"([^"]+)"|\{[^}]*version\s*=\s*"([^"]+)")/gm)) {
    if (m[1].toLowerCase() === 'python') continue
    const v = minVersion(m[2] ?? m[3] ?? '')
    if (v) out.push({ ecosystem: 'PyPI', name: m[1].toLowerCase(), version: v, exact: /^\d/.test(m[2] ?? m[3] ?? ''), direct: true, dev: false, source })
  }
  return out
}

/* ---------- Go, Rust, Ruby, PHP ---------- */

export function parseGoMod(text: string, source: string): Dependency[] {
  const out: Dependency[] = []
  const add = (line: string) => {
    const m = line.trim().match(/^([\w.\-/~]+)\s+(v[\w.+\-]+)(\s*\/\/\s*indirect)?/)
    if (m && !m[1].startsWith('//')) out.push({ ecosystem: 'Go', name: m[1], version: m[2], exact: true, direct: !m[3], dev: false, source })
  }
  for (const block of text.matchAll(/^require\s*\(([\s\S]*?)^\)/gm)) block[1].split('\n').forEach(add)
  for (const m of text.matchAll(/^require\s+([^\s(][^\n]*)$/gm)) add(m[1])
  return out
}

export function parseCargoLock(text: string, source: string): Dependency[] {
  const out: Dependency[] = []
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = block.match(/^name\s*=\s*"([^"]+)"/m)?.[1]
    const version = block.match(/^version\s*=\s*"([^"]+)"/m)?.[1]
    // packages without a source are the workspace's own crates
    if (name && version && /^source\s*=/m.test(block)) out.push({ ecosystem: 'crates.io', name, version, exact: true, direct: false, dev: false, source })
  }
  return out
}

export function parseCargoToml(text: string, source: string): Dependency[] {
  const out: Dependency[] = []
  for (const sec of text.matchAll(/^\[((?:dev-|build-)?dependencies)\]\s*$([\s\S]*?)(?=^\[|$(?![\s\S]))/gm)) {
    for (const m of sec[2].matchAll(/^([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]+)"|\{[^}]*version\s*=\s*"([^"]+)")/gm)) {
      const v = minVersion(m[2] ?? m[3] ?? '')
      if (v) out.push({ ecosystem: 'crates.io', name: m[1], version: v, exact: /^=/.test(m[2] ?? m[3] ?? ''), direct: true, dev: sec[1] !== 'dependencies', source })
    }
  }
  return out
}

export function parseGemfileLock(text: string, source: string): Dependency[] {
  const out: Dependency[] = []
  const specs = text.match(/^GEM\s*\n[\s\S]*?^\s{2}specs:\s*\n([\s\S]*?)(?=^\S|\n\n)/m)
  if (specs) for (const m of specs[1].matchAll(/^ {4}([A-Za-z0-9_.-]+) \(([^)]+)\)$/gm)) {
    out.push({ ecosystem: 'RubyGems', name: m[1], version: m[2].split('-')[0], exact: true, direct: false, dev: false, source })
  }
  return out
}

export function parseComposerLock(text: string, source: string): Dependency[] {
  let j: any
  try { j = JSON.parse(text) } catch { return [] }
  const out: Dependency[] = []
  for (const [key, dev] of [['packages', false], ['packages-dev', true]] as const) {
    for (const p of j[key] ?? []) if (p.name && p.version) out.push({ ecosystem: 'Packagist', name: p.name, version: String(p.version).replace(/^v/, ''), exact: true, direct: false, dev, source })
  }
  return out
}

/** Paths (relative to the repo root) worth downloading to find dependency versions. */
export const DEP_FILES = /^(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Pipfile\.lock|Cargo\.lock|Gemfile\.lock|composer\.lock|go\.mod|Cargo\.toml|pyproject\.toml|requirements[\w.-]*\.txt|requirements\/[\w.-]+\.txt)$/

export function extractDependencies(texts: Map<string, string>): Dependency[] {
  const out = new Map<string, Dependency>()
  const add = (list: Dependency[]) => list.forEach((d) => push(out, d))
  const get = (p: string) => texts.get(p)

  // npm: lockfile first, manifest ranges only for packages the lockfile does not cover
  const manifest = get('package.json') ? npmManifest(get('package.json')!) : null
  const directNpm = new Set([...Object.keys(manifest?.deps ?? {}), ...Object.keys(manifest?.dev ?? {})])
  const devNpm = new Set(Object.keys(manifest?.dev ?? {}))
  let npmLocked = false
  for (const [file, parse] of [['package-lock.json', parsePackageLock], ['npm-shrinkwrap.json', parsePackageLock], ['yarn.lock', parseYarnLock], ['pnpm-lock.yaml', parsePnpmLock]] as const) {
    const t = get(file)
    if (!t) continue
    const list = parse(t, directNpm, file).map((d) => (d.direct ? { ...d, dev: devNpm.has(d.name) } : d))
    if (list.length) { add(list); npmLocked = true; break }
  }
  if (manifest && !npmLocked) {
    for (const [name, range] of Object.entries({ ...manifest.deps, ...manifest.dev })) {
      const v = typeof range === 'string' ? minVersion(range) : null
      if (v) push(out, { ecosystem: 'npm', name, version: v, exact: /^\d/.test(range), direct: true, dev: devNpm.has(name), source: 'package.json' })
    }
  }

  // Python
  const pyLock = get('poetry.lock') ? parsePoetryLock(get('poetry.lock')!, 'poetry.lock') : get('Pipfile.lock') ? parsePipfileLock(get('Pipfile.lock')!, 'Pipfile.lock') : []
  if (pyLock.length) add(pyLock)
  else {
    for (const [p, t] of texts) if (/^requirements[\w.-]*\.txt$|^requirements\/[\w.-]+\.txt$/.test(p)) add(parseRequirements(t, p))
    if (get('pyproject.toml')) add(parsePyproject(get('pyproject.toml')!, 'pyproject.toml'))
  }

  if (get('go.mod')) add(parseGoMod(get('go.mod')!, 'go.mod'))
  if (get('Cargo.lock')) add(parseCargoLock(get('Cargo.lock')!, 'Cargo.lock'))
  else if (get('Cargo.toml')) add(parseCargoToml(get('Cargo.toml')!, 'Cargo.toml'))
  if (get('Gemfile.lock')) add(parseGemfileLock(get('Gemfile.lock')!, 'Gemfile.lock'))
  if (get('composer.lock')) add(parseComposerLock(get('composer.lock')!, 'composer.lock'))

  return [...out.values()]
    .sort((a, b) => Number(b.direct) - Number(a.direct) || a.ecosystem.localeCompare(b.ecosystem) || a.name.localeCompare(b.name))
    .slice(0, MAX_DEPS)
}

export const ECOSYSTEM_LABEL: Record<Ecosystem, string> = { npm: 'npm', PyPI: 'PyPI', Go: 'Go', 'crates.io': 'crates.io', RubyGems: 'RubyGems', Packagist: 'Packagist' }
