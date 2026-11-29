import type { GraphLink, ParsedFile } from '../types'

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
  const stem = (p: string) => { const s = p.split('/').pop()!.replace(/\.[^.]+$/, ''); return s === 'index' || s === '__init__' ? p.split('/').slice(-2, -1)[0] : s }
  return links.filter((l) =>
    // load-order cycles only bite in module systems that execute imports eagerly; in Rust, Go, Java or
    // Kotlin, modules in one crate/package referring to each other is normal and compiles fine
    CYCLE_LANGS.test(l.source) && CYCLE_LANGS.test(l.target)
    && !typeOnly.get(l.source)?.has(stem(l.target))
    && !(l.source.endsWith('.py') && onlyLocalPyImport(parsed[l.source]?.content ?? '', stem(l.target))))
}

const CYCLE_LANGS = /\.(ts|tsx|js|jsx|mjs|cjs|mts|cts|vue|svelte|py)$/

/**
 * Python: an import placed inside a function runs only when the function is called, which is the usual way
 * to break a circular import on purpose. True when every import of `mod` in `src` is indented.
 */
export function onlyLocalPyImport(src: string, mod: string): boolean {
  const re = new RegExp(`^([ \\t]*)(?:from\\s+[\\w.]*\\b${mod}\\b[\\w.]*\\s+import|import\\s+[\\w.]*\\b${mod}\\b)`, 'gm')
  const hits = [...src.matchAll(re)]
  return hits.length > 0 && hits.every((m) => m[1].length > 0)
}
