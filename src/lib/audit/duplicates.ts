import { maskC, maskPy } from '../parse'
import type { DuplicateBlock } from './types'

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
