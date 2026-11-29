/** Small source helpers used by the JavaScript rules to look past the single matched line. */

/** The full JSX/HTML tag around an offset, skipping `>` inside {…} expressions such as arrow functions. */
export function jsxTag(text: string, at: number): string {
  const start = text.lastIndexOf('<', at)
  if (start === -1) return text.slice(at, at + 200)
  let depth = 0
  for (let i = start; i < text.length && i < start + 4000; i++) {
    const c = text[i]
    if (c === '{') depth++
    else if (c === '}') depth--
    else if (c === '>' && depth === 0) return text.slice(start, i + 1)
  }
  return text.slice(start, at + 200)
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

/** True when `name` is declared in this file as a string or template literal with no interpolation. */
export function isConstantString(text: string, name: string): boolean {
  const m = text.match(new RegExp(`(?:const|let|var)\\s+${escapeRe(name)}\\s*(?::[^=]+)?=\\s*([\`'"])`))
  if (!m) return false
  const quote = m[1]
  const from = m.index! + m[0].length
  let i = from
  while (i < text.length && text[i] !== quote) i += text[i] === '\\' ? 2 : 1
  return !(quote === '`' && text.slice(from, i).includes('${'))
}

/** For `const name = fn(...)`, the name of `fn`. */
export function assignedFrom(text: string, name: string): string | null {
  return text.match(new RegExp(`(?:const|let|var)\\s+${escapeRe(name)}\\s*(?::[^=]+)?=\\s*(?:await\\s+)?([A-Za-z_$][\\w$]*)\\s*\\(`))?.[1] ?? null
}
