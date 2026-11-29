import type { Severity } from '../types'

/**
 * Shared types and helpers for the security rule sets. Each rule is a regular expression run over a file's source.
 *
 * To keep false positives down:
 *  - a match only counts when it starts in real code, not inside a comment or a string literal
 *    (the scanner checks the match offset against a masked copy of the file);
 *  - `requires` limits a rule to files that use the relevant API at all (e.g. `child_process`);
 *  - `refine` can drop or re-grade a match after looking at the line around it.
 */

export interface RuleContext {
  /** the full line containing the match */
  line: string
  match: RegExpMatchArray
  /** the whole file */
  text: string
  path: string
}

export interface CodeRule {
  id: string
  title: string
  severity: Severity
  cwe: number
  owasp: string
  exts: string[]
  re: RegExp
  requires?: RegExp
  /** return false to drop the match, a severity to re-grade it, or undefined to keep it */
  refine?: (c: RuleContext) => Severity | false | void
  /** allow matches that start inside a string (for rules about string contents) */
  inStrings?: boolean
  confidence: 'high' | 'medium' | 'low'
  message: string
  fix: string
}

export const JS = ['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs', 'mts', 'cts', 'vue', 'svelte', 'astro']
export const PY = ['py']
export const GO = ['go']
export const JVM = ['java', 'kt', 'scala']
export const PHP = ['php']
export const RB = ['rb']
export const C = ['c', 'cc', 'cpp', 'h', 'hpp']
export const RS = ['rs']
export const CS = ['cs']

export const SECRETISH = /token|secret|passw|pwd|salt|nonce|otp|api[_-]?key|session|csrf|reset|verification|invite|auth/i
export const USER_INPUT = /req\.(?:query|params|body|headers|cookies)|request\.(?:args|form|values|json|GET|POST|data|query_params)|\$_(?:GET|POST|REQUEST|COOKIE)|params\[|r\.URL\.Query|r\.FormValue|ctx\.(?:query|params|request\.body)|event\.(?:body|queryStringParameters)/
