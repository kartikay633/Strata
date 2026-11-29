import type { Finding, Severity } from './types'

/**
 * Hardcoded-secret detection.
 *
 * Two passes: provider-specific token formats (high precision, e.g. `ghp_…`, `AKIA…`, PEM private keys),
 * then a generic `password = "…"` style pass that only fires when the value has enough Shannon entropy
 * and does not look like a placeholder. Every value is redacted before it leaves this module, so reports
 * never repeat the secret they found.
 */

interface SecretRule {
  id: string
  title: string
  severity: Severity
  re: RegExp
  /** capture group holding the secret value (defaults to the whole match) */
  group?: number
  /** extra check on the value */
  check?: (value: string, line: string) => boolean
  /** a word that must appear somewhere in the file, to cut false positives for loose formats */
  context?: RegExp
}

export const SECRET_RULES: SecretRule[] = [
  { id: 'secret-private-key', title: 'Private key committed', severity: 'critical', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g },
  { id: 'secret-aws-access-key', title: 'AWS access key ID', severity: 'critical', re: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g, group: 1, check: (v) => !/EXAMPLE$/.test(v) },
  { id: 'secret-aws-secret', title: 'AWS secret access key', severity: 'critical', re: /aws_?secret_?access_?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi, group: 1, check: (v) => !/EXAMPLE/i.test(v) },
  { id: 'secret-github-token', title: 'GitHub token', severity: 'critical', re: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/g, group: 1 },
  { id: 'secret-gitlab-token', title: 'GitLab personal access token', severity: 'critical', re: /\b(glpat-[A-Za-z0-9_-]{20,})\b/g, group: 1 },
  { id: 'secret-slack-token', title: 'Slack token', severity: 'high', re: /\b(xox[baprs]-[A-Za-z0-9-]{10,})\b/g, group: 1 },
  { id: 'secret-slack-webhook', title: 'Slack webhook URL', severity: 'high', re: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{20,})/g, group: 1 },
  { id: 'secret-discord-webhook', title: 'Discord webhook URL', severity: 'high', re: /(https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[\w-]{30,})/g, group: 1 },
  { id: 'secret-stripe-live', title: 'Stripe live secret key', severity: 'critical', re: /\b((?:sk|rk)_live_[0-9a-zA-Z]{20,})\b/g, group: 1 },
  { id: 'secret-stripe-test', title: 'Stripe test secret key', severity: 'low', re: /\b(sk_test_[0-9a-zA-Z]{20,})\b/g, group: 1 },
  { id: 'secret-google-api-key', title: 'Google API key', severity: 'medium', re: /\b(AIza[0-9A-Za-z_-]{35})\b/g, group: 1 },
  { id: 'secret-google-oauth', title: 'Google OAuth client secret', severity: 'high', re: /\b(GOCSPX-[A-Za-z0-9_-]{28})\b/g, group: 1 },
  { id: 'secret-anthropic-key', title: 'Anthropic API key', severity: 'critical', re: /\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,})/g, group: 1 },
  { id: 'secret-openai-key', title: 'OpenAI API key', severity: 'critical', re: /\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{48,})/g, group: 1 },
  { id: 'secret-sendgrid', title: 'SendGrid API key', severity: 'critical', re: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/g, group: 1 },
  { id: 'secret-twilio', title: 'Twilio API key', severity: 'high', re: /\b(SK[0-9a-fA-F]{32})\b/g, group: 1, context: /twilio/i },
  { id: 'secret-mailgun', title: 'Mailgun API key', severity: 'high', re: /\b(key-[0-9a-zA-Z]{32})\b/g, group: 1, context: /mailgun/i },
  { id: 'secret-npm-token', title: 'npm access token', severity: 'critical', re: /\b(npm_[A-Za-z0-9]{36})\b/g, group: 1 },
  { id: 'secret-npmrc-auth', title: 'Registry auth token in .npmrc', severity: 'critical', re: /_authToken\s*=\s*([^\s$][^\s]{10,})/g, group: 1, check: (v) => !v.startsWith('${') },
  { id: 'secret-pypi-token', title: 'PyPI upload token', severity: 'critical', re: /\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})/g, group: 1 },
  { id: 'secret-telegram-bot', title: 'Telegram bot token', severity: 'high', re: /\b(\d{8,10}:AA[0-9A-Za-z_-]{33})\b/g, group: 1 },
  { id: 'secret-jwt', title: 'JSON Web Token', severity: 'medium', re: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g, group: 1 },
  {
    id: 'secret-db-url', title: 'Database URL with password', severity: 'high',
    re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql):\/\/[^\s:/@"'`]+:([^\s@/"'`]+)@([^\s/"'`:]+)/g, group: 1,
    check: (v, line) => !isPlaceholder(v) && !/\$\{|\{\{|%\(|<[^>]+>/.test(v) && !/@(localhost|127\.0\.0\.1|0\.0\.0\.0|db|postgres|mysql|mongo|redis|host)\b/.test(line),
  },
]

/** Generic `name = "value"` assignments for names that suggest a credential. */
const GENERIC = /\b([\w.-]*(?:secret|passwd|password|pwd|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|bearer)[\w.-]*)["']?\s*(?::=|=>|[:=])\s*["'`]([^"'`\s]{8,200})["'`]/gi

const PLACEHOLDER = /example|sample|your|xxx|changeme|change[_-]?me|placeholder|dummy|fake|redacted|replace|insert|todo|<|>|\$\{|\{\{|%s|process\.env|os\.environ|getenv|\*\*\*|\.\.\.|test|mock|demo|lorem|default/i

export function isPlaceholder(v: string) {
  if (PLACEHOLDER.test(v)) return true
  if (/^(.)\1+$/.test(v)) return true // aaaaaaaa
  if (/^[a-z_.-]+$/.test(v)) return true // looks like an identifier or a field name, not a secret
  if (/^[A-Z_]+$/.test(v)) return true // an env var name
  if (/^(true|false|null|none|undefined|password|secret|string)$/i.test(v)) return true
  if (/^\w+\.\w+(\.\w+)*$/.test(v) && !/\d/.test(v)) return true // dotted identifiers like config.auth.secret
  if (/^https?:\/\//.test(v)) return true
  return false
}

/** Shannon entropy in bits per character. Random API keys sit around 4–6, English words around 2.5–3.5. */
export function entropy(s: string) {
  if (!s) return 0
  const freq = new Map<string, number>()
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1)
  let h = 0
  for (const n of freq.values()) { const p = n / s.length; h -= p * Math.log2(p) }
  return h
}

/** `ghp_abcd…(40 chars)` — enough to recognise the secret, never enough to use it. */
export function redact(value: string) {
  if (value.length <= 8) return '•'.repeat(value.length)
  return `${value.slice(0, 4)}…(${value.length} chars)`
}

function lineAt(text: string, idx: number) {
  let line = 1
  for (let i = 0; i < idx; i++) if (text.charCodeAt(i) === 10) line++
  return line
}

function lineText(text: string, idx: number) {
  const s = text.lastIndexOf('\n', idx - 1) + 1
  const e = text.indexOf('\n', idx)
  return text.slice(s, e === -1 ? undefined : e)
}

function clip(s: string, max = 180) {
  const t = s.trim()
  return t.length > max ? t.slice(0, max) + '…' : t
}

export function scanSecrets(path: string, text: string, inTest: boolean): Finding[] {
  const out: Finding[] = []
  const seen = new Set<string>()
  // minified bundles and lockfiles produce noise; they are skipped by the caller, but guard huge lines anyway
  if (text.length > 2_000_000) return out
  for (const rule of SECRET_RULES) {
    if (rule.context && !rule.context.test(text)) continue
    rule.re.lastIndex = 0
    for (const m of text.matchAll(rule.re)) {
      const value = m[rule.group ?? 0] ?? m[0]
      const raw = lineText(text, m.index!)
      if (rule.check && !rule.check(value, raw)) continue
      const line = lineAt(text, m.index!)
      const key = `${line}:${value}`
      if (seen.has(key)) continue
      seen.add(key)
      out.push(makeFinding(rule.id, rule.title, rule.severity, path, line, raw, value, inTest))
    }
  }
  // generic credential assignments
  GENERIC.lastIndex = 0
  for (const m of text.matchAll(GENERIC)) {
    const [, name, value] = m
    if (isPlaceholder(value) || entropy(value) < 3.2) continue
    if (/^(type|kind|label|field|name|input|key)$/i.test(name)) continue
    if (/(_?(url|uri|path|file|dir|name|field|label|header|type|env|var|length|min|max|policy|reset|confirm|hint|placeholder|regex|pattern))$/i.test(name)) continue
    const line = lineAt(text, m.index!)
    const key = `${line}:${value}`
    if (seen.has(key) || [...seen].some((k) => k.startsWith(line + ':'))) continue
    seen.add(key)
    out.push(makeFinding('secret-generic', `Hardcoded credential in \`${name}\``, 'high', path, line, lineText(text, m.index!), value, inTest, 'medium'))
  }
  return out
}

function makeFinding(rule: string, title: string, severity: Severity, path: string, line: number, raw: string, value: string, inTest: boolean, confidence: Finding['confidence'] = 'high'): Finding {
  const snippet = clip(raw.split(value).join(redact(value)))
  return {
    rule, title, kind: 'secret', path, line, snippet, confidence, inTest,
    severity: inTest ? (severity === 'critical' ? 'medium' : 'low') : severity,
    cwe: 798, owasp: 'A07',
    message: inTest
      ? 'A credential-shaped value sits in a test, fixture or example file. It is probably fake, but scanners and attackers cannot tell the difference, and real keys often leak this way.'
      : 'A credential is committed to the repository. Anyone who can read the repo, its forks or its git history can use it, and deleting the line does not remove it from history.',
    fix: 'Revoke and rotate the credential first, then load it from an environment variable or a secret manager (GitHub Actions secrets, Vault, AWS Secrets Manager). Purge it from history with git filter-repo and add a pre-commit secret scanner such as gitleaks.',
  }
}
