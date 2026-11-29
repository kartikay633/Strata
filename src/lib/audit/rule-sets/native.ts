import { C, RS, JS, PY, GO, JVM, RB, PHP, type CodeRule } from './shared'

/** C/C++ and Rust memory-safety hazards, plus cross-language checks. */
export const NATIVE_RULES: CodeRule[] = [
  /* ===================== C / C++ ===================== */
  {
    id: 'c-gets', title: 'gets() — unbounded read', severity: 'high', cwe: 242, owasp: 'A04', exts: C,
    re: /(?<![\w.>])gets\s*\(/g, confidence: 'high',
    message: 'gets() cannot limit input length and always allows buffer overflows. It was removed from C11.',
    fix: 'Use fgets(buf, sizeof buf, stdin).',
  },
  {
    id: 'c-unsafe-string', title: 'Unbounded string function', severity: 'medium', cwe: 120, owasp: 'A04', exts: C,
    re: /(?<![\w.>])(?:strcpy|strcat|sprintf|vsprintf|wcscpy|wcscat)\s*\(/g, confidence: 'medium',
    message: 'These functions do not check the destination size and are a common cause of buffer overflows.',
    fix: 'Use bounded versions (snprintf, strlcpy/strlcat) and pass the buffer size.',
  },
  {
    id: 'c-system', title: 'system() / popen()', severity: 'medium', cwe: 78, owasp: 'A03', exts: C,
    re: /(?<![\w.>])(?:system|popen)\s*\(/g, confidence: 'low',
    message: 'system() runs a shell; any interpolated data can inject commands.',
    fix: 'Use execve/posix_spawn with an argument vector.',
  },
  {
    id: 'c-format-string', title: 'printf with a non-literal format string', severity: 'medium', cwe: 134, owasp: 'A03', exts: C,
    re: /(?<![\w.>])(?:printf|fprintf\s*\(\s*\w+\s*,|syslog\s*\(\s*\w+\s*,)\s*\(?\s*[a-zA-Z_]\w*\s*\)/g, confidence: 'medium',
    message: 'Passing a variable as the format string lets %n and %x read or write memory.',
    fix: 'Always use a literal format: printf("%s", msg).',
  },

  /* ===================== Rust ===================== */
  {
    id: 'rs-tls-disabled', title: 'TLS certificate checks disabled', severity: 'high', cwe: 295, owasp: 'A02', exts: RS,
    re: /\.danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)/g, confidence: 'high',
    message: 'The client accepts invalid certificates or hostnames, enabling interception.',
    fix: 'Remove the danger_ call and add internal CAs with add_root_certificate.',
  },
  {
    id: 'rs-unsafe-block', title: 'unsafe block', severity: 'info', cwe: 242, owasp: 'A04', exts: RS,
    re: /\bunsafe\s*\{/g, confidence: 'low',
    message: 'unsafe opts out of the borrow checker; memory bugs inside it are possible.',
    fix: 'Keep unsafe blocks minimal, document the invariants with a // SAFETY: comment, and test them (Miri).',
  },
  {
    id: 'rs-sql-format', title: 'SQL built with format!()', severity: 'high', cwe: 89, owasp: 'A03', exts: RS,
    re: /\b(?:query|query_as|execute|sql_query)\s*(?:::<[^>]*>)?\s*\(\s*&?format!\s*\(\s*"[^"]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE)/gi, confidence: 'high', inStrings: true,
    message: 'Formatting values into SQL allows injection.',
    fix: 'Use bind parameters: sqlx::query("… WHERE id = $1").bind(id).',
  },

  /* ===================== any language ===================== */
  {
    id: 'cleartext-http', title: 'Request sent over plain HTTP', severity: 'low', cwe: 319, owasp: 'A02', exts: [...JS, ...PY, ...GO, ...JVM, ...RB, ...PHP],
    re: /\b(?:fetch|axios\.\w+|axios|requests\.\w+|http\.Get|http\.Post|urlopen|got|HttpClient\.\w+|Net::HTTP\.get)\s*\(\s*["'`]http:\/\/(?!localhost|127\.|0\.0\.0\.0|\[::1\]|10\.|192\.168\.|example\.)/g, confidence: 'medium', inStrings: true,
    message: 'Data sent over http:// can be read and modified by anyone on the network path.',
    fix: 'Use https:// endpoints.',
  },
]
