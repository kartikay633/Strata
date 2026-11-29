/** Shared types for Strata's audit engines: security scanning, dependency vulnerabilities and code health. */

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

export const SEVERITY_META: Record<Severity, { label: string; color: string; weight: number; sarif: 'error' | 'warning' | 'note' }> = {
  critical: { label: 'Critical', color: '#f26b6b', weight: 30, sarif: 'error' },
  high: { label: 'High', color: '#f59a4a', weight: 12, sarif: 'error' },
  medium: { label: 'Medium', color: '#e3b341', weight: 5, sarif: 'warning' },
  low: { label: 'Low', color: '#6aa7ff', weight: 1.5, sarif: 'note' },
  info: { label: 'Info', color: '#8b98b4', weight: 0, sarif: 'note' },
}

/** OWASP Top 10 (2021) categories, used to group findings the way security reviewers expect. */
export const OWASP: Record<string, string> = {
  A01: 'Broken Access Control',
  A02: 'Cryptographic Failures',
  A03: 'Injection',
  A04: 'Insecure Design',
  A05: 'Security Misconfiguration',
  A06: 'Vulnerable and Outdated Components',
  A07: 'Identification and Authentication Failures',
  A08: 'Software and Data Integrity Failures',
  A09: 'Security Logging and Monitoring Failures',
  A10: 'Server-Side Request Forgery',
}

export type FindingKind = 'code' | 'secret' | 'config' | 'supply-chain'

export interface Finding {
  /** stable rule id, e.g. `js-eval` */
  rule: string
  title: string
  severity: Severity
  kind: FindingKind
  /** CWE number without the prefix */
  cwe?: number
  /** OWASP 2021 key, e.g. `A03` */
  owasp?: string
  path: string
  line: number
  /** the offending line, with any secret value redacted */
  snippet: string
  /** why it matters */
  message: string
  /** how to fix it */
  fix: string
  /** how sure the rule is: pattern-only rules are `medium`, rules with data-flow hints are `high` */
  confidence: 'high' | 'medium' | 'low'
  /** set when the finding is in a test, fixture or example file and was downgraded */
  inTest?: boolean
}

export interface SecurityReport {
  findings: Finding[]
  counts: Record<Severity, number>
  /** 0–100, higher is safer */
  score: number
  grade: Grade
  filesScanned: number
  /** findings hidden by `strata-ignore` comments or `.strataignore` */
  suppressed?: number
  rulesRun: number
  /** per-OWASP-category totals */
  byOwasp: { key: string; label: string; count: number }[]
}

export type Grade = 'A' | 'B' | 'C' | 'D' | 'F'

export function gradeOf(score: number): Grade {
  return score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F'
}

export const GRADE_COLOR: Record<Grade, string> = { A: '#4cc38a', B: '#9ccc4a', C: '#e3b341', D: '#f59a4a', F: '#f26b6b' }

/* ---------- dependencies ---------- */

export type Ecosystem = 'npm' | 'PyPI' | 'Go' | 'crates.io' | 'RubyGems' | 'Packagist'

export interface Dependency {
  ecosystem: Ecosystem
  name: string
  version: string
  /** true when the version comes from a lockfile or an exact pin, false when it is the minimum of a range */
  exact: boolean
  direct: boolean
  dev: boolean
  source: string
}

export interface Vulnerability {
  id: string
  aliases: string[]
  summary: string
  severity: Severity
  /** set for advisories that are notices rather than vulnerabilities (e.g. RustSec "unmaintained") */
  notice?: 'unmaintained' | 'unsound' | 'notice'
  /** CVSS base score when a vector was published */
  cvss?: number
  fixed?: string
  url: string
  published?: string
}

export interface DependencyVuln {
  dep: Dependency
  vulns: Vulnerability[]
}

/* ---------- code health ---------- */

export interface FunctionMetric {
  path: string
  name: string
  line: number
  lines: number
  /** cyclomatic complexity estimate: 1 + decision points */
  complexity: number
  params: number
  maxNesting: number
}

export interface FileMetric {
  path: string
  lines: number
  code: number
  comments: number
  functions: number
  complexity: number
  maxComplexity: number
  fanIn: number
  fanOut: number
  tested: boolean | null
  /** combined risk 0–100: complexity × centrality × lack of tests × findings */
  risk: number
}

export interface Marker { path: string; line: number; tag: string; text: string }

export interface Smell {
  rule: string
  title: string
  severity: Severity
  path: string
  line: number
  snippet: string
  message: string
  fix: string
}

export interface DuplicateBlock {
  a: { path: string; start: number; end: number }
  b: { path: string; start: number; end: number }
  lines: number
}

export interface HygieneCheck {
  id: string
  label: string
  ok: boolean
  detail: string
  weight: number
  category: HealthCategory
}

export type HealthCategory = 'architecture' | 'maintainability' | 'testing' | 'documentation' | 'security'

export interface Issue {
  severity: Severity
  category: HealthCategory
  title: string
  detail: string
  fix: string
  path?: string
  line?: number
}

export interface HealthReport {
  score: number
  grade: Grade
  categories: { id: HealthCategory; label: string; score: number; grade: Grade; summary: string }[]
  cycles: string[][]
  orphans: string[]
  layerViolations: { from: string; to: string; fromLayer: string; toLayer: string }[]
  godFiles: { path: string; reasons: string[] }[]
  functions: FunctionMetric[]
  files: FileMetric[]
  markers: Marker[]
  smells: Smell[]
  duplicates: DuplicateBlock[]
  duplication: { duplicatedLines: number; totalLines: number; pct: number }
  testing: {
    testFiles: number
    sourceFiles: number
    ratio: number
    testedFiles: number
    untestedHubs: string[]
    frameworks: string[]
    ciRunsTests: boolean
  }
  hygiene: HygieneCheck[]
  /** prioritised to-do list built from everything above */
  issues: Issue[]
  /** caveats about what the numbers can and cannot show */
  notes: string[]
}

export interface AuditBundle {
  security: SecurityReport
  health: HealthReport
  deps: Dependency[]
}
