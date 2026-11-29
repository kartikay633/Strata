# Contributing to Strata

Thanks for helping out. Strata is a static analyzer: it reads code, it never runs it. Keep it that way.

## Setup

```bash
npm install
npm run dev          # http://localhost:5199
npm test             # unit tests
npm run coverage     # tests + coverage for src/lib
npm run typecheck
npm run scan -- --local . --name you/strata   # audit this repo with Strata itself
```

## Where things live

| Path | What it does |
| --- | --- |
| `src/lib/analyze.ts` | Pipeline: fetch the tree, read files, resolve imports, run the audit |
| `src/lib/parse.ts` | Import extraction and resolution per language, comment/string masking |
| `src/lib/audit/rules.ts` | Security rules (SAST) |
| `src/lib/audit/secrets.ts` | Secret detection |
| `src/lib/audit/security.ts` | Scanner, CI/Docker/K8s/Terraform checks, scoring |
| `src/lib/audit/deps.ts`, `osv.ts` | Lockfile parsing and OSV.dev lookup |
| `src/lib/audit/health.ts`, `complexity.ts` | Code health metrics |
| `src/lib/audit/report.ts` | Markdown, SARIF and JSON exports |
| `src/components/` | React views |
| `scripts/audit.ts` | CLI (`npm run scan`) |

## Adding a security rule

1. Add an entry to `CODE_RULES` in `src/lib/audit/rules.ts` with a CWE, an OWASP category, a plain
   explanation of the risk and a concrete fix.
2. Matches inside comments and strings are ignored by default. Set `inStrings: true` only when the
   rule is about string content (e.g. `algorithms: ['none']`).
3. Use `requires` to limit the rule to files that use the API, and `refine` to drop or re-grade
   matches by looking at the line.
4. Add at least one positive and one negative test in `tests/security.test.ts`. False positives
   are bugs: if a pattern is noisy, tighten it rather than lowering its severity.

## Pull requests

- `npm run typecheck && npm test` must pass; CI also runs Strata's own audit and fails on critical findings.
- Keep commits focused and describe *why* in the message.
- UI changes: include a screenshot.
