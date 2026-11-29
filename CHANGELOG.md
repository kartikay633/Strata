# Changelog

## 0.3.0

### Changed
- New interface: navy theme built from design tokens, flat panels, one blue accent. Removed the
  particle background, glows, gradient text, spinning borders and spring animations.
- Accuracy pass after hand-checking every finding on three real projects: fixes for Rust inline
  tests, crate-internal cycles, function-local Python imports, nested tsconfig strict mode, linters
  run from CI, RustSec unmaintained notices, npm workspace versions, script entry points, dev
  compose passwords, constant or escaped `dangerouslySetInnerHTML`, multi-line JSX tags and more.
  13 regression tests.

## 0.2.0 — audit release

### Added
- **Security audit**: 92 SAST rules across JS/TS, Python, Go, Java/Kotlin, C#, PHP, Ruby,
  C/C++ and Rust, mapped to CWE and OWASP Top 10 (2021); 22 secret formats plus an
  entropy-gated generic check; GitHub Actions, Dockerfile, docker-compose, Kubernetes,
  Terraform, `.env` and `package.json` checks.
- **Dependency vulnerabilities** from OSV.dev for npm, PyPI, Go, crates.io, RubyGems and
  Packagist, read from lockfiles (exact, transitive) or manifests; CVSS v3 scoring.
- **Code health**: per-function cyclomatic complexity, import cycles (Tarjan SCC), copy-paste
  detection, test mapping, bug-prone patterns, TODO/FIXME notes, hygiene checks, risk hotspots
  and five category scores.
- **Health** and **Security** tabs, a report card on Overview, findings in the file inspector.
- Claude can verify a security finding in context and draft the fix, or review the codebase.
- Exports: Markdown, SARIF 2.1.0 (GitHub code scanning) and JSON.
- `npm run scan` CLI with `--fail-on` / `--min-score` for CI gating.
- Reusable GitHub Action (`action.yml`), CI workflow with coverage and self-audit, Dependabot.
- Suppressions: `strata-ignore` comments and a `.strataignore` file.

### Changed
- Vite 8 and Vitest 5 (Strata's own audit found a CVSS 9.8 advisory in Vitest 2).
- The Anthropic SDK loads on first use: initial JavaScript is 37% smaller.

## 0.1.0

- Animated repo explainer: Overview, Map, Graph, Layers, Tour, Ask and Inspector views.
- Import resolution for 10+ languages, verified against the TypeScript compiler and Python's `ast`.
- Optional Claude explanations with prompt caching.
