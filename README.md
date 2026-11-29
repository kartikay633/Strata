# Strata — see inside any codebase

[![CI](https://github.com/kartikay633/Strata/actions/workflows/ci.yml/badge.svg)](https://github.com/kartikay633/Strata/actions/workflows/ci.yml)
[![Deploy](https://github.com/kartikay633/Strata/actions/workflows/deploy.yml/badge.svg)](https://github.com/kartikay633/Strata/actions/workflows/deploy.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-8b7bff.svg)](LICENSE)

**Live demo:** https://strata-silk-seven.vercel.app · try it on [pmndrs/zustand](https://strata-silk-seven.vercel.app/?repo=pmndrs/zustand)

Paste a GitHub repo. Strata reads the code, traces every import and turns it into an interactive, animated explainer. Then it audits the repo: a static security scan, a check of every dependency against known vulnerabilities, and a code-health report that points at where the project is weakest and what to fix first. Everything runs in the browser: no backend, no sign-up, and the scanned code is never executed.

![Landing page](docs/screenshots/landing.png)

![Overview with the report card](docs/screenshots/overview.png)

| Health | Security |
| --- | --- |
| ![Code health view](docs/screenshots/health.png) | ![Security view](docs/screenshots/security.png) |

## What it shows

| View | What it shows |
| --- | --- |
| **Overview** | Repo stats, tech stack, language mix, layers, folder roles, ranked key files, entry points, and a **report card** with five scores and the top fixes |
| **Map** | Zoomable circle-packing of every folder and file, colored by role or language |
| **Graph** | Force-directed import graph with animated particles along imports and importers |
| **Layers** | Interface → API → Logic → Data architecture with animated cross-layer arcs |
| **Tour** | A guided reading order for a newcomer, with autoplay |
| **Ask** | Plain-language search ("Where is auth handled?") ranked down to the line |
| **Health** | Score radar, fix-first list, risk hotspots, most complex functions, import-cycle diagrams, test mapping, duplicated code, bug-prone patterns, TODO/FIXME notes, project hygiene |
| **Security** | Grade, OWASP Top 10 breakdown, vulnerable dependencies with CVEs and fixed versions, and findings grouped by rule with explanation, fix and every occurrence |
| **Inspector** | Any file: plain-English summary, its audit findings (click to jump to the line), a live dependency graph, symbol outline and source |
| **AI (optional)** | Claude explains files and the repo, answers questions, **verifies a security finding in context and drafts the patch**, and writes a code review grounded in the metrics |

## The audit

### Security (static analysis)

- **92 code rules** across JavaScript/TypeScript, Python, Go, Java/Kotlin/Scala, C#, PHP, Ruby, C/C++ and Rust: injection (SQL, NoSQL, command, code), XSS sinks, SSRF, path traversal, open redirects, insecure deserialization, disabled TLS checks, weak crypto, predictable randomness, JWT mistakes, CORS and cookie misconfiguration, framework debug modes and more. Each one is mapped to a **CWE** and an **OWASP Top 10 (2021)** category, with an explanation and a concrete fix.
- **Secret detection**: 22 provider token formats (AWS, GitHub, Stripe, Slack, OpenAI, Anthropic, private keys, database URLs…) plus a generic credential check gated by Shannon entropy and placeholder filtering. Secrets are redacted before they are shown or exported.
- **Infrastructure and supply chain** (36 checks): GitHub Actions script injection and "pwn request" patterns, unpinned third-party actions, token permissions; Dockerfiles running as root, unpinned bases, `curl | sh`, secrets in `ENV`; docker-compose, Kubernetes and Terraform misconfigurations; committed `.env` files; risky npm install hooks; missing lockfiles, security policy or dependency updates.
- **Low noise by design**: matches inside comments and string literals are ignored (the file is masked first), rules can require the relevant API to be imported, findings in tests, fixtures and examples are downgraded, and minified, vendored and generated files are skipped.
- **Suppressions**: `// strata-ignore: rule-id -- reason` on or above a line, or a gitignore-style `.strataignore` file. Suppressed findings are counted and reported, never silently dropped.

### Dependencies

Lockfiles and manifests are parsed for **npm** (package-lock v1–v3, yarn classic and berry, pnpm), **PyPI** (requirements, poetry.lock, Pipfile.lock, pyproject), **Go** (go.mod), **crates.io**, **RubyGems** and **Packagist**, including transitive packages. They are checked against [OSV.dev](https://osv.dev), which aggregates GitHub Security Advisories, PyPA, RustSec and the Go vulnerability database. CVSS v3 vectors are scored with a calculator implemented from the FIRST specification, and dev-only packages are graded one step lower. Only package names and versions are sent, and for private repos the check is opt-in.

### Code health

- **Cyclomatic complexity** per function, plus length, nesting depth and parameter count, for C-family languages and Python. Nested callbacks are measured on their own, the way ESLint's `complexity` rule does.
- **Import cycles** via an iterative Tarjan SCC, each reported as its shortest readable loop. TypeScript `import type` edges are excluded because they vanish at runtime.
- **Bug-prone patterns**: `async` callbacks in `forEach`, async Promise executors, empty `catch`, Python mutable default arguments and bare `except`, swallowed errors, leaked intervals and listeners, leftover `debugger`/`breakpoint()`, `.unwrap()` overuse and more.
- **Copy-paste detection** with token-normalised rolling-window hashes.
- **Test mapping**: which source files have a test (by name, by import, or by Go package) and which heavily imported files have none.
- **Risk hotspots**: complexity × number of dependents × missing tests × security findings, on an absolute scale.
- Five weighted category scores (architecture, maintainability, testing, documentation, security) and a prioritised **fix-first** list.

### Reports and CI

- Export from the browser or the CLI as **Markdown** (scorecard, fix-first list, findings), **SARIF 2.1.0** (for GitHub code scanning and IDEs, with CWE tags, `security-severity` and stable fingerprints) or **JSON**.
- `npm run scan` audits any GitHub repo or local checkout and can fail a build:

```bash
npm run scan -- pmndrs/zustand                                   # Markdown to stdout
npm run scan -- --local . --format sarif --out strata.sarif      # SARIF for code scanning
npm run scan -- --local . --fail-on high --min-score 70          # exit 1 on high findings or a low score
```

- Use it as a **GitHub Action** in another repository:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - id: strata
    uses: kartikay633/Strata@main
    with:
      fail-on: high
  - uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: strata.sarif
```

The action writes a Markdown report to the job summary and exposes `score`, `grade`, `security-score`, `critical`, `high` and `vulnerable-dependencies` as outputs.

## How it works

1. **Two GitHub API calls**: repo metadata plus the recursive git tree, cached per browser session to respect the 60 requests/hour anonymous limit.
2. **Up to 450 source files** plus manifests, lockfiles, CI, container and infrastructure configs are fetched from `raw.githubusercontent.com` (a CDN that doesn't count against the API limit), 16 at a time.
3. **Import resolution** for JS/TS (including tsconfig `paths`, `@/` aliases and monorepo package names), Python, Go, Rust, Java/Kotlin, C/C++, Ruby, PHP and CSS.
4. **Heuristics** classify layers, detect the stack, find entry points, rank hub files and generate the tour.
5. **The audit** runs on everything that was read, and the dependency check runs in the background.

## AI explanations

Click **Enable AI** and paste your own Anthropic API key. It is stored only in your browser's `localStorage` and sent only to `api.anthropic.com`. The SDK is loaded on first use, so visitors who never enable AI don't download it.

- **Prompt caching**: each repo's map, plus a summary of its audit, is sent as a cached system block, so every request for that repo reuses it.
- **Grounded answers**: Ask sends the top search hits with line numbers and Claude cites `path:line`; the security review sends the flagged line with 40 lines of context and asks for a verdict (exploitable, low impact or false positive), an attack scenario and a minimal patch.

## Security of Strata itself

- Production builds ship a **Content-Security-Policy** that only allows connections to the GitHub, raw GitHub, Anthropic and OSV APIs, so even an XSS bug could not send a stored token or key elsewhere.
- CI runs Strata's own audit on every push, fails on critical findings, and uploads SARIF to code scanning. The two accepted findings (bring-your-own tokens in `localStorage`) are suppressed inline with their justification.
- See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## Run

```bash
npm install
npm run dev          # http://localhost:5199
npm run lint
npm run typecheck
npm test
```

Optional: add a GitHub token in the UI (stored in `localStorage`) for private repos and 5,000 requests/hour.

## Testing and accuracy

```bash
npm test                                              # 132 unit tests (vitest)
npm run coverage                                      # coverage for the analysis engine
npm run accuracy -- path/to/local/clone owner/name    # compare import links with ground truth
```

- **Unit tests** cover import parsing for every supported language, the security rules in every language (positive cases plus negatives in comments, strings and safe APIs), secret redaction, CI/Docker/K8s/Terraform checks, scoring, complexity, cycles, smells, duplication, test mapping, every lockfile parser, the CVSS calculator, the OSV client (mocked), suppressions, the exporters, and a full end-to-end audit of a planted vulnerable app. Line coverage of `src/lib` is about 91%.
- **The accuracy harness** runs Strata on a local checkout and compares every import link with ground truth from the official tooling: the TypeScript compiler's module resolution for JS/TS and Python's `ast` for Python. The checkout is only read, never installed or executed.

| Repo | Language | Import links | Precision | Recall |
| --- | --- | --- | --- | --- |
| pmndrs/zustand | TypeScript | 70 | 100% | 100% |
| expressjs/express | JavaScript (CJS) | 154 | 100% | 100% |
| sindresorhus/ky | TypeScript (ESM) | 179 | 100% | 100% |
| shadcn-ui/taxonomy | Next.js / TSX | 264 | 100% | 100% |
| pallets/flask | Python | 184 | 100% | 100% |
| psf/requests | Python | 106 | 100% | 100% |

### Checked against real projects

Pattern rules are only useful if their findings hold up, so every finding from three real projects was checked by hand against the source: a Rust + Tauri + Kotlin file-transfer app, a TypeScript monorepo (Next.js + a sync server), and a JavaScript + Python market-analytics app with ML models.

Correct findings it surfaced included runtime import cycles, an unused React page, two identical copies of a 3D engine folder that nothing imported, missing CI and licenses, functions with cyclomatic complexity up to 84, empty `catch` blocks, and dependencies with published CVEs.

The review also found false positives, and fixed them in the engine, each with a regression test (`tests/false-positives.test.ts`):

| Wrongly reported | Why it was wrong | Fix |
| --- | --- | --- |
| Untested Rust files, 44 `.unwrap()` warnings | Rust tests live in `#[cfg(test)]` modules in the same file | Inline test modules count; unwraps inside them are ignored |
| Module cycles in Rust and Kotlin | Mutual references inside a crate are normal there | Cycles only checked for JS/TS/Python |
| A Python import cycle | One side imported inside a function, the usual deliberate break | Function-local imports don't count |
| "TypeScript strict mode is off" | `strict` was set in `tsconfig.base.json` / a nested config | All `tsconfig*.json` files are read |
| "No linter" | `cargo clippy` ran in CI | Linters run from CI or npm scripts count |
| 9 "vulnerable" crates | 6 were RustSec *unmaintained* notices | Reported separately as unmaintained |
| `"*"` versions | Internal npm workspace packages | Workspace packages are skipped |
| Unused files | Run by `package.json` scripts or `__main__` guards | Treated as entry points |
| `dangerouslySetInnerHTML` | A constant theme script; HTML from an escaping renderer | Constants skipped; escaping renderers downgraded |
| Upward layer imports | Path heuristics labelled `server/utils/logger.js` as API | Only data/utility code importing UI is flagged |

After the fixes the three projects' security scores moved from 65, 76 and 20 to 73, 97 and 38. What remains is real.

## Limitations

Strata reads code; it does not run it. Pattern-based rules can't follow data across files, so expect some false positives and misses. Every finding links to its exact line, and with AI on, Claude can check it in context. Complexity is estimated from source text rather than a compiler, and test mapping shows where tests exist, not line coverage. Very large repos are sampled (the most central 450 source files), and the report says so.

## Deploy

Every push to `main` builds the app and publishes it to GitHub Pages using `.github/workflows/deploy.yml`, with `BASE_PATH=/<repo>/` so assets load from the project-site path:

```bash
BASE_PATH=/Strata/ npm run build
```

## Stack

React 18 · TypeScript · Vite · D3 (pack, force, zoom) · Framer Motion · Vitest · ESLint · plain CSS

## License

[MIT](LICENSE)
