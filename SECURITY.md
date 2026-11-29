# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's
[private vulnerability reporting](https://github.com/kartikay633/Strata/security/advisories/new)
instead. You should get a reply within a few days.

Helpful details: what you found, how to reproduce it, and what an attacker could do with it.

## Scope

Strata runs entirely in the browser. Things worth reporting include:

- Ways a crafted repository could run script in the Strata page (XSS through file names, file
  content, README text or AI answers).
- Anything that sends a user's GitHub token or Anthropic API key anywhere other than
  `api.github.com` / `api.anthropic.com`.
- Data sent to OSV.dev beyond package names and versions.

## How Strata handles secrets

- Tokens and API keys stay in the browser's `localStorage` and are only sent to their own APIs.
  This is a deliberate bring-your-own-key trade-off; Strata's own audit reports it as a low
  finding (CWE-922) rather than hiding it.
- Secrets that Strata finds in scanned repos are redacted before they are displayed or exported.
- Scanned code is read, never executed.

## Supported versions

Only the latest version on `main` (deployed to GitHub Pages) receives fixes.
