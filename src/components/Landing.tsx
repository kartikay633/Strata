import { useState } from 'react'
import { ArrowRight, Circles, Download, Github, Graph, Layers, Logo, Pulse, Route, Search, Shield } from './Icons'

const EXAMPLES = ['expressjs/express', 'pmndrs/zustand', 'pallets/flask', 'gin-gonic/gin', 'shadcn-ui/taxonomy']

const FEATURES = [
  { icon: Circles, title: 'Map', text: 'Every folder and file as zoomable nested circles, coloured by role or language.' },
  { icon: Graph, title: 'Import graph', text: 'Which files depend on which, and which ones everything else leans on.' },
  { icon: Layers, title: 'Layers', text: 'Files sorted into interface, API, logic and data, with the imports between them.' },
  { icon: Route, title: 'Reading order', text: 'Where a newcomer should start: README, manifest, entry point, then the hubs.' },
  { icon: Search, title: 'Search', text: 'Ask "where is auth handled?" and get files ranked down to the matching lines.' },
  { icon: Shield, title: 'Security audit', text: '150 static checks, secret scanning and known-CVE lookups, mapped to CWE and OWASP.' },
  { icon: Pulse, title: 'Code health', text: 'Function complexity, import cycles, untested hubs, duplication and what to fix first.' },
  { icon: Download, title: 'Reports and CI', text: 'Export Markdown, SARIF or JSON, or fail pull requests with the GitHub Action.' },
]

export default function Landing({ onSubmit, error, token, onToken }: {
  onSubmit: (v: string) => void; error: string | null; token: string; onToken: (t: string) => void
}) {
  const [value, setValue] = useState('')
  const [showToken, setShowToken] = useState(false)
  const [draftToken, setDraftToken] = useState(token)

  return (
    <div className="landing">
      <header className="landing-nav">
        <span className="brand"><Logo /> Strata</span>
        <a className="ghost-btn" href="https://github.com/kartikay633/Strata" target="_blank" rel="noreferrer"><Github width={14} height={14} /> Source</a>
      </header>

      <main className="landing-inner">
        <h1 className="hero-title">Understand and audit any GitHub repository.</h1>
        <p className="hero-sub">
          Strata reads the code, traces every import and lays out how the project fits together. It also checks for security
          problems, vulnerable dependencies and the parts that are hardest to maintain. It runs in your browser and never executes the code.
        </p>

        <form className="search" onSubmit={(e) => { e.preventDefault(); if (value.trim()) onSubmit(value) }}>
          <span className="faint mono search-prefix" style={{ fontSize: 14 }}>github.com/</span>
          <input id="repo-input" autoFocus value={value} onChange={(e) => setValue(e.target.value)} placeholder="owner/repository" spellCheck={false} aria-label="GitHub repository" />
          <button className="btn-primary" type="submit" disabled={!value.trim()}>
            Analyze <ArrowRight width={15} height={15} />
          </button>
        </form>

        {error && <div className="error-box" style={{ marginLeft: 0 }}>{error}</div>}

        <div className="examples">
          <span className="faint" style={{ fontSize: 12.5, marginRight: 2 }}>Examples</span>
          {EXAMPLES.map((ex) => (
            <button key={ex} className="chip mono" onClick={() => { setValue(ex); onSubmit(ex) }}>{ex}</button>
          ))}
        </div>

        <div className="token-row">
          {token ? 'Using your GitHub token (5,000 requests/hour). ' : 'Public repositories work without signing in. '}
          <button onClick={() => setShowToken((s) => !s)}>{token ? 'Change token' : 'Add a token for private repos'}</button>
          {showToken && (
            <form className="token-input" onSubmit={(e) => { e.preventDefault(); onToken(draftToken.trim()); setShowToken(false) }}>
              <input id="token-input" type="password" value={draftToken} onChange={(e) => setDraftToken(e.target.value)} placeholder="ghp_… (kept only in this browser)" aria-label="GitHub token" />
              <button className="ghost-btn" type="submit">Save</button>
              {token && <button className="ghost-btn" type="button" onClick={() => { onToken(''); setDraftToken(''); setShowToken(false) }}>Clear</button>}
            </form>
          )}
        </div>

        <section className="features" aria-label="What Strata shows">
          {FEATURES.map((f) => (
            <div key={f.title} className="feature">
              <h4><f.icon width={15} height={15} /> {f.title}</h4>
              <p>{f.text}</p>
            </div>
          ))}
        </section>

        <footer className="landing-foot">
          <span>Static analysis only: code is read, never run.</span>
          <span>Dependency checks use <a href="https://osv.dev" target="_blank" rel="noreferrer">OSV.dev</a>.</span>
          <span>MIT licensed.</span>
        </footer>
      </main>
    </div>
  )
}
