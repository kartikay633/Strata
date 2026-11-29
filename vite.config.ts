/// <reference types="vitest/config" />
import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'

/**
 * Content-Security-Policy for production builds. Strata keeps the user's own GitHub token and
 * Anthropic key in the browser, so even if an XSS bug slipped in, scripts must not be able to send
 * data anywhere except the four APIs the app actually talks to. (Dev mode needs inline scripts for
 * hot reload, so the policy is only added at build time.)
 */
const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "connect-src 'self' https://api.github.com https://raw.githubusercontent.com https://api.anthropic.com https://api.osv.dev",
  "img-src 'self' data: https://avatars.githubusercontent.com",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src https://fonts.gstatic.com",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'none'",
].join('; ')

const csp = (): Plugin => ({
  name: 'strata-csp',
  apply: 'build',
  transformIndexHtml: (html) => html.replace('<meta charset="UTF-8" />', `<meta charset="UTF-8" />\n    <meta http-equiv="Content-Security-Policy" content="${CSP}" />`),
})

export default defineConfig({
  plugins: [react(), csp()],
  // GitHub Pages serves project sites from /<repo>/; the deploy workflow sets BASE_PATH.
  base: process.env.BASE_PATH || '/',
  server: { port: 5199 },
  build: { chunkSizeWarningLimit: 900 },
  test: {
    coverage: {
      provider: 'v8',
      include: ['src/lib/**/*.ts'],
      exclude: ['src/lib/ai.ts', 'src/lib/types.ts', 'src/lib/audit/types.ts'],
      reporter: ['text-summary', 'html', 'json-summary'],
    },
  },
})
