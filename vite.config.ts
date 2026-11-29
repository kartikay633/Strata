/// <reference types="vitest/config" />
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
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
