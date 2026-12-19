import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The site is served from https://ehabmahmoudramadan-crypto.github.io/phishguard/
export default defineConfig({
  base: '/phishguard/',
  plugins: [react()],
  build: { outDir: 'docs', sourcemap: false },
  test: { environment: 'node', include: ['tests/**/*.test.ts'] },
})
