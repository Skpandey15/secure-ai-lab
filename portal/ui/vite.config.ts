import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig(({ mode }) => ({
  // the vulnerable build also publishes source maps (B6)
  build: mode === 'vulnerable' ? { outDir: 'dist-vulnerable', sourcemap: true } : { outDir: 'dist' },
  plugins: [react()],
  server: { host: '127.0.0.1', proxy: { '/api': 'http://127.0.0.1:8080' } },
}))
