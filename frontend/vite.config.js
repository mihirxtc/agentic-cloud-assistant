import process from 'node:process'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// dev.sh can select an alternate API port without changing application config.
const backend = `http://127.0.0.1:${process.env.ACA_DEV_API_PORT || '8000'}`

export default defineConfig({
  plugins: [react()],
  build: {
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: 'react-vendor',
              test: /node_modules[\\/](react|react-dom|react-router|react-router-dom|scheduler)[\\/]/,
              priority: 20,
            },
            {
              name: 'charts',
              test: /node_modules[\\/](recharts|d3-|victory-vendor|decimal\.js-light|internmap)[\\/]/,
              priority: 15,
            },
          ],
        },
      },
    },
  },
  server: {
    proxy: {
      '/jobs':          backend,
      '/findings':      backend,
      '/reports':       backend,
      '/aws':           backend,
      '/schedules':     backend,
      '/notifications': backend,
      '/mcp':           backend,
      '/auth':          backend,
      '/terraform':     backend,
      '/rag':           backend,
      '/tools':         backend,
      '/health':        backend,
      '/ready':         backend,
      '/api/ollama':    backend,
      '/docs':          backend,
    },
  },
})
