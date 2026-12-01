import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'
import { parseApiBaseUrl } from './src/api'

export default defineConfig(({ command, mode }) => {
  const env = loadEnv(mode, '.', 'VITE_')
  parseApiBaseUrl(env.VITE_API_BASE_URL, command === 'build')
  return {
    plugins: [react()],
    server: {
      proxy: {
        '/api': 'http://127.0.0.1:8000',
      },
    },
  }
})

