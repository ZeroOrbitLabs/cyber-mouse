import { resolve } from 'node:path'
import vue from '@vitejs/plugin-vue'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  plugins: [vue()],
  define: { __MAS__: 'false' },
  resolve: {
    alias: {
      '@shared': resolve(__dirname, 'src/shared'),
      '@renderer': resolve(__dirname, 'src/renderer/src'),
    },
  },
  test: {
    include: ['test/unit/**/*.test.ts'],
    // interface tests declare `// @vitest-environment jsdom`
    environment: 'node',
    // heavy crypto/subprocess tests flake on the 5 s default under parallel load; a real hang still fails
    testTimeout: 30_000,
    maxWorkers: 4,
    passWithNoTests: true,
  },
})
