import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    environment: 'node',
    // threads pool: forks spawns worker processes via IPC, which the DSH file
    // sandbox denies (EPERM on spawn). Worker threads avoid process spawn.
    pool: 'threads',
  },
})