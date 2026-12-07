import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const rootDir = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig(({ command }) => ({
  plugins: command === 'serve' ? [react()] : [],
  resolve: {
    alias:
      command === 'build'
        ? {
            './dev-mount': path.resolve(rootDir, 'src/prod-noop.ts'),
          }
        : undefined,
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    target: 'es2022',
    modulePreload: {
      polyfill: false,
    },
  },
}));
