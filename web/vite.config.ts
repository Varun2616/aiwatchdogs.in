import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
      '/v1': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
      '/feed.atom': { target: 'http://127.0.0.1:8000', changeOrigin: true },
      '/graveyard.atom': { target: 'http://127.0.0.1:8000', changeOrigin: true },
      '/releases.atom': { target: 'http://127.0.0.1:8000', changeOrigin: true },
      '/feeds': { target: 'http://127.0.0.1:8000', changeOrigin: true },
      '/join.txt': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
      '/join.sh': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
      '/enlist.txt': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
      '/health': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
      '/llms.txt': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
      '/llms-full.txt': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
      '/robots.txt': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
      '/sitemap.xml': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
      '/mcp': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
      // Proxy only backend-owned .well-known endpoints so web/public/.well-known/security.txt is served directly.
      '/.well-known/crowdsourcecompute.json': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
      '/.well-known/api-catalog': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
      '/.well-known/mcp.json': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
      '/.well-known/mcp/server-card.json': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
      '^/.*\\.md$': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('node_modules/react/') || id.includes('node_modules/react-dom/')) {
            return 'vendor-react';
          }
          if (id.includes('node_modules/lucide-react/')) {
            return 'vendor-icons';
          }
        },
      },
    },
  },
});
