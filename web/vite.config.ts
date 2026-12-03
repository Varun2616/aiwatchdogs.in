import { defineConfig, type ProxyOptions } from 'vite';
import react from '@vitejs/plugin-react';

const runtimeEnv = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env;
export const HUB_TARGET = runtimeEnv?.VITE_HUB_TARGET || 'http://127.0.0.1:8000';

export const HUB_PROXY_PATHS = [
  '/api',
  '/v1',
  '/feed.atom',
  '/graveyard.atom',
  '/releases.atom',
  '/feeds',
  '/join.txt',
  '/join.sh',
  '/enlist.txt',
  '/health',
  '/llms.txt',
  '/llms-full.txt',
  '/robots.txt',
  '/sitemap.xml',
  '/mcp',
  // Proxy only backend-owned .well-known endpoints so web/public/.well-known/security.txt is served directly.
  '/.well-known/crowdsourcecompute.json',
  '/.well-known/api-catalog',
  '/.well-known/mcp.json',
  '/.well-known/mcp/server-card.json',
  '^/.*\\.md$',
] as const;

export function buildHubProxy(target: string = HUB_TARGET): Record<string, ProxyOptions> {
  return Object.fromEntries(
    HUB_PROXY_PATHS.map((route) => [route, { target, changeOrigin: true }]),
  );
}

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: buildHubProxy(HUB_TARGET),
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
