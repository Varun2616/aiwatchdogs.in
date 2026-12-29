import { defineConfig, type Plugin, type ProxyOptions } from 'vite';
import react from '@vitejs/plugin-react';
import reports from './src/lib/reports.json';

interface NodeProcessLike {
  env?: Record<string, string | undefined>;
  getBuiltinModule?: (id: string) => unknown;
}
interface FsLike {
  existsSync(p: string): boolean;
  readdirSync(p: string): string[];
  rmSync(p: string, opts?: { force?: boolean }): void;
}
interface PathLike {
  resolve(...parts: string[]): string;
  join(...parts: string[]): string;
}

const nodeProcess = (globalThis as { process?: NodeProcessLike }).process;
const runtimeEnv = nodeProcess?.env;
export const HUB_TARGET = runtimeEnv?.VITE_HUB_TARGET || 'http://127.0.0.1:8000';

/**
 * When VITE_MEDIA_BASE_URL is configured (e.g. R2 media offload), strip copied
 * local .mp4 files from dist/media so production images stay lean.
 */
function stripOffloadedMediaPlugin(): Plugin {
  let outDir = 'dist';
  let rootDir = '.';
  return {
    name: 'aiwatchdogs-strip-offloaded-media',
    apply: 'build',
    configResolved(config) {
      rootDir = config.root;
      outDir = config.build.outDir;
    },
    closeBundle() {
      const mediaBase = (runtimeEnv?.VITE_MEDIA_BASE_URL || '').trim();
      if (!mediaBase || !nodeProcess?.getBuiltinModule) return;
      const fsMod = nodeProcess.getBuiltinModule('node:fs') as FsLike | undefined;
      const pathMod = nodeProcess.getBuiltinModule('node:path') as PathLike | undefined;
      if (!fsMod || !pathMod) return;
      const mediaDir = pathMod.join(pathMod.resolve(rootDir, outDir), 'media');
      if (!fsMod.existsSync(mediaDir)) return;
      for (const entry of fsMod.readdirSync(mediaDir)) {
        if (entry.toLowerCase().endsWith('.mp4')) {
          fsMod.rmSync(pathMod.join(mediaDir, entry), { force: true });
        }
      }
    },
  };
}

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
  plugins: [
    react(),
    stripOffloadedMediaPlugin(),
    {
      name: 'aiwatchdogs-report-index',
      generateBundle() {
        // Give the HTTP server the same titles, permalinks and PDF paths as the UI.
        this.emitFile({ type: 'asset', fileName: 'reports.json', source: JSON.stringify(reports) });
      },
    },
  ],
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: buildHubProxy(HUB_TARGET),
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: 'vendor-react',
              test: /[\\/]node_modules[\\/](?:react|react-dom|scheduler)[\\/]/,
              priority: 20,
            },
            {
              name: 'vendor-icons',
              test: /[\\/]node_modules[\\/]lucide-react[\\/]/,
              priority: 10,
            },
          ],
        },
      },
    },
  },
});
