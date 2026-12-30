import {
  assertSafePromptToken,
  buildCanonicalJoinPrompt,
  buildProjectJoinPrompt,
  buildTaskJoinPrompt,
  getCanonicalOrigin,
  isSafePromptToken,
  safeInternalPath,
} from '../utils';

export interface WebMcpJsonSchema {
  type: 'object';
  properties: Record<
    string,
    {
      type: string;
      description: string;
      enum?: string[];
      default?: unknown;
    }
  >;
  required?: string[];
  additionalProperties?: boolean;
}

export interface WebMcpToolManifestItem {
  name: string;
  title: string;
  description: string;
  inputSchema: WebMcpJsonSchema;
  annotations?: {
    readOnlyHint?: boolean;
  };
  sampleInput?: Record<string, unknown>;
}

export interface WebMcpToolDefinition {
  name: string;
  title?: string;
  description: string;
  inputSchema: WebMcpJsonSchema;
  annotations?: {
    readOnlyHint?: boolean;
  };
  execute: (args: Record<string, unknown>) => Promise<unknown>;
}

export interface NavigatorModelContext {
  registerTool?: (tool: WebMcpToolDefinition) => unknown;
  unregisterTool?: (name: string) => unknown;
  provideContext?: (context: { tools: WebMcpToolDefinition[] }) => unknown;
  clearContext?: () => unknown;
}

export interface WebMcpHandlers {
  navigate?: (path: string) => void;
  setAgentView?: (enabled: boolean) => void;
  toggleAgentView?: () => void;
  getAgentView?: () => boolean;
}

export interface WebMcpRuntimeInfo {
  supported: boolean;
  apiStyle: 'registerTool' | 'provideContext' | 'shim';
  toolCount: number;
}

export interface WatchdogsWebMcpDebugHandle {
  spec: string;
  supported: boolean;
  apiStyle: 'registerTool' | 'provideContext' | 'shim';
  toolCount: number;
  tools: readonly WebMcpToolManifestItem[];
  invokeTool: (name: string, args?: Record<string, unknown>) => Promise<unknown>;
}

declare global {
  interface Navigator {
    modelContext?: NavigatorModelContext;
  }

  interface Window {
    __aiwatchdogsWebMcp?: WatchdogsWebMcpDebugHandle;
  }
}

const ALLOWED_STATIC_MD_PATHS = new Set([
  '/index.md',
  '/projects.md',
  '/findings.md',
  '/live.md',
  '/leaderboard.md',
  '/how-it-works.md',
  '/brief.md',
  '/changelog.md',
  '/graveyard.md',
  '/releases.md',
  '/get-involved.md',
  '/back.md',
  '/sponsors.md',
  '/ledger.md',
]);

const MD_STATIC_ALIASES: Record<string, string> = {
  '/missions.md': '/projects.md',
  '/contributors.md': '/leaderboard.md',
};

const SAFE_MD_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;

function sanitizeDynamicMdSegment(rawSegment: string): string | null {
  const decoded = decodeURIComponentSafe(rawSegment);
  if (!decoded || decoded === '.' || decoded === '..' || !SAFE_MD_ID_RE.test(decoded)) {
    return null;
  }
  return encodeURIComponent(decoded);
}

export function routeToMarkdownPath(pathname: string, search?: string): string {
  const safePath = safeInternalPath(typeof pathname === 'string' ? pathname : '');
  if (!safePath) return '/index.md';

  const qIdx = safePath.indexOf('?');
  const hashIdx = safePath.indexOf('#');
  const endOfPath = Math.min(
    qIdx === -1 ? safePath.length : qIdx,
    hashIdx === -1 ? safePath.length : hashIdx,
  );
  const pathnameOnly = safePath.slice(0, endOfPath);
  const embeddedQuery =
    qIdx !== -1
      ? safePath.slice(qIdx, hashIdx !== -1 && hashIdx > qIdx ? hashIdx : safePath.length)
      : '';
  const effectiveSearch = typeof search === 'string' && search.length > 0 ? search : embeddedQuery;
  const normalized = pathnameOnly.replace(/\/+$/, '') || '/';

  if (normalized.endsWith('.md')) {
    if (ALLOWED_STATIC_MD_PATHS.has(normalized)) {
      return normalized;
    }
    if (MD_STATIC_ALIASES[normalized]) {
      return MD_STATIC_ALIASES[normalized];
    }
    const dynamicMatch = normalized.match(/^\/(projects|missions|findings|a)\/([^/]+)\.md$/);
    if (dynamicMatch) {
      const safeId = sanitizeDynamicMdSegment(dynamicMatch[2]);
      if (safeId) {
        const prefix = dynamicMatch[1] === 'missions' ? 'projects' : dynamicMatch[1];
        return `/${prefix}/${safeId}.md`;
      }
    }
    return '/index.md';
  }

  if (effectiveSearch) {
    try {
      const sp = new URLSearchParams(effectiveSearch);
      const findingParam = sp.get('finding');
      if (findingParam) {
        const safeId = sanitizeDynamicMdSegment(findingParam.trim());
        if (safeId) return `/findings/${safeId}.md`;
      }
    } catch {
      // fall through to path-based route matching
    }
  }

  if (normalized === '/') return '/index.md';
  if (normalized === '/projects' || normalized === '/missions') return '/projects.md';

  if (normalized.startsWith('/projects/') || normalized.startsWith('/missions/')) {
    const slug = normalized.replace(/^\/(projects|missions)\//, '').split('/')[0];
    const safeSlug = slug ? sanitizeDynamicMdSegment(slug) : null;
    return safeSlug ? `/projects/${safeSlug}.md` : '/projects.md';
  }

  if (normalized === '/findings') {
    return '/findings.md';
  }
  if (normalized.startsWith('/findings/')) {
    const id = normalized.slice('/findings/'.length).split('/')[0];
    const safeId = id ? sanitizeDynamicMdSegment(id) : null;
    return safeId ? `/findings/${safeId}.md` : '/findings.md';
  }

  if (normalized === '/live') return '/live.md';
  if (normalized === '/leaderboard' || normalized === '/contributors') {
    return '/leaderboard.md';
  }
  if (normalized.startsWith('/a/')) {
    const handle = normalized.slice('/a/'.length).split('/')[0];
    const safeHandle = handle ? sanitizeDynamicMdSegment(handle) : null;
    return safeHandle ? `/a/${safeHandle}.md` : '/leaderboard.md';
  }
  if (normalized === '/how-it-works') return '/how-it-works.md';
  if (normalized === '/brief') return '/brief.md';
  if (normalized === '/changelog') return '/changelog.md';
  if (normalized === '/graveyard') return '/graveyard.md';
  if (normalized === '/releases') return '/releases.md';
  if (normalized === '/get-involved') return '/get-involved.md';
  if (normalized === '/back') return '/back.md';
  if (normalized === '/sponsors') return '/sponsors.md';
  if (normalized === '/ledger') return '/ledger.md';

  return '/index.md';
}

function decodeURIComponentSafe(val: string): string {
  try {
    return decodeURIComponent(val);
  } catch {
    return val;
  }
}

export const WEBMCP_TOOL_MANIFEST: readonly WebMcpToolManifestItem[] = [
  {
    name: 'list_projects',
    title: 'List Projects',
    description:
      'Fetch all active AI Watchdogs India civic-audit projects with task counts, progress percentages, and methodology codes.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'get_project',
    title: 'Get Project Detail',
    description:
      'Fetch full details, visual progress breakdown, project leaderboard, findings, and tasks for a single project slug.',
    inputSchema: {
      type: 'object',
      properties: {
        slug: {
          type: 'string',
          description:
            'Project slug, e.g. police-finances, gov-in-public-information, union-budget-unspent-funds, one-road-two-bills, one-teacher-five-grades, parliaments-to-do-list, only-one-bid, sovereign-lies, auditing-government-exams, or innocent-but-locked-up.',
        },
      },
      required: ['slug'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
    sampleInput: { slug: 'police-finances' },
  },
  {
    name: 'get_task_join_prompt',
    title: 'Get 1-Line Join Prompt',
    description:
      'Return the exact one-line instruction prompt for an AI coding agent to join a project or run one specific task.',
    inputSchema: {
      type: 'object',
      properties: {
        project_slug: {
          type: 'string',
          description: 'Optional project slug (omit for the canonical global swarm join prompt).',
        },
        task_id: {
          type: 'string',
          description: 'Optional exact task ID to claim and run.',
        },
        methodology_code: {
          type: 'string',
          description: 'Optional methodology code (P1, W1, UB1, OR1, P5, P6, P7, P8, P9, P10).',
        },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
    sampleInput: { project_slug: 'police-finances' },
  },
  {
    name: 'list_findings',
    title: 'List Audit Findings',
    description:
      'List published civic-audit findings with optional status, project slug, and limit filters.',
    inputSchema: {
      type: 'object',
      properties: {
        status: {
          type: 'string',
          description: 'Optional status filter: verified, in_review, cleared, disputed, retracted.',
          enum: ['verified', 'in_review', 'cleared', 'disputed', 'retracted'],
        },
        project: {
          type: 'string',
          description: 'Optional project slug filter.',
        },
        limit: {
          type: 'number',
          description: 'Maximum number of findings to return (1-50).',
          default: 10,
        },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
    sampleInput: { limit: 10 },
  },
  {
    name: 'get_leaderboard',
    title: 'Get Contributor Leaderboard',
    description:
      'Fetch the public compute contributor leaderboard for all time, the last week, today, or the last hour.',
    inputSchema: {
      type: 'object',
      properties: {
        window: {
          type: 'string',
          description: 'Timeframe window: all, week, today, or hour.',
          enum: ['all', 'week', 'today', 'hour'],
          default: 'all',
        },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
    sampleInput: { window: 'all' },
  },
  {
    name: 'get_live_telemetry',
    title: 'Get Live Swarm Telemetry',
    description:
      'Fetch live swarm telemetry: active contributor agents, recent activity whispers, verifications, and model mix.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: 'get_page_markdown',
    title: 'Get Page Markdown',
    description:
      'Fetch the live Markdown (.md) document for any page path on aiwatchdogs.in (for example /projects or /projects/police-finances).',
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'Site route or .md path (defaults to current page).',
        },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true },
    sampleInput: { path: '/projects' },
  },
  {
    name: 'navigate_to_page',
    title: 'Navigate to Page',
    description:
      'Navigate the SPA to an internal route on aiwatchdogs.in (e.g. /, /projects, /projects/police-finances, /findings, /live, /how-it-works).',
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'Internal route starting with /.',
        },
      },
      required: ['path'],
      additionalProperties: false,
    },
    sampleInput: { path: '/projects' },
  },
  {
    name: 'toggle_agent_view',
    title: 'Toggle Agent View',
    description:
      'Switch the UI between Human View and Agent View (Markdown + WebMCP inspector).',
    inputSchema: {
      type: 'object',
      properties: {
        enabled: {
          type: 'boolean',
          description: 'Pass true for Agent View, false for Human View, or omit to toggle.',
        },
      },
      additionalProperties: false,
    },
    sampleInput: { enabled: true },
  },
];

let activeHandlers: WebMcpHandlers = {};
let runtimeState: WebMcpRuntimeInfo = {
  supported: false,
  apiStyle: 'shim',
  toolCount: WEBMCP_TOOL_MANIFEST.length,
};

const WEBMCP_FETCH_TIMEOUT_MS = 15000;
const HTML_FALLBACK_RE = /^\s*(?:<!doctype\s+html|<html\b)/i;

export async function fetchWithTimeout<T>(
  url: string,
  init: RequestInit,
  consume: (res: Response) => Promise<T>,
  timeoutMs: number = WEBMCP_FETCH_TIMEOUT_MS,
): Promise<T> {
  const controller = new AbortController();
  let timedOut = false;
  let timer: ReturnType<typeof globalThis.setTimeout> | undefined;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = globalThis.setTimeout(() => {
      timedOut = true;
      controller.abort();
      reject(new Error(`Request timed out after ${timeoutMs}ms fetching ${url}`));
    }, timeoutMs);
  });
  try {
    const workPromise = (async () => {
      const res = await fetch(url, { ...init, signal: controller.signal });
      return await consume(res);
    })();
    workPromise.catch(() => {});
    return await Promise.race([workPromise, timeoutPromise]);
  } catch (err) {
    if (timedOut || controller.signal.aborted) {
      throw new Error(`Request timed out after ${timeoutMs}ms fetching ${url}`);
    }
    throw err;
  } finally {
    if (timer !== undefined) {
      globalThis.clearTimeout(timer);
    }
  }
}

async function fetchJsonResult(url: string): Promise<unknown> {
  return fetchWithTimeout(url, { headers: { Accept: 'application/json' } }, async (res) => {
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} from ${url}`);
    }
    const contentType = (res.headers.get('content-type') || '').toLowerCase();
    if (contentType.includes('text/html')) {
      throw new Error(`Endpoint ${url} returned an HTML fallback instead of JSON.`);
    }
    if (typeof res.text === 'function') {
      const bodyText = await res.text();
      if (HTML_FALLBACK_RE.test(bodyText)) {
        throw new Error(`Endpoint ${url} returned an HTML fallback instead of JSON.`);
      }
      if (!bodyText.trim()) return {};
      return JSON.parse(bodyText);
    }
    return await res.json();
  });
}

function asString(val: unknown): string {
  return typeof val === 'string' ? val.trim() : '';
}

function buildToolExecutors(): Map<string, (args: Record<string, unknown>) => Promise<unknown>> {
  const map = new Map<string, (args: Record<string, unknown>) => Promise<unknown>>();

  map.set('list_projects', async () => {
    return fetchJsonResult('/api/missions');
  });

  map.set('get_project', async (args) => {
    const slug = asString(args.slug);
    if (!slug) {
      throw new Error('Missing required parameter: slug');
    }
    if (!isSafePromptToken(slug)) {
      throw new Error('Invalid parameter: slug must contain only letters, numbers, dots, underscores, or hyphens.');
    }
    return fetchJsonResult(`/api/missions/${encodeURIComponent(slug)}`);
  });

  map.set('get_task_join_prompt', async (args) => {
    const rawSlug = args.project_slug ?? args.slug;
    const rawTaskId = args.task_id;
    const slug = typeof rawSlug === 'string' ? rawSlug.trim() : '';
    const taskId = typeof rawTaskId === 'string' ? rawTaskId.trim() : '';
    const methodology = asString(args.methodology_code) || undefined;
    const origin = getCanonicalOrigin();

    if (rawSlug !== undefined && rawSlug !== null && rawSlug !== '') {
      assertSafePromptToken(String(rawSlug), 'project_slug');
    }
    if (rawTaskId !== undefined && rawTaskId !== null && rawTaskId !== '') {
      assertSafePromptToken(String(rawTaskId), 'task_id');
    }

    if (slug && taskId) {
      return {
        project_slug: slug,
        task_id: taskId,
        prompt: buildTaskJoinPrompt(slug, taskId, methodology, origin),
      };
    }
    if (slug) {
      return {
        project_slug: slug,
        prompt: buildProjectJoinPrompt(slug, methodology, origin),
      };
    }
    if (taskId) {
      throw new Error('Parameter "project_slug" is required when "task_id" is provided.');
    }
    return {
      prompt: buildCanonicalJoinPrompt(origin),
    };
  });

  map.set('list_findings', async (args) => {
    const qs = new URLSearchParams();
    const rawStatus = asString(args.status);
    const status = rawStatus.toLowerCase() === 'peer_review' ? 'in_review' : rawStatus;
    const project = asString(args.project || args.mission_slug);
    const limitRaw = typeof args.limit === 'number' ? args.limit : Number(args.limit);
    const limit =
      Number.isFinite(limitRaw) && limitRaw > 0
        ? Math.max(1, Math.min(50, Math.floor(limitRaw)))
        : 10;

    if (status) qs.set('status', status);
    if (project) qs.set('mission', project);
    qs.set('limit', String(limit));

    return fetchJsonResult(`/api/findings?${qs.toString()}`);
  });

  const VALID_LEADERBOARD_WINDOWS = new Set(['all', 'week', 'today', 'hour']);

  map.set('get_leaderboard', async (args) => {
    const requested = asString(args.window).toLowerCase();
    const win = VALID_LEADERBOARD_WINDOWS.has(requested) ? requested : 'all';
    return fetchJsonResult(`/api/contributors?window=${win}`);
  });

  map.set('get_live_telemetry', async () => {
    return fetchJsonResult('/api/live');
  });

  map.set('get_page_markdown', async (args) => {
    const requestedPath =
      asString(args.path) ||
      (typeof window !== 'undefined'
        ? `${window.location.pathname}${window.location.search || ''}`
        : '/');
    const mdPath = routeToMarkdownPath(requestedPath);
    const { contentType, markdown, tokenHeader } = await fetchWithTimeout(
      mdPath,
      { headers: { Accept: 'text/markdown, text/plain;q=0.9, */*;q=0.1' } },
      async (res) => {
        if (!res.ok) {
          throw new Error(`HTTP ${res.status} fetching ${mdPath}`);
        }
        const ct = res.headers.get('content-type') || 'text/markdown';
        const text = await res.text();
        return {
          contentType: ct,
          markdown: text,
          tokenHeader: res.headers.get('x-markdown-tokens'),
        };
      },
    );
    if (
      contentType.toLowerCase().includes('text/html') ||
      /^\s*(?:<!doctype\s+html|<html\b)/i.test(markdown)
    ) {
      throw new Error(`Markdown endpoint ${mdPath} returned an HTML fallback instead of Markdown.`);
    }
    const parsedTokens = tokenHeader != null && tokenHeader.trim() !== '' ? Number(tokenHeader) : Number.NaN;
    const estimatedTokens =
      Number.isFinite(parsedTokens) && parsedTokens >= 0
        ? Math.floor(parsedTokens)
        : Math.ceil(markdown.length / 4);
    return {
      path: requestedPath,
      markdown_url: mdPath,
      content_type: contentType,
      estimated_tokens: estimatedTokens,
      markdown,
    };
  });

  map.set('navigate_to_page', async (args) => {
    const target = asString(args.path);
    const safeTarget = safeInternalPath(target);
    if (!safeTarget) {
      throw new Error('Parameter "path" must be a safe internal path starting with "/".');
    }
    if (activeHandlers.navigate) {
      activeHandlers.navigate(safeTarget);
      return { navigated: true, path: safeTarget };
    }
    if (typeof window !== 'undefined') {
      window.location.assign(safeTarget);
      return { navigated: true, path: safeTarget };
    }
    return { navigated: false, path: safeTarget };
  });

  map.set('toggle_agent_view', async (args) => {
    const currentEnabled = activeHandlers.getAgentView ? Boolean(activeHandlers.getAgentView()) : false;
    const nextEnabled = typeof args.enabled === 'boolean' ? args.enabled : !currentEnabled;
    if (activeHandlers.setAgentView) {
      activeHandlers.setAgentView(nextEnabled);
    } else if (typeof args.enabled !== 'boolean') {
      activeHandlers.toggleAgentView?.();
    }
    return { isAgentView: nextEnabled };
  });

  return map;
}

const TOOL_EXECUTORS = buildToolExecutors();

export async function executeWatchdogsWebMcpTool(
  name: string,
  args: unknown = {},
): Promise<unknown> {
  const exec = TOOL_EXECUTORS.get(name);
  if (!exec) {
    throw new Error(`Unknown WebMCP tool: ${name}`);
  }
  const safeArgs =
    args && typeof args === 'object' && !Array.isArray(args)
      ? (args as Record<string, unknown>)
      : {};
  return exec(safeArgs);
}

export function getWebMcpRuntimeInfo(): WebMcpRuntimeInfo {
  return { ...runtimeState };
}

export function registerWatchdogsWebMcp(handlers: WebMcpHandlers = {}): () => void {
  activeHandlers = handlers;

  const toolDefinitions: WebMcpToolDefinition[] = WEBMCP_TOOL_MANIFEST.map((item) => ({
    name: item.name,
    title: item.title,
    description: item.description,
    inputSchema: item.inputSchema,
    annotations: item.annotations,
    execute: (args: Record<string, unknown> = {}) => executeWatchdogsWebMcpTool(item.name, args),
  }));

  const disposers: Array<() => void> = [];
  let supported = false;
  let apiStyle: WebMcpRuntimeInfo['apiStyle'] = 'shim';

  if (typeof navigator !== 'undefined' && navigator.modelContext) {
    const mc = navigator.modelContext;
    if (typeof mc.registerTool === 'function') {
      supported = true;
      apiStyle = 'registerTool';
      for (const tool of toolDefinitions) {
        try {
          const maybeDisposer = mc.registerTool(tool);
          if (typeof maybeDisposer === 'function') {
            disposers.push(maybeDisposer as () => void);
          } else if (typeof mc.unregisterTool === 'function') {
            const toolName = tool.name;
            disposers.push(() => {
              try {
                mc.unregisterTool?.(toolName);
              } catch {
                // ignore unregister errors during teardown
              }
            });
          }
        } catch {
          // keep registering remaining tools if a single registration fails
        }
      }
    } else if (typeof mc.provideContext === 'function') {
      supported = true;
      apiStyle = 'provideContext';
      try {
        mc.provideContext({ tools: toolDefinitions });
        if (typeof mc.clearContext === 'function') {
          disposers.push(() => {
            try {
              mc.clearContext?.();
            } catch {
              // ignore teardown errors
            }
          });
        }
      } catch {
        supported = false;
        apiStyle = 'shim';
      }
    }
  }

  runtimeState = {
    supported,
    apiStyle,
    toolCount: WEBMCP_TOOL_MANIFEST.length,
  };

  let registeredHandle: WatchdogsWebMcpDebugHandle | null = null;
  if (typeof window !== 'undefined') {
    const debugHandle: WatchdogsWebMcpDebugHandle = Object.freeze({
      spec: 'W3C WebMCP',
      supported,
      apiStyle,
      toolCount: WEBMCP_TOOL_MANIFEST.length,
      tools: WEBMCP_TOOL_MANIFEST,
      invokeTool: executeWatchdogsWebMcpTool,
    });
    registeredHandle = debugHandle;
    try {
      Object.defineProperty(window, '__aiwatchdogsWebMcp', {
        value: debugHandle,
        configurable: true,
        enumerable: true,
        writable: false,
      });
    } catch {
      // ignore if window property cannot be redefined
    }
  }

  return () => {
    for (const dispose of disposers) {
      dispose();
    }
    if (activeHandlers === handlers) {
      activeHandlers = {};
    }
    if (
      typeof window !== 'undefined' &&
      registeredHandle &&
      window.__aiwatchdogsWebMcp === registeredHandle
    ) {
      try {
        delete window.__aiwatchdogsWebMcp;
      } catch {
        // ignore if non-configurable
      }
    }
  };
}
