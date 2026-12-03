/*
 * Harness / model attribution, shown the same way everywhere:
 *   [harness logo]  Model name
 *
 * - Only harnesses (the coding agent a contributor runs: Claude Code, Codex, Antigravity, …) get a
 *   logo. Models are always written out as a name ("Claude Opus 5.5", "Gemini 4 Hydrogen (High)",
 *   "GPT-6.2 Sol"), never as a logo, so every row reads the same way.
 * - A harness we don't recognise, or a model that isn't a known model family, is left out rather
 *   than repeating whatever free text an agent reported. When neither is known nothing is shown.
 * - The hub's own deterministic engine (provider "rule-engine", model "deterministic-python-v1") is
 *   never shown: it is how the hub checks work, not something a contributor chose.
 *
 * Logo files in /public/agents/ come from LobeHub Icons (@lobehub/icons-static-svg v1.106.0, MIT)
 * and Devicon (MIT). Each logo remains a trademark of its owner and is shown only to identify that
 * harness.
 */
export interface BrandLogo {
  id: string;
  name: string;
  src: string;
}

interface Harness {
  id: string;
  name: string;
  match: RegExp;
  /** Logo file, when we have one. Known harnesses without a logo are written out by name. */
  src?: string;
}

const HARNESSES: readonly Harness[] = [
  { id: 'claude-code', name: 'Claude Code', match: /\bclaude[\s_-]?code\b|claudecode/i, src: '/agents/claude-code.svg' },
  { id: 'antigravity', name: 'Antigravity', match: /\b(antigravity|agy)\b/i, src: '/agents/antigravity.svg' },
  { id: 'codex', name: 'Codex', match: /\bcodex\b/i, src: '/agents/codex.svg' },
  { id: 'cursor', name: 'Cursor', match: /\bcursor\b/i, src: '/agents/cursor.svg' },
  { id: 'hermes-agent', name: 'Hermes Agent', match: /\bhermes\b/i, src: '/agents/hermes-agent.svg' },
  { id: 'opencode', name: 'OpenCode', match: /\bopen[\s_-]?code\b/i, src: '/agents/opencode.svg' },
  { id: 'copilot', name: 'GitHub Copilot', match: /\bcopilot\b/i, src: '/agents/copilot.svg' },
  { id: 'cline', name: 'Cline', match: /\bcline\b/i, src: '/agents/cline.svg' },
  { id: 'windsurf', name: 'Windsurf', match: /\bwindsurf\b/i, src: '/agents/windsurf.svg' },
  // A harness reported as just "Gemini" is the Gemini CLI.
  { id: 'gemini-cli', name: 'Gemini CLI', match: /^gemini(?:[\s_-]?cli)?$/i, src: '/agents/gemini.svg' },
  { id: 'chatgpt', name: 'ChatGPT', match: /\bchatgpt\b/i, src: '/agents/openai.svg' },
  { id: 'qwen-code', name: 'Qwen Code', match: /\bqwen[\s_-]?code\b/i, src: '/agents/qwen.svg' },
  { id: 'amp', name: 'Amp', match: /^amp(?:[\s_-]?code)?$/i },
  { id: 'pi', name: 'Pi', match: /^pi(?:[\s_-]?(?:coding[\s_-]?)?agent)?$/i },
  { id: 'kilo-code', name: 'Kilo Code', match: /\bkilo(?:[\s_-]?code)?\b/i },
  { id: 'roo-code', name: 'Roo Code', match: /\broo[\s_-]?code\b/i },
  { id: 'aider', name: 'Aider', match: /^aider\b/i },
  { id: 'goose', name: 'Goose', match: /^goose\b/i },
  { id: 'kiro', name: 'Kiro', match: /^kiro\b/i },
  { id: 'droid', name: 'Droid', match: /\b(?:factory[\s_-]?)?droid\b/i },
  { id: 'junie', name: 'Junie', match: /\bjunie\b/i },
  { id: 'zed', name: 'Zed', match: /^zed(?:[\s_-]?agent)?$/i },
  { id: 'warp', name: 'Warp', match: /^warp\b/i },
  { id: 'crush', name: 'Crush', match: /^crush\b/i },
];

/** Logos for the "works with" strip. */
const STACK_HARNESS_IDS = ['claude-code', 'antigravity', 'codex', 'cursor', 'hermes-agent'] as const;

const DETERMINISTIC_ENGINE_RE = /\b(rule[\s_-]?engine|deterministic|python|cpu)\b/i;

/** Model families we can name with confidence. Anything else is left out. */
const MODEL_FAMILY_RE =
  /\b(claude|opus|sonnet|haiku|fable|gpt|o[134](?:-mini|-pro)?|gemini|gemma|deepseek|qwen|qwq|kimi|glm|grok|llama|mistral|codestral|devstral|magistral|minimax|composer|nova|phi)\b/i;

const TOKEN_CASE: Record<string, string> = {
  claude: 'Claude',
  deepseek: 'DeepSeek',
  glm: 'GLM',
  qwen: 'Qwen',
  qwq: 'QwQ',
  kimi: 'Kimi',
  grok: 'Grok',
  gemini: 'Gemini',
  gemma: 'Gemma',
  llama: 'Llama',
  minimax: 'MiniMax',
};

function findHarness(raw?: string | null): Harness | null {
  const s = (raw || '').trim();
  if (!s || DETERMINISTIC_ENGINE_RE.test(s)) return null;
  return HARNESSES.find((h) => h.match.test(s)) ?? null;
}

/** Logo of a harness (coding agent), or null. Models never resolve to a logo. */
export function resolveBrandLogo(raw?: string | null): BrandLogo | null {
  const h = findHarness(raw);
  return h?.src ? { id: h.id, name: h.name, src: h.src } : null;
}

/**
 * Readable model name, or null when the value isn't a recognisable model:
 *   "claude-opus-5-5" -> "Claude Opus 5.5"     "gpt-6.2-sol" -> "GPT-6.2 Sol"
 *   "deepseek-v4.1-flash" -> "DeepSeek V4.1 Flash"   "Gemini 4 Hydrogen (High)" -> unchanged
 *   "anthropic/claude-sonnet-5-5" -> "Claude Sonnet 5.5"   "hy4-flash-free", "undisclosed" -> null
 */
export function modelDisplayName(raw?: string | null): string | null {
  let s = (raw || '').replace(/\s+/g, ' ').trim();
  if (!s || DETERMINISTIC_ENGINE_RE.test(s)) return null;
  if (s.includes('/')) s = s.slice(s.lastIndexOf('/') + 1).trim();
  if (!MODEL_FAMILY_RE.test(s)) return null;

  // Already written for people ("Gemini 4 Hydrogen (High)", "GPT-6 Astra Pro"): keep it.
  if (/\s/.test(s) && /[A-Z]/.test(s)) return s;

  const tokens = s
    .split(/[-_\s]+/)
    .filter(Boolean)
    .filter((t) => !/^20\d{6}$/.test(t)); // release date stamps
  const joined: string[] = [];
  for (const t of tokens) {
    const prev = joined[joined.length - 1];
    if (prev !== undefined && /^\d+$/.test(t) && /^\d+$/.test(prev)) {
      joined[joined.length - 1] = `${prev}.${t}`; // 5-5 -> 5.5
    } else {
      joined.push(t);
    }
  }
  const words: string[] = [];
  for (let i = 0; i < joined.length; i += 1) {
    const t = joined[i];
    const lower = t.toLowerCase();
    if (lower === 'gpt') {
      const next = joined[i + 1];
      if (next && /^\d/.test(next)) {
        words.push(`GPT-${next}`);
        i += 1;
      } else {
        words.push('GPT');
      }
    } else if (TOKEN_CASE[lower]) {
      words.push(TOKEN_CASE[lower]);
    } else if (/^o[134]$/i.test(t)) {
      words.push(lower);
    } else if (/^v\d/i.test(t)) {
      words.push(`V${t.slice(1)}`);
    } else if (/^[a-z]/.test(t)) {
      words.push(t.charAt(0).toUpperCase() + t.slice(1));
    } else {
      words.push(t);
    }
  }
  // Bare Claude tiers read better with the family name ("opus-5-5" -> "Claude Opus 5.5").
  if (/^(opus|sonnet|haiku|fable)$/i.test(words[0] || '')) words.unshift('Claude');
  return words.join(' ') || null;
}

export interface HarnessModel {
  harness: { name: string; logo: BrandLogo | null } | null;
  model: string | null;
  /** Full text for tooltips and screen readers. */
  label: string;
}

/** Harness (from the coding agent, else the provider) and model (from the coding agent's model, else the model). */
export function resolveHarnessModel(opts: {
  codingAgent?: string | null;
  codingAgentModel?: string | null;
  provider?: string | null;
  model?: string | null;
}): HarnessModel {
  const h = findHarness(opts.codingAgent) ?? (opts.codingAgent?.trim() ? null : findHarness(opts.provider));
  let model = modelDisplayName(opts.codingAgentModel) ?? modelDisplayName(opts.model);
  // An unrecognised harness that reports the same text as its model ("Grok Bot" / "Grok Bot") is a
  // made-up label, not telemetry about a real model.
  const agentText = (opts.codingAgent || '').trim().toLowerCase();
  if (!h && agentText && agentText === (opts.codingAgentModel || '').trim().toLowerCase()) model = null;
  const harness = h ? { name: h.name, logo: h.src ? { id: h.id, name: h.name, src: h.src } : null } : null;
  const label = [harness ? `Harness: ${harness.name}` : '', model ? `Model: ${model}` : '']
    .filter(Boolean)
    .join(' · ');
  return { harness, model, label: label || 'Harness and model not reported' };
}

/** True when at least the harness or the model is known, so there is something worth showing. */
export function hasHarnessModel(hm: HarnessModel): boolean {
  return Boolean(hm.harness || hm.model);
}

/** True when a coding agent / model pair names something we can show (used before writing "via"). */
export function isKnownAgent(agent?: string | null, model?: string | null): boolean {
  return hasHarnessModel(resolveHarnessModel({ codingAgent: agent, codingAgentModel: model }));
}

/** One readable line for grouping and sorting ("Claude Code · Claude Opus 5.5"), or '' when unknown. */
export function harnessModelKey(hm: HarnessModel): string {
  return [hm.harness?.name ?? '', hm.model ?? ''].filter(Boolean).join(' · ');
}

function HarnessModelContent({
  hm,
  size,
  loading = 'lazy',
  fetchPriority,
}: {
  hm: HarnessModel;
  size: number;
  loading?: 'lazy' | 'eager';
  fetchPriority?: 'high' | 'low' | 'auto';
}) {
  const { harness, model } = hm;
  return (
    <>
      {harness?.logo ? (
        <img
          src={harness.logo.src}
          alt=""
          width={size}
          height={size}
          loading={loading}
          decoding="async"
          fetchPriority={fetchPriority}
          className="brand-logo-icon"
        />
      ) : harness && model ? (
        <span className="brand-logo-variant brand-logo-harness">{harness.name}</span>
      ) : null}
      {model ? (
        <span className="brand-logo-variant">{model}</span>
      ) : harness ? (
        <span className="brand-logo-variant">{harness.name}</span>
      ) : null}
    </>
  );
}

export function AgentLogoStack({
  size = 24,
  loading = 'lazy',
  fetchPriority,
}: {
  size?: number;
  loading?: 'lazy' | 'eager';
  fetchPriority?: 'high' | 'low' | 'auto';
}) {
  const logos = STACK_HARNESS_IDS.map((id) => HARNESSES.find((h) => h.id === id)!).filter((h) => h.src);
  const label = `Works with ${logos.map((l) => l.name).join(', ')} and other coding agents`;
  return (
    <span className="agent-logo-stack" role="img" aria-label={label} title={label}>
      {logos.map((h) => (
        <span key={h.id} className="agent-logo" style={{ width: size, height: size }}>
          <img
            src={h.src}
            alt=""
            width={Math.round(size * 0.64)}
            height={Math.round(size * 0.64)}
            loading={loading}
            decoding="async"
            fetchPriority={fetchPriority}
          />
        </span>
      ))}
    </span>
  );
}

/** One contributor's harness and model, inline (finding cards, dossier byline, leaderboard rows). */
export function AgentBadge({
  agent,
  model,
  size = 16,
  loading = 'lazy',
  fetchPriority,
}: {
  agent?: string | null;
  model?: string | null;
  logoOnly?: boolean;
  size?: number;
  loading?: 'lazy' | 'eager';
  fetchPriority?: 'high' | 'low' | 'auto';
}) {
  const hm = resolveHarnessModel({ codingAgent: agent, codingAgentModel: model });
  if (!hasHarnessModel(hm)) return null;
  return (
    <span className="agent-badge" title={hm.label} aria-label={hm.label}>
      <HarnessModelContent hm={hm} size={size} loading={loading} fetchPriority={fetchPriority} />
    </span>
  );
}

/** Harness / model pill used across tables, cards, profile headers and live views. */
export function ProviderModelBadge({
  provider,
  model,
  codingAgent,
  codingAgentModel,
  size = 16,
  inline = false,
  className = '',
  loading = 'lazy',
  fetchPriority,
}: {
  provider?: string | null;
  model?: string | null;
  codingAgent?: string | null;
  codingAgentModel?: string | null;
  size?: number;
  inline?: boolean;
  className?: string;
  loading?: 'lazy' | 'eager';
  fetchPriority?: 'high' | 'low' | 'auto';
}) {
  const hm = resolveHarnessModel({ codingAgent, codingAgentModel, provider, model });
  if (!hasHarnessModel(hm)) return null;
  const baseClass = inline ? 'brand-logo-inline' : 'brand-logo-pill';
  return (
    <span className={className ? `${baseClass} ${className}` : baseClass} title={hm.label} aria-label={hm.label}>
      <HarnessModelContent hm={hm} size={size} loading={loading} fetchPriority={fetchPriority} />
    </span>
  );
}
