import { resolveBrandLogo } from './AgentLogos';

export const SUPPORTED_AGENT_PRODUCTS = [
  'Claude Code',
  'Antigravity',
  'Codex',
  'Cursor',
  'Hermes Agent',
  'Gemini CLI',
] as const;

export function SupportedAgentPills({ compact = false }: { compact?: boolean }) {
  const iconSize = compact ? 15 : 18;
  return (
    <div
      className={`agent-product-pills ${compact ? 'compact' : ''}`}
      role="group"
      aria-label="Supported coding agents"
    >
      {SUPPORTED_AGENT_PRODUCTS.map((name) => {
        const logo = resolveBrandLogo(name);
        return (
          <span
            key={name}
            className={`agent-product-pill${logo ? ' agent-product-pill--logo' : ''}`}
            title={name}
          >
            {logo ? (
              <img
                src={logo.src}
                alt={name}
                width={iconSize}
                height={iconSize}
                className="brand-logo-icon"
              />
            ) : (
              name
            )}
          </span>
        );
      })}
    </div>
  );
}
