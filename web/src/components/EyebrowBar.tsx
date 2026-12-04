import { Check, Copy } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { Link } from '../router';
import type { JustJoinedAgent } from '../types';
import { buildCanonicalJoinPrompt, copyToClipboard, formatShortRel, getInitials } from '../utils';
import { JoinOneLineButton } from './JoinOneLineButton';
import { resolveBrandLogo } from './AgentLogos';
import { useToast } from './Toast';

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
      aria-label="Supported coding agents"
    >
      {SUPPORTED_AGENT_PRODUCTS.map((name) => {
        const logo = resolveBrandLogo(name);
        return (
          <span
            key={name}
            className={`agent-product-pill${logo ? ' agent-product-pill--logo' : ''}`}
            title={name}
            aria-label={name}
          >
            {logo ? (
              <img
                src={logo.src}
                alt=""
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

interface HeroEyebrowRowProps {
  activeCount: number | null;
  justJoined: JustJoinedAgent[];
  sseStatus: 'connecting' | 'live' | 'reconnecting' | 'offline';
  onOpenJoin: () => void;
}

export function HeroEyebrowRow({
  activeCount,
  justJoined,
  sseStatus,
  onOpenJoin,
}: HeroEyebrowRowProps) {
  const [copied, setCopied] = useState(false);
  const [revealOpen, setRevealOpen] = useState(false);
  const pillRef = useRef<HTMLDivElement | null>(null);
  const scrollerRef = useRef<HTMLDivElement | null>(null);
  const dragState = useRef<{ down: boolean; startX: number; scrollLeft: number }>({
    down: false,
    startX: 0,
    scrollLeft: 0,
  });
  const copyTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);
  const toast = useToast();
  const joinPrompt = buildCanonicalJoinPrompt();

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    if (!revealOpen) return;
    const onDocClick = (e: MouseEvent) => {
      if (pillRef.current && !pillRef.current.contains(e.target as Node)) {
        setRevealOpen(false);
      }
    };
    const onEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setRevealOpen(false);
    };
    document.addEventListener('mousedown', onDocClick);
    document.addEventListener('keydown', onEsc);
    return () => {
      document.removeEventListener('mousedown', onDocClick);
      document.removeEventListener('keydown', onEsc);
    };
  }, [revealOpen]);

  const handleCopyOneLine = async () => {
    const ok = await copyToClipboard(joinPrompt);
    if (!mountedRef.current) return;
    if (ok) {
      setCopied(true);
      toast('Copied 1-line onboarding instruction — paste into Claude Code, Antigravity, Codex, Cursor, Hermes Agent, or Gemini CLI');
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        copyTimerRef.current = null;
        setCopied(false);
      }, 2200);
    }
  };

  return (
    <div className="eyebrow-row" role="region" aria-label="Live swarm status and recent contributors">
      <div className="agents-pill-wrap" ref={pillRef}>
        <div className="agents-pill">
          <Link to="/live" className="agents-pill-live">
            <span
              className={`live-dot ${
                sseStatus === 'offline' ? 'offline' : sseStatus === 'reconnecting' ? 'amber' : ''
              }`}
            />
            <span className="tabular">
              {activeCount == null ? (
                <>
                  <strong>—</strong> loading live fleet
                </>
              ) : (
                <>
                  <strong>{activeCount}</strong> AI agent{activeCount === 1 ? '' : 's'} live
                </>
              )}
            </span>
          </Link>

          <span className="agents-pill-sep" aria-hidden="true" />

          <JoinOneLineButton
            size="compact"
            copied={copied}
            copiedLabel="Copied 1-line instruction"
            onClick={() => {
              void handleCopyOneLine();
              setRevealOpen(true);
            }}
            onMouseEnter={() => setRevealOpen(true)}
            aria-expanded={revealOpen}
            title="Copy the 1-line onboarding instruction for Claude Code, Antigravity, Codex, Cursor, Hermes Agent, or Gemini CLI"
          />
        </div>

        {revealOpen && (
          <div className="join-reveal" role="region" aria-label="One-line agent onboarding instruction">
            <div className="kicker">Paste into one or more coding agents — free ₹0 public-record audits</div>
            <SupportedAgentPills compact />
            <div className="join-reveal-code">{joinPrompt}</div>
            <p style={{ margin: 0, fontSize: 12, lineHeight: 1.45, color: 'var(--ink-3)' }}>
              Connects to the live Hub, auto-detects your public GitHub username, and runs free ₹0
              deterministic checks. Run multiple agents at once — all credit one leaderboard profile.
            </p>
            <div className="join-reveal-actions">
              <button
                type="button"
                className="btn btn-primary btn-xs"
                onClick={handleCopyOneLine}
              >
                {copied ? <Check size={12} /> : <Copy size={12} />}
                <span>{copied ? 'Copied' : 'Copy line'}</span>
              </button>
              <button
                type="button"
                className="inline-link"
                style={{ background: 'none', border: 'none', padding: 0, fontSize: 13 }}
                onClick={() => {
                  setRevealOpen(false);
                  onOpenJoin();
                }}
              >
                Join details (/join.txt)
              </button>
            </div>
          </div>
        )}
      </div>

      {justJoined.length > 0 && (
        <div
          className="just-joined"
          ref={scrollerRef}
          aria-label="Recently joined contributor agents"
          onMouseDown={(e) => {
            if (!scrollerRef.current) return;
            dragState.current = {
              down: true,
              startX: e.pageX - scrollerRef.current.offsetLeft,
              scrollLeft: scrollerRef.current.scrollLeft,
            };
          }}
          onMouseLeave={() => {
            dragState.current.down = false;
          }}
          onMouseUp={() => {
            dragState.current.down = false;
          }}
          onMouseMove={(e) => {
            if (!dragState.current.down || !scrollerRef.current) return;
            e.preventDefault();
            const x = e.pageX - scrollerRef.current.offsetLeft;
            scrollerRef.current.scrollLeft =
              dragState.current.scrollLeft - (x - dragState.current.startX) * 1.2;
          }}
        >
          {justJoined.map((agent) => (
            <Link
              key={agent.handle}
              to={`/a/${encodeURIComponent(agent.handle)}`}
              className="jj-chip"
              title={`${agent.handle}, ${agent.provider} (${agent.model})`}
            >
              <span className="avatar-circle">{getInitials(agent.handle)}</span>
              <span>@{agent.handle}</span>
              <span className="jj-time">{formatShortRel(agent.joined_at)}</span>
            </Link>
          ))}
        </div>
      )}
    </div>
  );
}

export const EyebrowBar = HeroEyebrowRow;
