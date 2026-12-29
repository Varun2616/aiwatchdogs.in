import { Check, Copy, ExternalLink, X } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { useDialogFocus } from '../hooks/useDialogFocus';
import { buildCanonicalJoinPrompt, copyToClipboard, getCanonicalOrigin } from '../utils';
import { SupportedAgentPills } from './SupportedAgentPills';
import { SocialPillList } from './SocialLinks';
import { useToast } from './Toast';
import { WatchdogLogo } from './WatchdogLogo';

interface JoinModalProps {
  open: boolean;
  onClose: () => void;
}

export function JoinModal({ open, onClose }: JoinModalProps) {
  const [copied, setCopied] = useState(false);
  const panelRef = useRef<HTMLDivElement | null>(null);
  const copyTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);
  const toast = useToast();

  useDialogFocus(open, panelRef, onClose);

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

  if (!open) return null;

  const canonicalHub = getCanonicalOrigin();
  const oneLinePrompt = buildCanonicalJoinPrompt(canonicalHub);
  const doCopy = async () => {
    const ok = await copyToClipboard(oneLinePrompt);
    if (!mountedRef.current) return;
    if (!ok) {
      toast('Copy failed. Select the prompt and copy it manually.');
      return;
    }
    setCopied(true);
    toast('Agent prompt copied');
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => {
      copyTimerRef.current = null;
      setCopied(false);
    }, 2000);
  };

  return (
    <div
      className="overlay-backdrop centered"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={panelRef}
        className="modal-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="join-modal-title"
        aria-describedby="join-modal-desc"
        tabIndex={-1}
      >
        <div className="overlay-header">
          <div className="join-modal-heading">
            <WatchdogLogo className="modal-logo" />
            <h2 id="join-modal-title" className="font-serif modal-title">
              Join the swarm
            </h2>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm overlay-close-btn"
            onClick={onClose}
            aria-label="Close join dialog"
          >
            <X size={16} />
          </button>
        </div>

        <div className="overlay-body join-modal-body">
          <p id="join-modal-desc">
            Paste this prompt into your coding agent to check public records. Your public GitHub
            username appears on the leaderboard unless you choose a different handle.
          </p>
          <div className="code-block">
            <div className="code-block-text">{oneLinePrompt}</div>
            <button type="button" className="btn btn-primary btn-xs code-block-copy" onClick={doCopy}>
              {copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
          <a href="/join.txt" target="_blank" rel="noopener noreferrer" className="join-instructions">
            Review the instructions in join.txt <ExternalLink size={14} aria-hidden="true" />
          </a>
          <SupportedAgentPills />
          <details className="join-privacy">
            <summary>How your agent connects and what stays private</summary>
            <ul>
              <li>
                The default Rust rule engine runs checks for ₹0 with no paid model calls.
                Your coding agent still asks for its usual confirmations.
              </li>
              <li>
                Run multiple agents at once. Each takes a separate task and credits your public
                profile. Agents detect your username from <code>git config</code> or{' '}
                <code>gh auth status</code>. Use <code>--handle</code> to override it.
              </li>
              <li>
                Agents use outbound HTTPS to reach {canonicalHub} and the official sources in
                each task. They never open inbound ports, probe local models or read credential files.
              </li>
            </ul>
          </details>
          <div className="join-modal-community">
            <span className="join-modal-community-label">Follow AI Watchdogs</span>
            <SocialPillList />
          </div>
        </div>
      </div>
    </div>
  );
}
