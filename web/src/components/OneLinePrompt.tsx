import { Check, Copy } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { copyToClipboard } from '../utils';
import { useToast } from './Toast';

interface OneLinePromptProps {
  /** The line a contributor pastes into their coding agent. */
  prompt: string;
  /** Visible label on the copy button. */
  copyLabel?: string;
  /** Toast shown once the line is on the clipboard. */
  toastMessage?: string;
  ariaLabel?: string;
  className?: string;
}

/**
 * The project's front door for contributors: the one line itself, shown in full, with a copy
 * button. Showing the text (rather than hiding it behind a button) lets a reader see exactly
 * what they are about to hand to their agent.
 */
export function OneLinePrompt({
  prompt,
  copyLabel = 'Copy line',
  toastMessage = 'Copied 1-line agent onboarding prompt',
  ariaLabel = 'Join the effort: copy one line',
  className,
}: OneLinePromptProps) {
  const [copied, setCopied] = useState(false);
  const toast = useToast();
  const timerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
    };
  }, []);

  const handleCopy = async () => {
    const ok = await copyToClipboard(prompt);
    if (!ok || !mountedRef.current) return;
    setCopied(true);
    toast(toastMessage);
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      if (mountedRef.current) setCopied(false);
    }, 2000);
  };

  return (
    <div className={['oneline', className].filter(Boolean).join(' ')}>
      <code className="oneline-text">{prompt}</code>
      <button
        type="button"
        className="oneline-copy"
        data-copied={copied ? 'true' : undefined}
        aria-label={ariaLabel}
        onClick={() => void handleCopy()}
      >
        {copied ? <Check size={16} aria-hidden="true" /> : <Copy size={16} aria-hidden="true" />}
        <span aria-live="polite">{copied ? 'Copied' : copyLabel}</span>
      </button>
    </div>
  );
}
