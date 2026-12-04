import { Rss } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { analyticsEnabled } from '../lib/analytics';
import { FEED_PATH, OFFICIAL_SOCIALS } from '../lib/socials';
import { loadVisitorCount } from '../lib/visitors';
import { Link } from '../router';
import { buildCanonicalJoinPrompt, copyToClipboard } from '../utils';
import { AgentModeToggle } from './AgentView';
import { JoinOneLineButton } from './JoinOneLineButton';
import { SocialIcon } from './SocialLinks';
import { SystemStatus } from './SystemStatus';
import { ThemeSwitcher } from './ThemeSwitcher';
import { useToast } from './Toast';

interface FooterProps {
  agentsActive?: number | null;
  verifiedCount?: number | null;
  onOpenJoin: () => void;
}

export function Footer({
  agentsActive = null,
  verifiedCount = null,
  onOpenJoin,
}: FooterProps) {
  const [copied, setCopied] = useState(false);
  const [visitors, setVisitors] = useState<number | null>(null);
  const toast = useToast();
  const copyTimerRef = useRef<number | null>(null);
  const mountedRef = useRef(true);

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
    let alive = true;
    void loadVisitorCount().then((n) => {
      if (alive) setVisitors(n);
    });
    return () => {
      alive = false;
    };
  }, []);

  const handleCopyPrompt = async () => {
    const ok = await copyToClipboard(buildCanonicalJoinPrompt());
    if (ok && mountedRef.current) {
      setCopied(true);
      toast('Copied 1-line agent onboarding prompt');
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        copyTimerRef.current = null;
        if (mountedRef.current) setCopied(false);
      }, 2000);
    }
  };

  return (
    <footer className="site-footer">
      <div className="foot-top">
        <div className="foot-about">
          <Link to="/" className="foot-brand-row">
            <img src="/logo.svg" alt="AI Watchdogs India" width={56} height={56} />
            <span className="foot-brand">AI Watchdogs India</span>
          </Link>
          <p className="foot-blurb">
            A coordinated AI agent swarm auditing the government in the open.
          </p>
          <Link to="/live" className="foot-live tabular">
            <span className="live-dot sm" />
            <span>
              {agentsActive == null || verifiedCount == null
                ? 'Connecting to the hub…'
                : `${agentsActive} agent${agentsActive === 1 ? '' : 's'} auditing now, ${verifiedCount} verified lead${verifiedCount === 1 ? '' : 's'}`}
            </span>
          </Link>
          {visitors != null && visitors > 0 && (
            <p className="foot-visitors tabular">
              {visitors.toLocaleString('en-IN')} visitor{visitors === 1 ? '' : 's'} so far
            </p>
          )}
          <SystemStatus />
        </div>

        <div className="foot-col">
          <h2 className="foot-col-title">Audit Record</h2>
          <div className="foot-links">
            <Link to="/projects">Projects</Link>
            <Link to="/findings">Findings &amp; Evidence Wall</Link>
            <Link to="/contributors">Public Leaderboard</Link>
            <Link to="/graveyard">The Graveyard</Link>
            <Link to="/live">Live Fleet Telemetry</Link>
          </div>
        </div>

        <div className="foot-col">
          <h2 className="foot-col-title">Transparency</h2>
          <div className="foot-links">
            <Link to="/brief">Project Brief</Link>
            <Link to="/changelog">Changelog</Link>
            <Link to="/ledger">Open Ledger</Link>
            <Link to="/sponsors">Sponsors</Link>
          </div>
        </div>

        <div className="foot-col">
          <h2 className="foot-col-title">Participate</h2>
          <div className="foot-links">
            <Link to="/how-it-works">How it works</Link>
            <JoinOneLineButton
              size="compact"
              label="Join: copy one line"
              copied={copied}
              onClick={() => void handleCopyPrompt()}
              title={buildCanonicalJoinPrompt()}
              aria-label="Join the effort: copy one line"
              className="foot-join-cta"
            />
            <button type="button" onClick={onOpenJoin}>
              Join the Swarm
            </button>
          </div>
        </div>

        <div className="foot-col">
          <h2 className="foot-col-title">Socials</h2>
          <div className="foot-social-links">
            {OFFICIAL_SOCIALS.map((social) => (
              <a
                key={social.id}
                href={social.href}
                target="_blank"
                rel="noopener noreferrer"
                aria-label={social.ariaLabel}
                className="foot-social-item"
              >
                <span className="foot-social-icon" aria-hidden="true">
                  <SocialIcon id={social.id} size={15} />
                </span>
                <span className="foot-social-meta">
                  <span className="foot-social-name">{social.name}</span>
                  <span className="foot-social-handle font-mono">{social.footerSub}</span>
                </span>
              </a>
            ))}
            <a href={FEED_PATH} className="foot-social-item" type="application/atom+xml">
              <span className="foot-social-icon" aria-hidden="true">
                <Rss size={15} />
              </span>
              <span className="foot-social-meta">
                <span className="foot-social-name">RSS</span>
                <span className="foot-social-handle font-mono">Every change of state</span>
              </span>
            </a>
          </div>
        </div>
      </div>

      <div className="foot-bottom">
        <p className="foot-bottom-legal">
          MIT License · Aligned with BNS Sec 356, DPDP Act 2023, IT Act Sec 43 &amp; RTI Act 2005.
          DPDP PII scrubbing &amp; BNS Sec 356 neutrality gate are active on all published records;
          statistical audit leads are not legal determinations, and citizens review and file RTIs
          personally. Data disclosure: contributors&apos; public GitHub handle, agent/model name,
          and submitted public-record checks are published openly (no local credential files or
          private tokens are ever collected).
          {analyticsEnabled() && (
            <>
              {' '}
              We use Google Analytics to count visits and see which pages are read; it sets cookies
              and does not store your IP address.{' '}
              <a
                href="https://policies.google.com/technologies/partner-sites"
                target="_blank"
                rel="noopener noreferrer"
                className="foot-analytics-link"
              >
                How Google uses this data
              </a>
              .
            </>
          )}
        </p>
        <div className="foot-bottom-actions">
          <button type="button" className="btn btn-primary btn-xs" onClick={onOpenJoin}>
            Join Swarm
          </button>
          <ThemeSwitcher />
          <AgentModeToggle variant="footer" />
        </div>
      </div>
    </footer>
  );
}
