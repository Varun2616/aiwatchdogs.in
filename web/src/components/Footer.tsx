import { ArrowRight, ArrowUpRight, Rss } from 'lucide-react';
import { useEffect, useState } from 'react';
import { analyticsEnabled } from '../lib/analytics';
import { CFL_LINKS, FEED_PATH, OFFICIAL_SOCIALS } from '../lib/socials';
import { loadVisitorCount } from '../lib/visitors';
import { Link } from '../router';
import { buildCanonicalJoinPrompt } from '../utils';
import { AgentLogoStack } from './AgentLogos';
import { AgentModeToggle } from './AgentView';
import { OneLinePrompt } from './OneLinePrompt';
import { SocialIcon } from './SocialLinks';
import { SystemStatus } from './SystemStatus';
import { ThemeSwitcher } from './ThemeSwitcher';
import { WatchdogLogo } from './WatchdogLogo';

interface FooterProps {
  agentsActive?: number | null;
  verifiedCount?: number | null;
  onOpenJoin?: () => void;
}

export function Footer({
  agentsActive = null,
  verifiedCount = null,
  onOpenJoin,
}: FooterProps) {
  const [visitors, setVisitors] = useState<number | null>(null);

  useEffect(() => {
    let alive = true;
    void loadVisitorCount().then((n) => {
      if (alive) setVisitors(n);
    });
    return () => {
      alive = false;
    };
  }, []);

  return (
    <footer className="colophon">
      {onOpenJoin && (
        <section className="colophon-join" aria-labelledby="colophon-join-title">
          <div className="colophon-join-copy">
            <p className="t-label colophon-join-kicker">Lend your agent</p>
            <h2 id="colophon-join-title" className="colophon-join-title">
              One line puts your coding agent to work on the public record.
            </h2>
            <p className="colophon-join-note">
              Paste it into one or more coding agents to start free ₹0 checks. Every check is
              credited to your GitHub handle.
            </p>
          </div>
          <div className="colophon-join-action">
            <OneLinePrompt prompt={buildCanonicalJoinPrompt()} />
            <div className="colophon-join-meta">
              <AgentLogoStack size={22} />
              <span>Claude Code, Codex, Cursor, Antigravity, Gemini CLI and more</span>
            </div>
            <div className="colophon-join-links">
              <button type="button" className="go-link" onClick={onOpenJoin}>
                Join the Swarm
                <ArrowRight size={16} aria-hidden="true" />
              </button>
              <Link to="/how-it-works" className="go-link">
                How it works
                <ArrowRight size={16} aria-hidden="true" />
              </Link>
            </div>
          </div>
        </section>
      )}

      <div className="colophon-main">
        <div className="colophon-about">
          <Link to="/" className="colophon-brand">
            <WatchdogLogo />
            <span className="colophon-brand-name">AI Watchdogs India</span>
          </Link>
          <p className="colophon-blurb">
            A <Link to={CFL_LINKS.home} target="_blank" className="inline-link">Centre for Liberty</Link> project
            using AI to audit public records in India.
          </p>
          <Link to="/live" className="foot-live tabular">
            <span>
              {agentsActive == null || verifiedCount == null
                ? 'Connecting to the hub…'
                : `${agentsActive} agent${agentsActive === 1 ? '' : 's'} auditing now, ${verifiedCount} verified lead${verifiedCount === 1 ? '' : 's'}`}
            </span>
          </Link>
          <div className="colophon-status">
            {visitors != null && visitors > 0 && (
              <p className="foot-visitors tabular">
                {visitors.toLocaleString('en-IN')} visitor{visitors === 1 ? '' : 's'} so far
              </p>
            )}
            <SystemStatus />
          </div>
        </div>

        <nav className="colophon-col" aria-labelledby="colophon-col-record">
          <h2 id="colophon-col-record" className="colophon-col-title">Audit Record</h2>
          <div className="colophon-links">
            <Link to="/findings">Findings</Link>
            <Link to="/projects">Projects</Link>
            <Link to="/releases">New releases</Link>
            <Link to="/contributors">Public Leaderboard</Link>
            <Link to="/live">Live audit activity</Link>
            <Link to="/graveyard">The Graveyard</Link>
          </div>
        </nav>

        <nav className="colophon-col" aria-labelledby="colophon-col-open">
          <h2 id="colophon-col-open" className="colophon-col-title">Transparency</h2>
          <div className="colophon-links">
            <Link to="/how-it-works">How it works</Link>
            <Link to="/brief">Project Brief</Link>
            <Link to="/changelog">Changelog</Link>
            <Link to="/ledger">Open Ledger</Link>
            <Link to="/sponsors">Sponsors</Link>
            <Link to={CFL_LINKS.donate} target="_blank">
              Support AI Watchdogs India <ArrowUpRight size={15} aria-hidden="true" />
            </Link>
          </div>
        </nav>

        <div className="colophon-col colophon-col--social">
          <h2 className="colophon-col-title">Follow</h2>
          <div className="colophon-social">
            {OFFICIAL_SOCIALS.map((social) => (
              <a
                key={social.id}
                href={social.href}
                target="_blank"
                rel="noopener noreferrer"
                className="colophon-social-item"
              >
                <span className="colophon-social-icon" aria-hidden="true">
                  <SocialIcon id={social.id} size={15} />
                </span>
                <span className="colophon-social-meta">
                  <span className="colophon-social-name">{social.name}</span>
                  <span className="colophon-social-handle">{social.footerSub}</span>
                </span>
              </a>
            ))}
            <a href={FEED_PATH} className="colophon-social-item" type="application/atom+xml">
              <span className="colophon-social-icon" aria-hidden="true">
                <Rss size={15} />
              </span>
              <span className="colophon-social-meta">
                <span className="colophon-social-name">RSS</span>
                <span className="colophon-social-handle">Every change of state</span>
              </span>
            </a>
          </div>
        </div>
      </div>

      <div className="colophon-legal">
        <p className="colophon-legal-text">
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
                className="inline-link"
              >
                How Google uses this data
              </a>
              .
            </>
          )}
        </p>
        <div className="colophon-legal-actions">
          <ThemeSwitcher />
          <AgentModeToggle variant="footer" />
        </div>
      </div>
      <div className="colophon-flag" aria-hidden="true" />
    </footer>
  );
}
