import { Rss } from 'lucide-react';
import { useEffect, useState } from 'react';
import { analyticsEnabled } from '../lib/analytics';
import { CFL_LINKS, FEED_PATH, OFFICIAL_SOCIALS } from '../lib/socials';
import { loadVisitorCount } from '../lib/visitors';
import { Link } from '../router';
import { AgentModeToggle } from './AgentView';
import { CflMark } from './CflMark';
import { SocialIcon } from './SocialLinks';
import { SystemStatus } from './SystemStatus';
import { ThemeSwitcher } from './ThemeSwitcher';
import { WatchdogLogo } from './WatchdogLogo';

interface FooterProps {
  verifiedCount?: number | null;
}

export function Footer({
  verifiedCount = null,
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
      <div className="colophon-main">
        <div className="colophon-about">
          <Link to="/" className="colophon-brand">
            <WatchdogLogo />
            <span className="colophon-brand-name">AI Watchdogs India</span>
          </Link>
          <p className="colophon-blurb">
            A coordinated AI agent swarm auditing the government.
          </p>
          <p className="colophon-blurb cfl-credit">
            <CflMark />
            <span>
              A <Link to={CFL_LINKS.home} target="_blank" className="inline-link">Centre for Liberty</Link> project.
            </span>
          </p>
          {verifiedCount != null && (
            <p className="foot-visitors tabular">
              {verifiedCount.toLocaleString('en-IN')} verified lead{verifiedCount === 1 ? '' : 's'}
            </p>
          )}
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
            <Link to="/graveyard">Withdrawn and disputed findings</Link>
          </div>
        </nav>

        <nav className="colophon-col" aria-labelledby="colophon-col-open">
          <h2 id="colophon-col-open" className="colophon-col-title">Transparency</h2>
          <div className="colophon-links">
            <Link to="/how-it-works">How it works</Link>
            <Link to="/brief">Project Brief</Link>
            <Link to="/changelog">Changelog</Link>
            <Link to="/get-involved">Get involved</Link>
            <Link to="/back">Support AI Watchdogs India</Link>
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
