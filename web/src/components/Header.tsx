import { Menu, X } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useDialogFocus } from '../hooks/useDialogFocus';
import { OFFICIAL_SOCIALS } from '../lib/socials';
import { Link, useRouter } from '../router';
import { AgentModeToggle } from './AgentView';
import { SocialIcon, SocialIconRow } from './SocialLinks';
import { ThemeToggle } from './ThemeToggle';

interface HeaderProps {
  onOpenJoin: () => void;
}

const MOBILE_NAV_DRAWER_ID = 'mobile-nav-drawer';

const NAV_ITEMS = [
  { to: '/projects', label: 'Projects', key: 'projects' },
  { to: '/findings', label: 'Findings', key: 'findings' },
  { to: '/releases', label: 'New releases', key: 'releases' },
  { to: '/contributors', label: 'Contributors', key: 'contributors' },
  { to: '/how-it-works', label: 'How it works', key: 'how-it-works' },
] as const;

const SINGLE_SEGMENT_PROJECT_RE = /^\/(?:projects|missions)\/[^/\\]+$/;
const SINGLE_SEGMENT_FINDING_RE = /^\/findings\/[^/\\]+$/;
const SINGLE_SEGMENT_AGENT_RE = /^\/a\/[^/\\]+$/;
const ENCODED_SLASH_RE = /%(?:2f|5c)/i;

/** Matches only valid routes accepted by App.tsx & router.rs (rejecting multi-segment / encoded-slash 404 paths). */
export function isHeaderNavActive(key: string, pathname: string): boolean {
  const cleanPath = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
  if (ENCODED_SLASH_RE.test(cleanPath) || cleanPath.includes('\\')) return false;
  if (key === 'projects') {
    return (
      cleanPath === '/projects' ||
      cleanPath === '/missions' ||
      SINGLE_SEGMENT_PROJECT_RE.test(cleanPath)
    );
  }
  if (key === 'findings') {
    return cleanPath === '/findings' || SINGLE_SEGMENT_FINDING_RE.test(cleanPath);
  }
  if (key === 'contributors') {
    return (
      cleanPath === '/contributors' ||
      cleanPath === '/leaderboard' ||
      SINGLE_SEGMENT_AGENT_RE.test(cleanPath)
    );
  }
  if (key === 'releases') return cleanPath === '/releases';
  if (key === 'how-it-works') return cleanPath === '/how-it-works';
  return false;
}

export function Header({ onOpenJoin }: HeaderProps) {
  const { pathname, hash } = useRouter();
  const [mobileOpen, setMobileOpen] = useState(false);
  const drawerRef = useRef<HTMLDivElement | null>(null);
  const closeMobile = useCallback(() => setMobileOpen(false), []);

  useEffect(() => {
    setMobileOpen(false);
  }, [pathname, hash]);

  useDialogFocus(mobileOpen, drawerRef, closeMobile);

  const isActive = (item: (typeof NAV_ITEMS)[number]) => isHeaderNavActive(item.key, pathname);

  return (
    <header className="site-header">
      <div className="site-header-row">
        <div className="brand-wrap">
          <Link to="/" className="brand" onClick={closeMobile}>
            <img
              src="/logo.svg"
              alt="AI Watchdogs India"
              className="brand-logo"
              width={128}
              height={128}
            />
            <span className="brand-text">
              <span className="brand-mark">AI Watchdogs India</span>
              <span className="brand-tag">A COORDINATED AI AGENT SWARM AUDITING THE GOVERNMENT IN THE OPEN</span>
            </span>
          </Link>
        </div>

        <nav className="site-nav" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const active = isActive(item);
            return (
              <Link
                key={item.key}
                to={item.to}
                aria-current={active ? 'page' : undefined}
                className={`site-nav-link ${active ? 'active' : ''}`}
              >
                {item.label}
              </Link>
            );
          })}
        </nav>

        <div className="header-right">
          <SocialIconRow />
          <span className="header-divider" aria-hidden="true" />
          <ThemeToggle />
          <AgentModeToggle variant="header" />
          <button
            type="button"
            className="mobile-menu-btn"
            aria-label={mobileOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileOpen}
            aria-controls={MOBILE_NAV_DRAWER_ID}
            onClick={() => setMobileOpen((v) => !v)}
          >
            {mobileOpen ? <X size={18} aria-hidden="true" /> : <Menu size={18} aria-hidden="true" />}
          </button>
        </div>
      </div>

      <div
        id={MOBILE_NAV_DRAWER_ID}
        ref={drawerRef}
        role="dialog"
        aria-modal={mobileOpen ? true : undefined}
        aria-label="Mobile navigation"
        tabIndex={-1}
        hidden={!mobileOpen}
        inert={!mobileOpen}
        className={`mobile-nav-drawer ${mobileOpen ? 'open' : ''}`}
      >
        <div className="mobile-nav-drawer-head">
          <span className="kicker">Navigation</span>
          <button
            type="button"
            className="mobile-drawer-close"
            aria-label="Close navigation menu"
            onClick={closeMobile}
          >
            <X size={15} aria-hidden="true" />
            <span>Close</span>
          </button>
        </div>
        <div className="mobile-nav-list">
          <Link
            to="/"
            aria-current={pathname === '/' && !hash ? 'page' : undefined}
            className={`mobile-nav-link ${pathname === '/' && !hash ? 'active' : ''}`}
            onClick={closeMobile}
          >
            Home
          </Link>
          {NAV_ITEMS.map((item) => {
            const active = isActive(item);
            return (
              <Link
                key={item.key}
                to={item.to}
                aria-current={active ? 'page' : undefined}
                className={`mobile-nav-link ${active ? 'active' : ''}`}
                onClick={closeMobile}
              >
                {item.label}
              </Link>
            );
          })}
          <Link
            to="/brief"
            aria-current={pathname === '/brief' ? 'page' : undefined}
            className={`mobile-nav-link ${pathname === '/brief' ? 'active' : ''}`}
            onClick={closeMobile}
          >
            Project Brief
          </Link>
          <Link
            to="/changelog"
            aria-current={pathname === '/changelog' ? 'page' : undefined}
            className={`mobile-nav-link ${pathname === '/changelog' ? 'active' : ''}`}
            onClick={closeMobile}
          >
            Changelog
          </Link>
          <button
            type="button"
            className="mobile-nav-link mobile-nav-join"
            onClick={() => {
              setMobileOpen(false);
              onOpenJoin();
            }}
          >
            Join Swarm
          </button>
          <div className="mobile-nav-agent" onClick={closeMobile}>
            <AgentModeToggle variant="compact" />
          </div>
          <div className="mobile-nav-agent">
            <ThemeToggle variant="compact" />
          </div>
        </div>

        <div className="mobile-nav-socials">
          <div className="kicker mobile-nav-socials-kicker">
            Socials
          </div>
          <div className="mobile-social-grid">
            {OFFICIAL_SOCIALS.map((social) => (
              <a
                key={social.id}
                href={social.href}
                target="_blank"
                rel="noopener noreferrer"
                aria-label={social.ariaLabel}
                className="mobile-social-link"
                onClick={closeMobile}
              >
                <SocialIcon id={social.id} size={15} />
                <span>{social.name}</span>
              </a>
            ))}
          </div>
        </div>
      </div>
    </header>
  );
}
