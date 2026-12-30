import { Menu, X } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useDialogFocus } from '../hooks/useDialogFocus';
import { OFFICIAL_SOCIALS } from '../lib/socials';
import { Link, useRouter } from '../router';
import { AgentModeToggle } from './AgentView';
import { SocialIcon } from './SocialLinks';
import { ThemeToggle } from './ThemeToggle';
import { WatchdogLogo } from './WatchdogLogo';

const MOBILE_NAV_DRAWER_ID = 'mobile-nav-drawer';

const NAV_ITEMS = [
  { to: '/findings', label: 'Findings', key: 'findings' },
  { to: '/projects', label: 'Projects', key: 'projects' },
  { to: '/releases', label: 'New releases', key: 'releases' },
  { to: '/how-it-works', label: 'How it works', key: 'how-it-works' },
  { to: '/get-involved', label: 'Get involved', key: 'get-involved' },
  { to: '/back', label: 'Support', key: 'support' },
] as const;

/** Support is a button at the end of the bar, so the text menu leaves it out. */
const BAR_LINKS = NAV_ITEMS.filter((item) => item.key !== 'support');

const SINGLE_SEGMENT_PROJECT_RE = /^\/(?:projects|missions)\/[^/\\]+$/;
const SINGLE_SEGMENT_FINDING_RE = /^\/findings\/[^/\\]+$/;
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
  if (key === 'releases') return cleanPath === '/releases';
  if (key === 'how-it-works') return cleanPath === '/how-it-works';
  if (key === 'get-involved') return cleanPath === '/get-involved';
  if (key === 'support') return cleanPath === '/back';
  return false;
}

export function Header() {
  const { pathname, hash } = useRouter();
  const [mobileOpen, setMobileOpen] = useState(false);
  const drawerRef = useRef<HTMLDivElement | null>(null);
  const closeMobile = useCallback(() => setMobileOpen(false), []);

  useEffect(() => {
    setMobileOpen(false);
  }, [pathname, hash]);

  useDialogFocus(mobileOpen, drawerRef, closeMobile);

  useEffect(() => {
    if (!mobileOpen || typeof document === 'undefined') return;
    // A rotation or resize can hide the trigger while the drawer has focus.
    const desktop = window.matchMedia?.('(min-width: 1140px)');
    if (desktop?.matches) {
      closeMobile();
      return;
    }
    const handleResize = () => {
      if (desktop?.matches) closeMobile();
    };
    desktop?.addEventListener?.('change', handleResize);
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      desktop?.removeEventListener?.('change', handleResize);
      document.body.style.overflow = prevOverflow;
    };
  }, [mobileOpen, closeMobile]);

  const isActive = (item: (typeof NAV_ITEMS)[number]) => isHeaderNavActive(item.key, pathname);
  const cleanPath = pathname.replace(/\/+$/, '') || '/';
  const supportActive = isHeaderNavActive('support', pathname);
  const briefActive = cleanPath === '/brief';
  const graveyardActive = cleanPath === '/graveyard';
  const changelogActive = cleanPath === '/changelog';

  return (
    <header className="masthead">
      <div className="masthead-row">
        <Link to="/" className="masthead-brand" onClick={closeMobile} aria-label="AI Watchdogs India home">
          <WatchdogLogo className="masthead-mark" />
          <span className="masthead-name">
            AI Watchdogs <span className="masthead-name-place">India</span>
          </span>
        </Link>

        <nav className="masthead-nav" aria-label="Primary navigation">
          {BAR_LINKS.map((item) => {
            const active = isActive(item);
            return (
              <Link
                key={item.key}
                to={item.to}
                aria-current={active ? 'page' : undefined}
                className={`masthead-link ${active ? 'active' : ''}`}
              >
                {item.label}
              </Link>
            );
          })}
        </nav>

        <div className="masthead-tools">
          <ThemeToggle />
          <AgentModeToggle variant="header" />
          <Link
            to="/back"
            aria-current={supportActive ? 'page' : undefined}
            className={`masthead-support ${supportActive ? 'active' : ''}`}
            onClick={closeMobile}
          >
            Support
          </Link>
          <button
            type="button"
            className="mobile-menu-btn"
            aria-label={mobileOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileOpen}
            aria-controls={MOBILE_NAV_DRAWER_ID}
            onClick={() => setMobileOpen((v) => !v)}
          >
            {mobileOpen ? <X size={20} aria-hidden="true" /> : <Menu size={20} aria-hidden="true" />}
          </button>
        </div>
      </div>

      {mobileOpen && <div className="mobile-nav-backdrop" aria-hidden="true" onClick={closeMobile} />}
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
          <div className="mobile-nav-section-label kicker">Explore</div>
          <button
            type="button"
            className="mobile-nav-close-btn"
            aria-label="Close navigation menu"
            onClick={closeMobile}
          >
            <X size={18} aria-hidden="true" />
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
        </div>

        <div className="mobile-nav-section-label kicker mobile-nav-section-label--more">More</div>
        <div className="mobile-nav-secondary-grid">
          <Link
            to="/graveyard"
            aria-current={graveyardActive ? 'page' : undefined}
            className={`mobile-nav-secondary-link ${graveyardActive ? 'active' : ''}`}
            onClick={closeMobile}
          >
            Withdrawn findings
          </Link>
          <Link
            to="/brief"
            aria-current={briefActive ? 'page' : undefined}
            className={`mobile-nav-secondary-link ${briefActive ? 'active' : ''}`}
            onClick={closeMobile}
          >
            Project Brief
          </Link>
          <Link
            to="/changelog"
            aria-current={changelogActive ? 'page' : undefined}
            className={`mobile-nav-secondary-link ${changelogActive ? 'active' : ''}`}
            onClick={closeMobile}
          >
            Changelog
          </Link>
        </div>

        <div className="mobile-nav-actions">
          <div className="mobile-nav-utility-row">
            <div className="mobile-nav-agent" onClick={closeMobile}>
              <AgentModeToggle variant="compact" />
            </div>
            <div className="mobile-nav-agent">
              <ThemeToggle variant="compact" />
            </div>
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
                title={social.name}
                className="mobile-social-link"
                onClick={closeMobile}
              >
                <SocialIcon id={social.id} size={17} />
                <span className="mobile-social-name">{social.name}</span>
              </a>
            ))}
          </div>
        </div>
      </div>
    </header>
  );
}
