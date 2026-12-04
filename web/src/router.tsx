import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { safeExternalUrl } from './utils';

interface RouterContextValue {
  pathname: string;
  search: string;
  hash: string;
  navigate: (to: string, opts?: { replace?: boolean; preserveScroll?: boolean }) => void;
}

const RouterContext = createContext<RouterContextValue>({
  pathname: '/',
  search: '',
  hash: '',
  navigate: () => {},
});

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const SCHEME_PREFIX_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;

export function resolveLinkTarget(
  to: string,
  baseHref?: string,
): { href?: string; isExternal: boolean } {
  if (typeof to !== 'string') return { href: undefined, isExternal: false };
  const trimmed = to.trim();
  if (!trimmed || trimmed.startsWith('//') || trimmed.includes('\\') || CONTROL_CHAR_RE.test(trimmed)) {
    return { href: undefined, isExternal: false };
  }
  if (SCHEME_PREFIX_RE.test(trimmed)) {
    const safeUrl = safeExternalUrl(trimmed);
    return safeUrl ? { href: safeUrl, isExternal: true } : { href: undefined, isExternal: false };
  }
  const effectiveBase =
    baseHref ||
    (typeof window !== 'undefined' && window.location?.href
      ? window.location.href
      : 'https://aiwatchdogs.in/');
  try {
    const baseUrl = new URL(effectiveBase);
    const parsed = new URL(trimmed, baseUrl);
    if (parsed.origin !== baseUrl.origin) {
      return { href: undefined, isExternal: false };
    }
    return { href: `${parsed.pathname}${parsed.search}${parsed.hash}`, isExternal: false };
  } catch {
    return { href: undefined, isExternal: false };
  }
}

function mergeNoopenerRel(rel?: string): string {
  const tokens = new Set((rel || '').split(/\s+/).filter(Boolean));
  tokens.add('noopener');
  tokens.add('noreferrer');
  return Array.from(tokens).join(' ');
}

export function RouterProvider({ children }: { children: React.ReactNode }) {
  const [loc, setLoc] = useState(() => ({
    pathname: window.location.pathname || '/',
    search: window.location.search || '',
    hash: window.location.hash || '',
  }));
  const locRef = useRef(loc);
  locRef.current = loc;
  const hashTimerRef = useRef<number | null>(null);
  const hashRafRef = useRef<number | null>(null);
  const focusRafRef = useRef<number | null>(null);

  const cancelPendingHashScroll = useCallback(() => {
    if (hashTimerRef.current !== null) {
      window.clearTimeout(hashTimerRef.current);
      hashTimerRef.current = null;
    }
    if (hashRafRef.current !== null) {
      window.cancelAnimationFrame(hashRafRef.current);
      hashRafRef.current = null;
    }
  }, []);

  const scrollToHashWhenMounted = useCallback(
    (hash: string) => {
      cancelPendingHashScroll();
      let targetId = '';
      try {
        targetId = decodeURIComponent(hash.replace(/^#/, ''));
      } catch {
        targetId = hash.replace(/^#/, '');
      }
      if (!targetId) return;
      let attempts = 0;
      const maxAttempts = 15;
      const tryScroll = () => {
        const el = document.getElementById(targetId);
        if (el) {
          el.scrollIntoView({ behavior: 'smooth', block: 'start' });
          cancelPendingHashScroll();
          return;
        }
        attempts += 1;
        if (attempts < maxAttempts) {
          hashTimerRef.current = window.setTimeout(() => {
            hashRafRef.current = window.requestAnimationFrame(tryScroll);
          }, 100);
        }
      };
      hashRafRef.current = window.requestAnimationFrame(tryScroll);
    },
    [cancelPendingHashScroll],
  );

  const focusMainLandmark = useCallback(() => {
    if (focusRafRef.current !== null) {
      window.cancelAnimationFrame(focusRafRef.current);
      focusRafRef.current = null;
    }
    focusRafRef.current = window.requestAnimationFrame(() => {
      focusRafRef.current = null;
      const main = document.getElementById('main-content');
      if (main && typeof main.focus === 'function') {
        main.focus({ preventScroll: true });
      }
    });
  }, []);

  useEffect(() => {
    const onPop = () => {
      const prev = locRef.current;
      const nextPathname = window.location.pathname || '/';
      const nextSearch = window.location.search || '';
      const nextHash = window.location.hash || '';
      locRef.current = { pathname: nextPathname, search: nextSearch, hash: nextHash };
      setLoc({ pathname: nextPathname, search: nextSearch, hash: nextHash });
      if (nextHash && (nextPathname !== prev.pathname || nextHash !== prev.hash)) {
        scrollToHashWhenMounted(nextHash);
      } else {
        cancelPendingHashScroll();
        if (nextPathname !== prev.pathname) {
          focusMainLandmark();
        }
      }
    };
    window.addEventListener('popstate', onPop);
    if (window.location.hash) {
      scrollToHashWhenMounted(window.location.hash);
    }
    return () => {
      window.removeEventListener('popstate', onPop);
      cancelPendingHashScroll();
      if (focusRafRef.current !== null) {
        window.cancelAnimationFrame(focusRafRef.current);
        focusRafRef.current = null;
      }
    };
  }, [cancelPendingHashScroll, focusMainLandmark, scrollToHashWhenMounted]);

  const navigate = useCallback(
    (to: string, opts?: { replace?: boolean; preserveScroll?: boolean }) => {
      const resolved = resolveLinkTarget(to, window.location.href);
      if (!resolved.href || resolved.isExternal) {
        return;
      }
      let url: URL;
      try {
        url = new URL(resolved.href, window.location.href);
      } catch {
        return;
      }
      if (url.origin !== window.location.origin) {
        return;
      }
      const prevPathname = window.location.pathname || '/';
      const prevHash = window.location.hash || '';
      const nextPathname = url.pathname || '/';
      const nextSearch = url.search || '';
      const nextHash = url.hash || '';
      const nextUrl = nextPathname + nextSearch + nextHash;
      if (opts?.replace) {
        window.history.replaceState({}, '', nextUrl);
      } else {
        window.history.pushState({}, '', nextUrl);
      }
      locRef.current = { pathname: nextPathname, search: nextSearch, hash: nextHash };
      setLoc({ pathname: nextPathname, search: nextSearch, hash: nextHash });
      if (opts?.preserveScroll) {
        cancelPendingHashScroll();
      } else if (nextHash) {
        if (opts?.replace && nextPathname === prevPathname && nextHash === prevHash) {
          cancelPendingHashScroll();
        } else {
          scrollToHashWhenMounted(nextHash);
        }
      } else if (!(opts?.replace && nextPathname === prevPathname)) {
        cancelPendingHashScroll();
        window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
      }
      if (nextPathname !== prevPathname && !opts?.preserveScroll && !nextHash) {
        focusMainLandmark();
      }
    },
    [cancelPendingHashScroll, focusMainLandmark, scrollToHashWhenMounted],
  );

  return (
    <RouterContext.Provider value={{ pathname: loc.pathname, search: loc.search, hash: loc.hash, navigate }}>
      {children}
    </RouterContext.Provider>
  );
}

export function useRouter() {
  return useContext(RouterContext);
}

interface LinkProps extends React.AnchorHTMLAttributes<HTMLAnchorElement> {
  to: string;
}

export function Link({ to, onClick, rel, children, ...rest }: LinkProps) {
  const { navigate } = useRouter();
  const { href: safeHref, isExternal } = resolveLinkTarget(to);
  const safeRel = rest.target === '_blank' ? mergeNoopenerRel(rel) : rel;

  const handleClick = (e: React.MouseEvent<HTMLAnchorElement>) => {
    if (onClick) onClick(e);
    if (!safeHref) {
      e.preventDefault();
      return;
    }
    if (
      e.defaultPrevented ||
      e.button !== 0 ||
      e.metaKey ||
      e.ctrlKey ||
      e.shiftKey ||
      e.altKey ||
      rest.target === '_blank'
    ) {
      return;
    }
    if (isExternal) return;
    e.preventDefault();
    navigate(safeHref);
  };
  return (
    <a href={safeHref} rel={safeRel} onClick={handleClick} {...rest}>
      {children}
    </a>
  );
}
