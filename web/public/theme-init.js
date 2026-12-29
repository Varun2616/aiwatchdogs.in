// Sets the theme before first paint so a dark-mode visitor never sees a white
// flash. Loaded as a file because the site's CSP allows no inline scripts.
// The site is light unless the visitor chose dark, or chose "Match device" on a
// dark device. Keep the storage key and logic in step with src/lib/theme.ts.
(function () {
  var saved = null;
  try {
    saved = window.localStorage.getItem('aw.theme');
  } catch (e) {}
  var theme = 'light';
  if (saved === 'dark') {
    theme = 'dark';
  } else if (saved === 'system') {
    theme =
      window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
        ? 'dark'
        : 'light';
  }
  document.documentElement.setAttribute('data-theme', theme);
  if (theme === 'dark') {
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', '#0B0B0B');
  }
})();

// Recover from a stale page after a deploy. Cloudflare rewrites the HTML (it injects its analytics
// beacon), which drops Vercel's ETag and leaves only a fixed Last-Modified, so a browser holding an
// old copy keeps hearing "304 Not Modified" and loads script and style names the new deploy deleted:
// a blank page. When one of those fails, fetch the page fresh into the HTTP cache and reload once.
(function () {
  var KEY = 'aw.staleReload';
  var inFlight = false;
  function triggerStaleReload() {
    if (inFlight) return;
    try {
      var last = Number(window.sessionStorage.getItem(KEY) || 0);
      if (Date.now() - last < 60000) return; // reloaded a moment ago: do not loop
    } catch (e) {
      return;
    }
    if (window.navigator && window.navigator.onLine === false) {
      return;
    }
    var reload = function () {
      try {
        window.sessionStorage.setItem(KEY, String(Date.now()));
      } catch (e) {
        return;
      }
      window.location.reload();
    };
    if (window.fetch) {
      inFlight = true;
      // Ask for HTML as a page load does (these routes vary on Accept), and read the whole body
      // so the fresh copy is stored before reloading. Only stamp the 60s throttle & reload when
      // the server returns a valid online HTTP 200 HTML response; never throttle or reload on
      // offline blips or 5xx errors.
      window
        .fetch(window.location.href, {
          cache: 'reload',
          credentials: 'same-origin',
          headers: { Accept: 'text/html,application/xhtml+xml' },
        })
        .then(function (res) {
          if (!res || !res.ok) return null;
          var ct = '';
          if (res.headers && typeof res.headers.get === 'function') {
            ct = String(res.headers.get('content-type') || '').toLowerCase();
          }
          if (ct.indexOf('text/html') === -1) return null;
          return res.text().then(function () {
            if (window.navigator && window.navigator.onLine === false) return;
            reload();
          });
        })
        .catch(function () {
          // Do not force-reload or stamp throttle on transient network/offline failures.
        })
        .then(function () {
          inFlight = false;
        });
    } else {
      reload();
    }
  }

  function isChunkLoadError(reason) {
    if (!reason) return false;
    var name = typeof reason === 'object' && reason.name ? String(reason.name) : '';
    var msg =
      typeof reason === 'string'
        ? reason
        : typeof reason === 'object' && reason.message
          ? String(reason.message)
          : '';
    return (
      name === 'ChunkLoadError' ||
      /Failed to fetch dynamically imported module/i.test(msg) ||
      /Importing a module script failed/i.test(msg) ||
      /error loading dynamically imported module/i.test(msg) ||
      /Unable to preload CSS/i.test(msg) ||
      /Loading chunk [0-9]+ failed/i.test(msg)
    );
  }

  window.addEventListener(
    'error',
    function (event) {
      var el = event.target;
      if (!el || (el.tagName !== 'SCRIPT' && el.tagName !== 'LINK')) return;
      var url = el.src || el.href || '';
      if (url.indexOf('/assets/') === -1) return;
      triggerStaleReload();
    },
    true
  );

  // Expose so the React app knows theme-init.js already installed the async cache-busting
  // preloadError handler and does not race it with a synchronous window.location.reload().
  window.__awTriggerStaleReload = triggerStaleReload;

  // Also recover when Vite fails to preload a React.lazy route chunk after a deploy.
  window.addEventListener('vite:preloadError', function (event) {
    if (event && typeof event.preventDefault === 'function') {
      event.preventDefault();
    }
    triggerStaleReload();
  });

  window.addEventListener('unhandledrejection', function (event) {
    if (event && isChunkLoadError(event.reason)) {
      triggerStaleReload();
    }
  });
})();
