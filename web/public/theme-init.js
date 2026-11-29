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
    if (meta) meta.setAttribute('content', '#000000');
  }
})();

// Recover from a stale page after a deploy. Cloudflare rewrites the HTML (it injects its analytics
// beacon), which drops Vercel's ETag and leaves only a fixed Last-Modified, so a browser holding an
// old copy keeps hearing "304 Not Modified" and loads script and style names the new deploy deleted:
// a blank page. When one of those fails, fetch the page fresh into the HTTP cache and reload once.
(function () {
  var KEY = 'aw.staleReload';
  window.addEventListener(
    'error',
    function (event) {
      var el = event.target;
      if (!el || (el.tagName !== 'SCRIPT' && el.tagName !== 'LINK')) return;
      var url = el.src || el.href || '';
      if (url.indexOf('/assets/') === -1) return;
      try {
        var last = Number(window.sessionStorage.getItem(KEY) || 0);
        if (Date.now() - last < 60000) return; // reloaded a moment ago: do not loop
        window.sessionStorage.setItem(KEY, String(Date.now()));
      } catch (e) {
        return;
      }
      var reload = function () {
        window.location.reload();
      };
      if (window.fetch) {
        // Ask for HTML as a page load does (these routes vary on Accept), and read the whole body
        // so the fresh copy is stored before reloading.
        window
          .fetch(window.location.href, {
            cache: 'reload',
            credentials: 'same-origin',
            headers: { Accept: 'text/html,application/xhtml+xml' },
          })
          .then(function (res) {
            return res.text();
          })
          .then(reload, reload);
      } else {
        reload();
      }
    },
    true
  );
})();
