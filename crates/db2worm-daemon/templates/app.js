(function () {
  const tip = document.getElementById('floating-tip');
  if (tip) {
    let activeEl = null;
    let hideTimer = null;
    let tipHovered = false;
    function cancelHide() {
      if (hideTimer) {
        clearTimeout(hideTimer);
        hideTimer = null;
      }
    }
    function scheduleHide() {
      cancelHide();
      hideTimer = setTimeout(function () {
        if (!tipHovered) hideTip();
      }, 140);
    }
    function showTip(el) {
      const text = el.getAttribute('data-tip');
      if (!text) return;
      cancelHide();
      activeEl = el;
      tip.textContent = text;
      tip.classList.add('visible');
      const r = el.getBoundingClientRect();
      const tr = tip.getBoundingClientRect();
      let left = r.left + r.width / 2 - tr.width / 2;
      left = Math.max(12, Math.min(window.innerWidth - tr.width - 12, left));
      let top = r.top - tr.height - 10;
      if (top < 12) top = r.bottom + 10;
      tip.style.left = left + 'px';
      tip.style.top = top + 'px';
    }
    function hideTip() {
      cancelHide();
      activeEl = null;
      tip.classList.remove('visible');
    }
    tip.addEventListener('mouseenter', function () {
      tipHovered = true;
      cancelHide();
    });
    tip.addEventListener('mouseleave', function () {
      tipHovered = false;
      scheduleHide();
    });
    document.addEventListener('mouseover', function (e) {
      const target = e.target.closest('[data-tip]');
      if (target) showTip(target);
    });
    document.addEventListener('mouseout', function (e) {
      const target = e.target.closest('[data-tip]');
      if (target && target === activeEl) scheduleHide();
    });
    document.addEventListener('click', function (e) {
      const help = e.target.closest('.help-tip[data-tip]');
      if (help) {
        e.preventDefault();
        if (activeEl === help && tip.classList.contains('visible')) {
          hideTip();
        } else {
          showTip(help);
        }
      } else if (activeEl && !e.target.closest('#floating-tip')) {
        hideTip();
      }
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && tip.classList.contains('visible')) hideTip();
    });
    document.addEventListener('focusin', function (e) {
      const target = e.target.closest('[data-tip]');
      if (target) showTip(target);
    });
    document.addEventListener('focusout', function (e) {
      if (e.target === activeEl) scheduleHide();
    });
    window.addEventListener('scroll', hideTip, true);
  }

  const currentLang = (document.documentElement.getAttribute('lang') || 'en').toLowerCase() === 'de' ? 'de' : 'en';
  const isDe = currentLang === 'de';
  const SAFE_UI_PATHS = {
    '/': '/',
    '/backup-jobs': '/backup-jobs',
    '/restore': '/restore',
    '/history': '/history',
    '/settings': '/settings',
    '/setup': '/setup'
  };
  const SAFE_PATH_RE = /^\/[a-zA-Z0-9/_-]*$/;
  const SAFE_HASH_RE = /^#[a-zA-Z0-9_-]+$/;
  const rawBodyPath = (document.body && document.body.getAttribute('data-path')) || '/';
  const currentPath = Object.prototype.hasOwnProperty.call(SAFE_UI_PATHS, rawBodyPath)
    ? SAFE_UI_PATHS[rawBodyPath]
    : '/';
  const SAFE_VIEW_PARAMS = ['db', 'engine', 'stop_at', 'q', 'outcome', 'sort', 'dir', 'edit', 'new', 'wizard'];

  function activeTheme() {
    return document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
  }

  function sanitizePrefLang(val) {
    return val === 'de' ? 'de' : (val === 'en' ? 'en' : null);
  }

  function sanitizePrefTheme(val) {
    return val === 'dark' ? 'dark' : (val === 'light' ? 'light' : null);
  }

  function buildSafeRelativeUrl(rawHref, langVal, themeVal, preserveViewParams) {
    if (typeof rawHref !== 'string' || !rawHref.startsWith('/') || rawHref.startsWith('//')) {
      return null;
    }
    let parsed;
    try {
      parsed = new URL(rawHref, window.location.origin);
    } catch (_) {
      return null;
    }
    if (parsed.origin !== window.location.origin || !SAFE_PATH_RE.test(parsed.pathname)) {
      return null;
    }
    const params = new URLSearchParams(parsed.search);
    if (preserveViewParams) {
      const cur = new URLSearchParams(window.location.search);
      SAFE_VIEW_PARAMS.forEach(function (k) {
        const v = cur.get(k);
        if (v !== null && v !== '' && !params.has(k)) {
          params.set(k, v);
        }
      });
    }
    const cleanLang = sanitizePrefLang(langVal);
    const cleanTheme = sanitizePrefTheme(themeVal);
    if (cleanLang) params.set('lang', cleanLang);
    if (cleanTheme) params.set('theme', cleanTheme);
    const qs = params.toString();
    const rawHash = parsed.hash || (preserveViewParams ? window.location.hash : '');
    const safeHash = SAFE_HASH_RE.test(rawHash) ? rawHash : '';
    return '/' + parsed.pathname.slice(1) + (qs ? '?' + qs : '') + safeHash;
  }

  function syncThemeControls(themeVal) {
    const cleanTheme = sanitizePrefTheme(themeVal) || 'light';
    const alt = cleanTheme === 'dark' ? 'light' : 'dark';
    const toggleLabel = isDe
      ? (cleanTheme === 'dark' ? 'Hell' : 'Dunkel')
      : (cleanTheme === 'dark' ? 'Light Mode' : 'Dark Mode');
    document.querySelectorAll('.js-pref-toggle').forEach(function (link) {
      const targetLang = sanitizePrefLang(link.getAttribute('data-pref-lang'));
      const isThemeToggle = link.hasAttribute('data-pref-theme');
      if (isThemeToggle) {
        link.setAttribute('data-pref-theme', alt);
        link.textContent = toggleLabel;
      }
      const nextHref = buildSafeRelativeUrl(
        currentPath,
        targetLang || currentLang,
        isThemeToggle ? alt : cleanTheme,
        true
      );
      if (nextHref) {
        link.setAttribute('href', nextHref);
      }
    });
    document.querySelectorAll('a[href]').forEach(function (a) {
      if (a.classList.contains('js-pref-toggle')) return;
      const raw = a.getAttribute('href') || '';
      if (raw.startsWith('/') && !raw.startsWith('//') && raw.includes('theme=')) {
        const nextHref = buildSafeRelativeUrl(raw, null, cleanTheme, false);
        if (nextHref) a.setAttribute('href', nextHref);
      }
    });
    document.querySelectorAll('form[method="post"], form[method="POST"]').forEach(function (form) {
      const act = form.getAttribute('action');
      if (act && act.startsWith('/') && !act.startsWith('//')) {
        const nextAct = buildSafeRelativeUrl(act, currentLang, cleanTheme, false);
        if (nextAct) form.setAttribute('action', nextAct);
      }
      form.querySelectorAll('[formaction]').forEach(function (btn) {
        const fa = btn.getAttribute('formaction');
        if (fa && fa.startsWith('/') && !fa.startsWith('//')) {
          const nextFa = buildSafeRelativeUrl(fa, currentLang, cleanTheme, false);
          if (nextFa) btn.setAttribute('formaction', nextFa);
        }
      });
    });
  }

  const initialTheme = activeTheme();
  syncThemeControls(initialTheme);
  const restoredTheme = document.documentElement.getAttribute('data-theme-restored');
  if (restoredTheme) {
    const themeSel = document.getElementById('theme');
    if (themeSel && themeSel.tagName === 'SELECT') themeSel.value = restoredTheme;
  }

  document.querySelectorAll('.js-pref-toggle[data-pref-theme]').forEach(function (link) {
    link.addEventListener('click', function () {
      const next = link.getAttribute('data-pref-theme');
      if (next === 'dark' || next === 'light') {
        try { localStorage.setItem('db2worm_theme', next); } catch (_) {}
      }
    });
  });
  window.addEventListener('storage', function (ev) {
    if (ev.key === 'db2worm_theme' && (ev.newValue === 'dark' || ev.newValue === 'light')) {
      document.documentElement.setAttribute('data-theme', ev.newValue);
      const meta = document.querySelector('meta[name="color-scheme"]');
      if (meta) meta.setAttribute('content', ev.newValue);
      const themeSelect = document.getElementById('theme');
      if (themeSelect) themeSelect.value = ev.newValue;
      syncThemeControls(ev.newValue);
    }
  });

  // Lightweight global running-job header indicator (polls /health, pauses when tab is hidden)
  const livePill = document.getElementById('header-live-jobs-pill');
  const livePillText = document.getElementById('header-live-jobs-text');
  if (livePill && livePillText) {
    let headerTimer = null;
    function setHeaderRunningCount(count) {
      const n = Number(count) || 0;
      if (n > 0) {
        livePillText.textContent = isDe
          ? (n === 1 ? '1 Job aktiv' : n + ' Jobs aktiv')
          : (n === 1 ? '1 Running' : n + ' Running');
        livePill.classList.remove('hidden');
      } else {
        livePill.classList.add('hidden');
        livePillText.textContent = '';
      }
      return n;
    }
    window.db2wormSetHeaderRunningCount = setHeaderRunningCount;
    async function pollHeaderHealth() {
      clearTimeout(headerTimer);
      if (document.hidden) return;
      let nextDelay = 12000;
      try {
        const resp = await fetch('/health', { cache: 'no-store' });
        if (resp.ok) {
          const data = await resp.json();
          const n = setHeaderRunningCount(data && data.running_jobs);
          nextDelay = n > 0 ? 3500 : 12000;
        }
      } catch (_) {}
      if (!document.hidden) {
        headerTimer = setTimeout(pollHeaderHealth, nextDelay);
      }
    }
    document.addEventListener('visibilitychange', function () {
      if (document.hidden) {
        clearTimeout(headerTimer);
      } else {
        pollHeaderHealth();
      }
    });
    pollHeaderHealth();
  }
})();
