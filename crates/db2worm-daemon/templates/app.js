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

  const currentLang = (document.documentElement.getAttribute('lang') || 'en').toLowerCase();
  const isDe = currentLang === 'de';
  const currentPath = (document.body && document.body.getAttribute('data-path')) || '/';
  const SAFE_VIEW_PARAMS = ['db', 'stop_at', 'q', 'edit', 'new'];

  function activeTheme() {
    return document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
  }

  function setQueryParamsOnUrl(rawHref, langVal, themeVal, preserveViewParams) {
    if (!rawHref || rawHref.startsWith('#') || rawHref.startsWith('http://') || rawHref.startsWith('https://') || rawHref.startsWith('mailto:')) {
      return rawHref;
    }
    const url = new URL(rawHref, window.location.origin);
    if (preserveViewParams) {
      const cur = new URLSearchParams(window.location.search);
      SAFE_VIEW_PARAMS.forEach(function (k) {
        const v = cur.get(k);
        if (v !== null && v !== '' && !url.searchParams.has(k)) {
          url.searchParams.set(k, v);
        }
      });
      if (!url.hash && window.location.hash) url.hash = window.location.hash;
    }
    if (langVal) url.searchParams.set('lang', langVal);
    if (themeVal) url.searchParams.set('theme', themeVal);
    return url.pathname + url.search + url.hash;
  }

  function syncThemeControls(themeVal) {
    const alt = themeVal === 'dark' ? 'light' : 'dark';
    const toggleLabel = isDe
      ? (themeVal === 'dark' ? 'Hell' : 'Dunkel')
      : (themeVal === 'dark' ? 'Light Mode' : 'Dark Mode');
    document.querySelectorAll('.js-pref-toggle').forEach(function (link) {
      const targetLang = link.getAttribute('data-pref-lang');
      const isThemeToggle = link.hasAttribute('data-pref-theme');
      if (isThemeToggle) {
        link.setAttribute('data-pref-theme', alt);
        link.textContent = toggleLabel;
      }
      const rawHref = link.getAttribute('href') || currentPath;
      link.href = setQueryParamsOnUrl(
        rawHref,
        targetLang || currentLang,
        isThemeToggle ? alt : themeVal,
        true
      );
    });
    document.querySelectorAll('a[href]').forEach(function (a) {
      if (a.classList.contains('js-pref-toggle')) return;
      const raw = a.getAttribute('href') || '';
      if (raw.includes('theme=')) {
        a.setAttribute('href', setQueryParamsOnUrl(raw, null, themeVal, false));
      }
    });
    document.querySelectorAll('form[method="post"], form[method="POST"]').forEach(function (form) {
      const act = form.getAttribute('action');
      if (act) form.setAttribute('action', setQueryParamsOnUrl(act, currentLang, themeVal, false));
      form.querySelectorAll('[formaction]').forEach(function (btn) {
        const fa = btn.getAttribute('formaction');
        if (fa) btn.setAttribute('formaction', setQueryParamsOnUrl(fa, currentLang, themeVal, false));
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
      syncThemeControls(ev.newValue);
    }
  });
})();
