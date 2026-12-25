// Shows a stored UTC time like the server does: `2026-12-20 14:30` in the server's time zone.
window.db2wormFormatTime = function (iso) {
  const time = new Date(iso || '');
  if (isNaN(time)) return '—';
  // The Swedish format is ISO-like, so tables stay sortable in both UI languages.
  return new Intl.DateTimeFormat('sv-SE', {
    timeZone: document.body.dataset.timeZone || 'UTC',
    dateStyle: 'short',
    timeStyle: 'short'
  }).format(time);
};

// One time picker instead of separate hour and minute numbers; the form still sends both numbers.
document.querySelectorAll('input.js-time').forEach(function (picker) {
  const hour = document.getElementById(picker.dataset.hour);
  const minute = document.getElementById(picker.dataset.minute);
  picker.addEventListener('input', function () {
    if (!picker.value) return;
    const parts = picker.value.split(':');
    hour.value = Number(parts[0]);
    minute.value = Number(parts[1]);
    hour.dispatchEvent(new Event('input', { bubbles: true }));
  });
});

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
      if (e.key === 'Escape' && tip.classList.contains('visible')) {
        hideTip();
        return;
      }
      if ((e.key === 'Enter' || e.key === ' ') && e.target && e.target.closest && e.target.closest('.help-tip[data-tip]')) {
        const help = e.target.closest('.help-tip[data-tip]');
        e.preventDefault();
        if (activeEl === help && tip.classList.contains('visible')) {
          hideTip();
        } else {
          showTip(help);
        }
      }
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

  document.querySelectorAll('.help-tip[data-tip]').forEach(function (el) {
    if (!el.hasAttribute('role')) el.setAttribute('role', 'button');
    if (!el.hasAttribute('aria-label')) {
      el.setAttribute('aria-label', isDe ? 'Hilfe anzeigen' : 'Show help');
    }
  });

  // Shared formatting & UX helpers reused across Dashboard, Backup Jobs, Restore, Settings, and Wizards
  function formatBytesHuman(bytes) {
    const n = Number(bytes);
    if (!Number.isFinite(n) || n < 0) return '—';
    if (n < 1024) return n + ' B';
    const units = ['KiB', 'MiB', 'GiB', 'TiB'];
    let v = n / 1024;
    let idx = 0;
    while (v >= 1024 && idx < units.length - 1) {
      v /= 1024;
      idx++;
    }
    return v.toFixed(v >= 100 ? 1 : 2) + ' ' + units[idx];
  }
  function formatDurationSecs(secs) {
    const s = Math.max(0, Math.floor(Number(secs) || 0));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const rem = s % 60;
    if (h > 0) return h + 'h ' + m + 'm ' + rem + 's';
    if (m > 0) return m + 'm ' + rem + 's';
    return rem + 's';
  }
  function formatPhaseLabel(phase) {
    const mapDe = {
      queued: 'In Warteschlange',
      preflight: 'Vorprüfung & Verbindung',
      discovering: 'Datenbanken ermitteln',
      sql_backup: 'SQL-Backup läuft',
      sql_verify: 'SQL Server prüft das Backup',
      scanning_files: 'Neue und geänderte Dateien suchen',
      packing_files: 'Dateien einpacken',
      writing_files: 'Dateien in den Zielordner schreiben',
      compressing: 'Kompression (7-Zip / LZLab)',
      hashing_source: 'Prüfsumme des Backups berechnen (SHA-256)',
      compressing_and_verifying: 'Komprimieren und Prüfen (LZLab)',
      copying_sample: 'Probe für den Kompressions-Benchmark kopieren',
      protecting: 'LZLab Paritätsschutz (.lzf / .lzr)',
      repairing: 'LZLab Paritäts-Reparatur',
      verifying: 'Archivprüfung (7z t / LZLab audit / SHA-256)',
      uploading: 'WORM-Upload',
      verifying_remote: 'WORM-Prüfsumme verifizieren (SHA-256)',
      cleanup: 'Aufräumen',
      reconstructing: 'WORM-Kette prüfen',
      downloading: 'Download vom WORM-Speicher',
      extracting: 'Archiv entpacken',
      restoring_db: 'Datenbank wird wiederhergestellt (nicht mehr abbrechbar)',
      pg_check: 'Backup wird probeweise eingespielt und geprüft (pg_restore)',
      checkdb: 'Integritätsprüfung (DBCC CHECKDB)',
      promoting: 'Datenbank wird in Betrieb genommen',
      restore_test: 'Restore-Test / Disaster Recovery',
      standby: 'Hotspare-Sync / CHECKDB',
      benchmark: 'Kompressions-Benchmark',
      upload_benchmark: 'Upload-Benchmark',
      completed: 'Abgeschlossen',
      failed: 'Fehlgeschlagen',
      cancelled: 'Abgebrochen'
    };
    const mapEn = {
      queued: 'Queued',
      preflight: 'Preflight & Storage Connect',
      discovering: 'Discovering Databases',
      sql_backup: 'Database Backup',
      sql_verify: 'SQL Server Checks the Backup',
      scanning_files: 'Looking for New and Changed Files',
      packing_files: 'Packing the Files',
      writing_files: 'Writing the Files to the Target Folder',
      compressing: 'Compressing (7-Zip / LZLab)',
      hashing_source: 'Hashing the Backup (SHA-256)',
      compressing_and_verifying: 'Compressing and Verifying (LZLab)',
      copying_sample: 'Copying a Sample for the Compression Benchmark',
      protecting: 'LZLab Parity Protection (.lzf / .lzr)',
      repairing: 'LZLab Parity Repair',
      verifying: 'Verifying (7z t / LZLab audit / SHA-256)',
      uploading: 'WORM Upload',
      verifying_remote: 'Verifying Remote SHA-256',
      cleanup: 'Cleaning Up',
      reconstructing: 'Scanning WORM Chain',
      downloading: 'Downloading from WORM Storage',
      extracting: 'Unpacking the Archive',
      restoring_db: 'Restoring the Database (cannot be cancelled any more)',
      pg_check: 'Restoring and Checking a Test Copy (pg_restore)',
      checkdb: 'Integrity Check (DBCC CHECKDB)',
      promoting: 'Bringing the Database into Service',
      restore_test: 'Restore Test / Disaster Recovery',
      standby: 'Hotspare Sync / CHECKDB',
      benchmark: 'Compression Benchmark',
      upload_benchmark: 'Upload Benchmark',
      completed: 'Completed',
      failed: 'Failed',
      cancelled: 'Cancelled'
    };
    const key = String(phase || '').toLowerCase();
    return (isDe ? mapDe[key] : mapEn[key]) || (phase || '—');
  }
  // " · file 1 of 2 · then read-back check (12 GiB)" for a backup upload, else "".
  function formatTransferPlan(tr) {
    let txt = '';
    if (Number(tr.file_count) > 1) {
      txt += isDe
        ? ' · Datei ' + tr.file_index + ' von ' + tr.file_count
        : ' · file ' + tr.file_index + ' of ' + tr.file_count;
    }
    if (tr.read_back_bytes) {
      txt += (isDe ? ' · danach Kontrolle durch Zurücklesen (' : ' · then read-back check (') + formatBytesHuman(tr.read_back_bytes) + ')';
    }
    return txt;
  }
  window.db2wormFormatTransferPlan = formatTransferPlan;
  // How long a job has been running, by the clock of the server that answered with `resp`, else "".
  function formatJobElapsed(job, resp) {
    const ms = Date.parse(resp.headers.get('date') || '') - Date.parse(job.started_at_utc || '');
    if (!Number.isFinite(ms)) return '';
    return (isDe ? 'läuft seit ' : 'running for ') + formatDurationSecs(ms / 1000);
  }
  window.db2wormFormatJobElapsed = formatJobElapsed;
  // Why the database server does not show the database yet while a restore prepares it, else "".
  // Every restore runs as `restore_test`: standby syncs, recoveries and tests.
  function restoreWaitHint(job) {
    if (job.action !== 'restore_test') return '';
    if (!['reconstructing', 'downloading', 'verifying', 'extracting'].includes(job.phase)) return '';
    return isDe
      ? 'Eine neue Datenbank erscheint erst auf dem Datenbankserver, wenn die Backups heruntergeladen, geprüft und entpackt sind.'
      : 'A new database appears on the database server only after the backups are downloaded, checked and unpacked.';
  }
  window.db2wormRestoreWaitHint = restoreWaitHint;
  // The estimate changes all the time, so seconds would only pretend to be exact.
  function formatRoughDuration(secs) {
    if (secs < 60) return isDe ? '1 Minute' : '1 minute';
    if (secs < 5400) return Math.ceil(secs / 60) + ' min';
    return Math.floor(secs / 3600) + ' h ' + String(Math.floor(secs / 60) % 60).padStart(2, '0') + ' min';
  }
  // What the database server does right now and how far it is, e.g.
  // "Restoring the full backup: 43 % · about 25 min left", else "". Rounds like `web/runs.rs`.
  function formatDbProgress(job) {
    const p = job.db_progress;
    if (!p) return '';
    const steps = isDe ? {
      restore_files: 'SQL Server legt die Datenbankdateien an und meldet dabei noch keinen Fortschritt',
      restore_full: 'Vollsicherung wird eingespielt',
      restore_diff: 'Differenzsicherung wird eingespielt',
      restore_log: 'Protokollsicherung wird eingespielt',
      restore_finish: 'Alle Daten sind geschrieben, SQL Server schließt das Einspielen ab',
      checkdb: 'Datenbank wird geprüft (CHECKDB)'
    } : {
      restore_files: 'SQL Server creates the database files and reports no progress yet',
      restore_full: 'Restoring the full backup',
      restore_diff: 'Restoring the differential backup',
      restore_log: 'Restoring a log backup',
      restore_finish: 'All data is written, SQL Server completes the restore',
      checkdb: 'Checking the database (CHECKDB)'
    };
    let text = steps[p.step] || p.step;
    if (p.parts > 1) text += ' ' + p.part + (isDe ? ' von ' : ' of ') + p.parts;
    if (typeof p.percent === 'number') text += ': ' + Math.floor(p.percent) + ' %';
    if (p.remaining_secs) {
      const left = formatRoughDuration(p.remaining_secs);
      text += isDe ? ' · noch etwa ' + left : ' · about ' + left + ' left';
    }
    return text;
  }
  // Adds the progress inside the database server and the link to the chart of the run.
  function appendRunDetails(parent, job, withLink) {
    const text = formatDbProgress(job);
    if (text) {
      const line = document.createElement('div');
      line.className = 'small db-progress';
      line.textContent = text;
      if (typeof job.db_progress.percent === 'number') {
        const bar = document.createElement('progress');
        bar.className = 'transfer-progress';
        bar.max = 100;
        bar.value = job.db_progress.percent;
        bar.setAttribute('aria-label', text);
        parent.appendChild(bar);
      }
      parent.appendChild(line);
    }
    if (withLink) appendRunLink(parent, job);
  }
  // Links to the chart of a run, also after its end.
  function appendRunLink(parent, job) {
    if (job.has_run_profile) {
      const runLink = document.createElement('a');
      runLink.className = 'small run-link';
      runLink.href = buildSafeRelativeUrl(
        '/history/run/' + encodeURIComponent(job.operation_id), currentLang, activeTheme(), false
      );
      runLink.textContent = isDe ? 'Schritte und Serverlast ansehen' : 'Show steps and server load';
      parent.appendChild(runLink);
    }
  }
  window.db2wormAppendRunDetails = appendRunDetails;
  window.db2wormAppendRunLink = appendRunLink;
  async function parseJsonResponse(resp) {
    const text = await resp.text();
    if (!resp.ok) {
      throw new Error('HTTP ' + resp.status + ': ' + (text.trim() || resp.statusText));
    }
    try {
      return JSON.parse(text);
    } catch (_) {
      throw new Error('Invalid JSON response (HTTP ' + resp.status + ')');
    }
  }
  function isTailscaleIpv4(host) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(host || '').trim());
    if (!m) return false;
    const a = Number(m[1]), b = Number(m[2]), c = Number(m[3]), d = Number(m[4]);
    return a === 100 && b >= 64 && b <= 127 && c <= 255 && d <= 255;
  }
  function generateStrongPassword(len) {
    // 64 unambiguous characters (256 % 64 === 0 => zero modulo bias)
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#%^*_-';
    const size = Math.max(16, Math.min(64, Number(len) || 32));
    const bytes = new Uint8Array(size);
    window.crypto.getRandomValues(bytes);
    let pw = '';
    for (let i = 0; i < bytes.length; i++) {
      pw += alphabet[bytes[i] & 63];
    }
    return pw;
  }
  /** An operation ID (ULID) that the page can still show when the server does not answer. */
  function newOperationId() {
    const digits = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
    let time = Date.now();
    let id = '';
    for (let i = 0; i < 10; i++) {
      id = digits[time % 32] + id;
      time = Math.floor(time / 32);
    }
    for (const byte of window.crypto.getRandomValues(new Uint8Array(16))) id += digits[byte & 31];
    return id;
  }
  window.db2wormNewOperationId = newOperationId;
  window.db2wormFormatBytes = formatBytesHuman;
  window.db2wormFormatDuration = formatDurationSecs;
  window.db2wormFormatPhase = formatPhaseLabel;
  window.db2wormParseJsonResponse = parseJsonResponse;
  window.db2wormIsTailscaleIpv4 = isTailscaleIpv4;
  window.db2wormGeneratePassword = generateStrongPassword;

  // Global accessible password show/hide & <pre> copy delegation across all pages
  document.addEventListener('click', function (ev) {
    const toggleBtn = ev.target && ev.target.closest ? ev.target.closest('.js-toggle-pw') : null;
    if (toggleBtn) {
      const input = document.getElementById(toggleBtn.getAttribute('data-target') || '');
      if (!input) return;
      const showing = input.type === 'text';
      input.type = showing ? 'password' : 'text';
      toggleBtn.setAttribute('aria-pressed', showing ? 'false' : 'true');
      toggleBtn.textContent = showing ? (isDe ? 'Anzeigen' : 'Show') : (isDe ? 'Verbergen' : 'Hide');
      return;
    }
    const copyBtn = ev.target && ev.target.closest ? ev.target.closest('.js-copy-pre') : null;
    if (copyBtn) {
      const pre = document.getElementById(copyBtn.getAttribute('data-copy-target') || '');
      if (!pre) return;
      if (typeof window.db2wormCopyText === 'function') {
        window.db2wormCopyText(pre.textContent || '', copyBtn);
      }
    }
  });

  // WAI-ARIA tablist ArrowLeft / ArrowRight / Home / End keyboard navigation
  document.addEventListener('keydown', function (ev) {
    const tab = ev.target && ev.target.closest ? ev.target.closest('[role="tab"]') : null;
    if (!tab) return;
    const list = tab.closest('[role="tablist"]');
    if (!list) return;
    const tabs = Array.from(list.querySelectorAll('[role="tab"]')).filter(function (el) {
      return !el.disabled && !el.classList.contains('hidden');
    });
    const idx = tabs.indexOf(tab);
    if (idx === -1 || tabs.length < 2) return;
    let nextIdx = -1;
    if (ev.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length;
    else if (ev.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length;
    else if (ev.key === 'Home') nextIdx = 0;
    else if (ev.key === 'End') nextIdx = tabs.length - 1;
    if (nextIdx >= 0) {
      ev.preventDefault();
      tabs[nextIdx].focus();
      tabs[nextIdx].click();
    }
  });

  // HTTP-safe clipboard helper (works over plain HTTP loopback/LAN/Tailscale where navigator.clipboard is restricted).
  // Never disables the button during feedback and toggles a trailing NBSP for repeated screen-reader announcements.
  let copyAnnounceToggle = false;
  function fallbackExecCopy(text) {
    const prevFocus = document.activeElement;
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-9999px';
    ta.style.left = '-9999px';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    ta.setSelectionRange(0, text.length);
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (_) {
      ok = false;
    }
    ta.remove();
    if (prevFocus && typeof prevFocus.focus === 'function') {
      try { prevFocus.focus({ preventScroll: true }); } catch (_) {}
    }
    return ok;
  }
  window.db2wormCopyText = async function (text, btn, statusEl) {
    const payload = String(text == null ? '' : text);
    let ok = false;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try {
        await navigator.clipboard.writeText(payload);
        ok = true;
      } catch (_) {
        ok = fallbackExecCopy(payload);
      }
    } else {
      ok = fallbackExecCopy(payload);
    }
    if (ok && btn) {
      if (!btn.dataset.origLabel) btn.dataset.origLabel = btn.textContent;
      clearTimeout(Number(btn.dataset.copyTimer || 0));
      btn.textContent = isDe ? '✓ Kopiert!' : '✓ Copied!';
      btn.dataset.copyTimer = String(setTimeout(function () {
        btn.textContent = btn.dataset.origLabel || btn.textContent;
      }, 1600));
    }
    if (statusEl) {
      copyAnnounceToggle = !copyAnnounceToggle;
      const suffix = copyAnnounceToggle ? '\u00A0' : '';
      statusEl.textContent = (ok
        ? (isDe ? 'In die Zwischenablage kopiert.' : 'Copied to clipboard.')
        : (isDe ? 'Kopieren fehlgeschlagen — bitte manuell markieren.' : 'Copy failed — please select and copy manually.')) + suffix;
    }
    return ok;
  };

  // Native <dialog> confirmation helper + automatic handler for destructive forms with data-confirm-message
  const confirmDialog = document.getElementById('db2worm-confirm-dialog');
  const confirmTitleEl = document.getElementById('db2worm-confirm-title');
  const confirmMsgEl = document.getElementById('db2worm-confirm-msg');
  const confirmCancelBtn = document.getElementById('db2worm-confirm-cancel');
  const confirmOkBtn = document.getElementById('db2worm-confirm-ok');
  let confirmResolver = null;
  if (confirmDialog) {
    confirmDialog.addEventListener('close', function () {
      const decision = confirmDialog.returnValue;
      confirmDialog.returnValue = '';
      const resolve = confirmResolver;
      confirmResolver = null;
      if (resolve) resolve(decision === 'confirm');
    });
  }
  window.db2wormConfirm = function (opts) {
    const cfg = opts || {};
    if (!confirmDialog || typeof confirmDialog.showModal !== 'function') {
      return Promise.resolve(window.confirm(cfg.message || (isDe ? 'Wirklich fortfahren?' : 'Continue?')));
    }
    if (confirmTitleEl) confirmTitleEl.textContent = cfg.title || (isDe ? 'Aktion bestätigen' : 'Confirm Action');
    if (confirmMsgEl) confirmMsgEl.textContent = cfg.message || '';
    if (confirmCancelBtn) confirmCancelBtn.textContent = cfg.cancelLabel || (isDe ? 'Abbrechen' : 'Cancel');
    if (confirmOkBtn) {
      confirmOkBtn.textContent = cfg.confirmLabel || (isDe ? 'Bestätigen' : 'Confirm');
      confirmOkBtn.className = 'btn btn-sm ' + (cfg.danger === false ? '' : 'btn-danger');
    }
    confirmDialog.returnValue = '';
    return new Promise(function (resolve) {
      confirmResolver = resolve;
      confirmDialog.showModal();
    });
  };
  document.addEventListener('submit', function (ev) {
    const form = ev.target;
    if (!form || !form.matches || !form.matches('form[data-confirm-message]')) return;
    if (form.dataset.confirmBypass === '1') {
      delete form.dataset.confirmBypass;
      return;
    }
    ev.preventDefault();
    const submitter = ev.submitter || null;
    window.db2wormConfirm({
      title: form.getAttribute('data-confirm-title') || (isDe ? 'Löschen bestätigen' : 'Confirm Removal'),
      message: form.getAttribute('data-confirm-message') || '',
      confirmLabel: form.getAttribute('data-confirm-ok') || (submitter ? submitter.textContent.trim() : (isDe ? 'Entfernen' : 'Delete')),
      cancelLabel: isDe ? 'Abbrechen' : 'Cancel',
      danger: true
    }).then(function (accepted) {
      if (!accepted) return;
      form.dataset.confirmBypass = '1';
      if (typeof form.requestSubmit === 'function') {
        form.requestSubmit(submitter || undefined);
      } else {
        form.submit();
      }
    });
  });
  const SAFE_UI_PATHS = {
    '/': '/',
    '/backup-jobs': '/backup-jobs',
    '/restore': '/restore',
    '/standby': '/standby',
    '/standby/takeover': '/standby/takeover',
    '/servers': '/servers',
    '/files': '/files',
    '/history': '/history',
    '/settings': '/settings',
    '/setup': '/setup'
  };
  const SAFE_PATH_RE = /^\/[a-zA-Z0-9/_-]*$/;
  const SAFE_HASH_RE = /^#[a-zA-Z0-9_-]+$/;
  const rawBodyPath = (document.body && document.body.getAttribute('data-path')) || '/';
  const currentPath = Object.prototype.hasOwnProperty.call(SAFE_UI_PATHS, rawBodyPath)
    ? SAFE_UI_PATHS[rawBodyPath]
    : (/^\/history\/run\/[A-Za-z0-9_-]+$/.test(rawBodyPath) ? rawBodyPath : '/');
  const SAFE_VIEW_PARAMS = ['db', 'engine', 'source', 'stop_at', 'task', 'op', 'q', 'outcome', 'sort', 'dir', 'edit', 'new', 'wizard', 'runs'];

  function activeTheme() {
    return document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
  }
  window.db2wormActiveTheme = activeTheme;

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
    document.querySelectorAll('form input[name="theme"]').forEach(function (inp) {
      inp.value = cleanTheme;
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

  document.querySelector('nav a.active')?.scrollIntoView({ block: 'nearest', inline: 'center' });

  // The standby section moved from /restore to its own page; keep old links working.
  if (window.location.pathname === '/restore' && window.location.hash === '#section-standby') {
    window.location.replace('/standby' + window.location.search);
  }

  // Splits a long page into areas and shows one at a time. Without JavaScript all of them show.
  const areaRoots = Array.from(document.querySelectorAll('[data-areas]'));
  function showArea(root, name) {
    root.querySelectorAll('[data-area]').forEach(function (part) {
      part.classList.toggle('area-off', part.dataset.area !== name);
    });
    root.querySelectorAll('[data-area-tab]').forEach(function (tab) {
      if (tab.dataset.areaTab === name) tab.setAttribute('aria-current', 'true');
      else tab.removeAttribute('aria-current');
    });
    try { sessionStorage.setItem('db2worm_area_' + root.dataset.areas, name); } catch (_) {}
  }
  areaRoots.forEach(function (root) {
    const tabs = Array.from(root.querySelectorAll('[data-area-tab]'));
    if (!tabs.length) return;
    let last = null;
    try { last = sessionStorage.getItem('db2worm_area_' + root.dataset.areas); } catch (_) {}
    const known = tabs.some(function (tab) { return tab.dataset.areaTab === last; });
    showArea(root, known ? last : tabs[0].dataset.areaTab);
    tabs.forEach(function (tab) {
      tab.addEventListener('click', function (e) {
        e.preventDefault();
        e.stopPropagation();
        showArea(root, tab.dataset.areaTab);
        if (tab.hash) history.replaceState(null, '', tab.hash);
      });
    });
  });

  // Shows an element that sits in another area or in a collapsed part of the page.
  function revealElement(target) {
    for (let el = target; el; el = el.parentElement) {
      if (el.tagName === 'DETAILS') el.open = true;
      if (el.dataset.area) {
        const root = el.closest('[data-areas]');
        if (root) showArea(root, el.dataset.area);
      }
    }
  }
  // The browser cannot point at a missing or wrong entry while its field is hidden.
  document.addEventListener('invalid', function (e) {
    if (e.target.checkVisibility && !e.target.checkVisibility()) revealElement(e.target);
  }, true);

  // Opens the parts around the element that the address names, then scrolls to it.
  function revealHashTarget() {
    const target = SAFE_HASH_RE.test(window.location.hash)
      ? document.getElementById(window.location.hash.slice(1))
      : null;
    if (!target) return;
    revealElement(target);
    target.scrollIntoView({ block: 'start' });
  }
  window.addEventListener('hashchange', revealHashTarget);
  revealHashTarget();
  // A second click on the same link does not change the hash.
  document.addEventListener('click', function (e) {
    const link = e.target.closest && e.target.closest('a[href*="#"]');
    if (link && window.location.href === link.href) setTimeout(revealHashTarget, 0);
  });

  // An update restarts the service and may require a new login, so the browser remembers what it waits
  // for. Whichever page loads first on the new version reports the success.
  const UPDATE_KEY = 'db2worm_pending_update';
  const runningVersion = document.body.dataset.version || '';
  function pendingUpdate() {
    try {
      return JSON.parse(localStorage.getItem(UPDATE_KEY) || 'null');
    } catch (_) {
      return null;
    }
  }
  function forgetUpdate() {
    try { localStorage.removeItem(UPDATE_KEY); } catch (_) {}
  }
  const updateNotice = document.getElementById('update-done-notice');
  const waitingFor = pendingUpdate();
  if (updateNotice && waitingFor && waitingFor.from !== runningVersion) {
    forgetUpdate();
    updateNotice.textContent = isDe
      ? 'Update abgeschlossen: Version ' + runningVersion + ' läuft jetzt (vorher ' + waitingFor.from + ').'
      : 'Update finished: version ' + runningVersion + ' is running now (before: ' + waitingFor.from + ').';
    updateNotice.className = 'alert alert-ok';
  }

  // Calls `report(state, seconds)` with `waiting` or `failed` until another version answers, then
  // reloads the page.
  window.db2wormWatchUpdate = function (tag, isInstalling, report) {
    try {
      localStorage.setItem(UPDATE_KEY, JSON.stringify({ from: runningVersion, to: tag }));
    } catch (_) {}
    const started = Date.now();
    // A person has to run the installer by hand on Linux and with the portable ZIP.
    const limitSecs = isInstalling ? 300 : 3600;
    async function look() {
      const seconds = Math.round((Date.now() - started) / 1000);
      try {
        const resp = await fetch('/health', { cache: 'no-store' });
        const data = await resp.json();
        if (data.version && data.version !== runningVersion) {
          // Not a reload: the page may be the answer to a saved form.
          window.location.href = '/settings?lang=' + currentLang + '&version=' + encodeURIComponent(data.version) + '#section-updates';
          return;
        }
      } catch (_) {
        // The service is restarting.
      }
      if (seconds >= limitSecs) {
        forgetUpdate();
        if (isInstalling) report('failed', seconds);
        return;
      }
      report('waiting', seconds);
      setTimeout(look, 2000);
    }
    look();
  };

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
