  // SFTP target (beta), shared by the settings and the wizards. The markup is in sftp_fields.html.
  // Expects `sftpCsrf` and `sftpIsDe` from the page.
  const sftpEl = function (p, name) { return document.getElementById(p + name); };

  function sftpFields(p) {
    return {
      sftp_host: sftpEl(p, 'sftp_host').value,
      sftp_port: sftpEl(p, 'sftp_port').value,
      sftp_username: sftpEl(p, 'sftp_username').value,
      sftp_path: sftpEl(p, 'sftp_path').value,
      sftp_host_key: sftpEl(p, 'sftp_host_key').value
    };
  }

  function sftpLogin(p) {
    return {
      sftp_password_once: sftpEl(p, 'sftp_pw').value || null,
      sftp_private_key_once: sftpEl(p, 'sftp_key').value || null
    };
  }

  function sftpShow(id, ok, title, lines) {
    const box = document.getElementById(id);
    box.className = 'inline-result show ' + (ok === null ? 'info' : (ok ? 'ok' : 'err'));
    box.textContent = '';
    const strong = document.createElement('strong');
    strong.textContent = title;
    box.appendChild(strong);
    (lines || []).forEach(function (line) {
      const div = document.createElement('div');
      div.className = 'small';
      div.textContent = line;
      box.appendChild(div);
    });
    return box;
  }

  async function sftpPost(url, payload) {
    const resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-db2worm-csrf': sftpCsrf },
      body: JSON.stringify(Object.assign({ csrf_token: sftpCsrf }, payload))
    });
    const text = await resp.text();
    if (!resp.ok) throw new Error('HTTP ' + resp.status + ': ' + (text.trim() || resp.statusText));
    return JSON.parse(text);
  }

  // Shows the key of the server and takes it over only after the user has compared it.
  function sftpOfferKey(p, data) {
    if (!data.sftp_host_key) return;
    const box = sftpShow(p + 'sftp-key-result', null,
      sftpIsDe ? 'Der Server zeigt diesen Schlüssel:' : 'The server shows this key:', []);
    const code = document.createElement('code');
    code.style.cssText = 'display:block; margin:6px 0; overflow-wrap:anywhere;';
    code.textContent = data.sftp_host_key;
    box.appendChild(code);
    const hint = document.createElement('div');
    hint.className = 'small';
    hint.textContent = sftpIsDe
      ? 'Vergleiche ihn mit der Angabe deines Anbieters. Übernimm ihn nur, wenn beide gleich sind. Bisher wurden keine Zugangsdaten gesendet.'
      : 'Compare it with the one your provider publishes. Accept it only if both are the same. No login was sent so far.';
    box.appendChild(hint);
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn-success btn-sm js-sftp-accept-key';
    btn.style.marginTop = '8px';
    btn.textContent = sftpIsDe ? 'Schlüssel stimmt, übernehmen' : 'The key is right, accept it';
    btn.addEventListener('click', function () {
      const input = sftpEl(p, 'sftp_host_key');
      input.value = data.sftp_host_key;
      input.dispatchEvent(new Event('input', { bubbles: true }));
      sftpShow(p + 'sftp-key-result', true,
        sftpIsDe ? 'Schlüssel übernommen.' : 'Key accepted.',
        [sftpIsDe ? 'Er gilt, sobald du speicherst.' : 'It applies as soon as you save.']);
    });
    box.appendChild(btn);
  }

  async function sftpReadKey(form, btn) {
    const p = form.dataset.prefix;
    const resultId = p + 'sftp-key-result';
    if (!sftpEl(p, 'sftp_host').value.trim() || !sftpEl(p, 'sftp_username').value.trim()) {
      sftpShow(resultId, false, sftpIsDe ? 'Bitte zuerst Server und Benutzername eintragen.' : 'Enter the server and the user name first.', []);
      return;
    }
    btn.disabled = true;
    sftpShow(resultId, null, sftpIsDe ? 'Frage den Server nach seinem Schlüssel…' : 'Asking the server for its key…', []);
    try {
      const data = await sftpPost('/api/storage/test', Object.assign(sftpFields(p), {
        storage_type: 'sftp',
        network_profile: document.getElementById(form.dataset.netId).value,
        tailscale_target_ip: document.getElementById(form.dataset.tsId).value,
        subdir: document.getElementById(form.dataset.subdirId).value.trim(),
        sftp_host_key: ''
      }));
      if (data.sftp_host_key) {
        sftpOfferKey(p, data);
      } else {
        sftpShow(resultId, !!data.ok, data.summary, ['op=' + data.operation_id]);
      }
    } catch (e) {
      sftpShow(resultId, false, String(e), []);
    } finally {
      btn.disabled = false;
    }
  }

  // The fields stay filled after saving: a server that is not saved yet never gets stored logins,
  // so the connection test still needs what was typed in.
  async function sftpSaveLogin(form, btn) {
    const p = form.dataset.prefix;
    const resultId = p + 'sftp-login-result';
    const login = sftpLogin(p);
    const entries = [
      ['DB2WORM_SFTP_PASSWORD', login.sftp_password_once],
      ['DB2WORM_SFTP_PRIVATE_KEY', login.sftp_private_key_once]
    ].filter(function (entry) { return entry[1] && entry[1].trim(); });
    if (!entries.length) {
      sftpShow(resultId, false, sftpIsDe ? 'Bitte zuerst ein Passwort oder einen privaten Schlüssel eingeben.' : 'Enter a password or a private key first.', []);
      return;
    }
    btn.disabled = true;
    try {
      const lines = [];
      let ok = true;
      for (const entry of entries) {
        const data = await sftpPost('/api/secrets/save', { key: entry[0], value: entry[1] });
        ok = ok && !!data.ok;
        lines.push(data.summary + ' (op=' + data.operation_id + ')');
        if (data.ok && typeof sftpOnSecretSaved === 'function') sftpOnSecretSaved(data);
      }
      sftpShow(resultId, ok, ok
        ? (sftpIsDe ? 'Zugangsdaten verschlüsselt gespeichert.' : 'Login stored encrypted.')
        : (sftpIsDe ? 'Die Zugangsdaten wurden nicht vollständig gespeichert.' : 'The login was not stored completely.'), lines);
    } catch (e) {
      sftpShow(resultId, false, String(e), []);
    } finally {
      btn.disabled = false;
    }
  }

  document.addEventListener('click', function (ev) {
    const btn = ev.target.closest?.('.js-sftp-read-key, .js-sftp-save-login');
    const form = btn?.closest('.js-sftp-form');
    if (!form) return;
    if (btn.classList.contains('js-sftp-read-key')) {
      sftpReadKey(form, btn);
    } else {
      sftpSaveLogin(form, btn);
    }
  });

  // A lock period and a hardware profile make no sense for SFTP: hides them and sets the lock to 0.
  function sftpSyncLockFields(scope, kind, daysId, vendorId) {
    const isSftp = kind === 'sftp';
    scope.querySelectorAll('.js-not-sftp').forEach(function (el) { el.classList.toggle('hidden', isSftp); });
    const days = document.getElementById(daysId);
    const vendor = document.getElementById(vendorId);
    if (days && isSftp && days.value !== '0') {
      days.dataset.beforeSftp = days.value;
      days.value = '0';
      days.dispatchEvent(new Event('input', { bubbles: true }));
    } else if (days && !isSftp && (days.dataset.beforeSftp || vendor.value === 'sftp')) {
      // Coming from a saved SFTP target there is no earlier value: offer the default lock period.
      days.value = days.dataset.beforeSftp || (kind === 'local' ? '0' : '30');
      delete days.dataset.beforeSftp;
      days.dispatchEvent(new Event('input', { bubbles: true }));
    }
    if (vendor && isSftp) {
      if (vendor.value !== 'sftp') vendor.dataset.beforeSftp = vendor.value;
      vendor.value = 'sftp';
    } else if (vendor && vendor.value === 'sftp') {
      vendor.value = vendor.dataset.beforeSftp
        || { s3: 's3_object_lock', local: 'local_usb_offline' }[kind] || 'generic_smb';
    }
  }
