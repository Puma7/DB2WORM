// Result of a full compression benchmark: method × level, and where time and size meet best.
// The server calculates all times (`/api/benchmark/compression/matrix`); this file only draws.
(function () {
  const isDe = document.documentElement.lang === 'de';
  const t = function (de, en) { return isDe ? de : en; };
  const SVG = 'http://www.w3.org/2000/svg';
  const COLUMN_NAMES = { store: t('ohne', 'none'), lz4: 'LZ4', fast1: 'Fast 1', l1: 'L1', l2: 'L2', l3: 'L3', l4: 'L4', l5: 'L5' };
  const METRICS = [
    { key: 'time', name: t('Gesamtzeit', 'Total time'), of: function (c) { return c.total_minutes; }, text: function (c) { return minutes(c.total_minutes); }, small: function (c) { return percent(c.savings_percent); }, lowIsGood: true },
    { key: 'savings', name: t('Ersparnis', 'Savings'), of: function (c) { return c.savings_percent; }, text: function (c) { return percent(c.savings_percent); }, small: function (c) { return gib(c.archive_gb); } },
    { key: 'cpu', name: t('CPU-Last', 'CPU load'), of: function (c) { return c.cpu_percent; }, text: function (c) { return c.cpu_percent === null ? '–' : percent(c.cpu_percent); }, small: function (c) { return minutes(c.pack_minutes); }, lowIsGood: true }
  ];

  function html(name, className, parent, text) {
    const node = document.createElement(name);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    if (parent) parent.appendChild(node);
    return node;
  }
  function el(name, attrs, parent, text) {
    const node = document.createElementNS(SVG, name);
    Object.keys(attrs).forEach(function (key) { node.setAttribute(key, attrs[key]); });
    if (text !== undefined) node.textContent = text;
    if (parent) parent.appendChild(node);
    return node;
  }
  function number(value, digits) {
    return value.toLocaleString(isDe ? 'de-DE' : 'en-US', { minimumFractionDigits: digits, maximumFractionDigits: digits });
  }
  function percent(v) { return number(Math.round(v) + 0, 0) + ' %'; }
  function gib(v) { return number(v, v < 10 ? 1 : 0) + ' GiB'; }
  function minutes(v) {
    if (v < 10) return number(v, 1) + ' min';
    const total = Math.round(v);
    return total < 120 ? total + ' min' : Math.floor(total / 60) + ' h ' + String(total % 60).padStart(2, '0');
  }
  function niceStep(span, count) {
    const raw = span / count;
    const base = Math.pow(10, Math.floor(Math.log10(raw)));
    return base * [1, 2, 5, 10].find(function (f) { return f * base >= raw; });
  }

  function cellsOf(view) {
    return view.rows.flatMap(function (row) { return row.cells; }).filter(Boolean);
  }
  function pickNames(view, cell) {
    const p = view.picks;
    if (!p) return [];
    return [
      [p.sweet_spot, 'Sweet Spot'],
      [p.fastest, t('Am schnellsten', 'Fastest')],
      [p.smallest, t('Am kleinsten', 'Smallest')]
    ].filter(function (e) { return e[0] === cell.result; }).map(function (e) { return e[1]; });
  }
  function describeTime(cell) {
    return cell.upload_minutes === null
      ? t('Packen ', 'Packing ') + minutes(cell.pack_minutes)
      : t('Packen ', 'Packing ') + minutes(cell.pack_minutes) + ' + Upload ' + minutes(cell.upload_minutes);
  }

  function drawPicks(root, state) {
    const view = state.view;
    if (!view.picks) {
      html('p', 'muted', root, t('Kein Verfahren bleibt bei dieser Datenbankgröße im Zeitlimit.', 'No method stays within the time limit at this database size.'));
      return;
    }
    const cells = cellsOf(view);
    const grid = html('div', 'bench-picks', root);
    [
      ['sweet_spot', 'Sweet Spot', t('Kleinstes Archiv, das höchstens 10 % länger dauert als das schnellste Verfahren.', 'Smallest archive that takes at most 10% longer than the fastest method.')],
      ['fastest', view.upload_mbit_s === null ? t('Am schnellsten gepackt', 'Fastest packing') : t('Am schnellsten fertig', 'Finished first'), t('Kürzeste Gesamtzeit.', 'Shortest total time.')],
      ['smallest', t('Am kleinsten', 'Smallest'), t('Belegt am wenigsten Speicher.', 'Uses the least storage.')]
    ].forEach(function (pick) {
      const cell = cells.find(function (c) { return c.result === view.picks[pick[0]]; });
      const box = html('div', 'bench-pick' + (pick[0] === 'sweet_spot' ? ' is-sweet' : ''), grid);
      html('div', 'bench-pick-title', box, pick[1]);
      html('strong', 'bench-pick-label', box, cell.label);
      html('div', 'bench-pick-value', box, minutes(cell.total_minutes) + ' · ' + gib(cell.archive_gb));
      html('div', 'small muted', box, describeTime(cell) + ' · ' + percent(cell.savings_percent) + t(' gespart · ', ' saved · ') + cell.threads + ' Threads');
      html('div', 'small muted', box, pick[2]);
      box.appendChild(state.applyButton(cell));
    });
  }

  // What earlier backups really needed, so that everyone can judge the estimate.
  function drawBackups(root, state) {
    if (!state.backups.length) return;
    const isOff = state.backups.some(function (b) {
      return Math.abs(b.savings_percent - b.expected_savings_percent) > 5
        || (b.pack_minutes !== null && Math.max(b.pack_minutes / b.expected_pack_minutes, b.expected_pack_minutes / b.pack_minutes) > 1.3);
    });
    html('h3', '', root, t('Vergleich mit deinen Backups', 'Compared with your backups'));
    html('p', isOff ? 'bench-off' : 'small muted', root, !isOff
      ? t('Der Test passt gut zu dem, was echte Backups gebraucht haben.', 'The test fits what real backups needed.')
      : state.record.real_backup
        ? t('Echte Backups weichen deutlich vom Test ab. Das Backup lief vielleicht mit einer anderen Zahl von Threads, oder der Server war gerade beschäftigt.', 'Real backups differ clearly from the test. The backup may have used another number of threads, or the server was busy.')
        : t('Vorsicht: Echte Backups weichen deutlich vom Test ab. Die Vorschläge oben passen deshalb vielleicht nicht zu deiner Datenbank. Miss oben mit deiner Datenbank.', 'Careful: real backups differ clearly from the test, so the suggestions above may not fit your database. Measure with your database above.'));
    const table = html('table', 'bench-backups', html('div', 'table-wrap', root));
    const head = html('tr', '', html('thead', '', table));
    [t('Backup', 'Backup'), t('Gespart: echt', 'Saved: real'), t('laut Test', 'by the test'), t('Packen: echt', 'Packing: real'), t('laut Test', 'by the test')]
      .forEach(function (name) { html('th', '', head, name); });
    const body = html('tbody', '', table);
    state.backups.forEach(function (b) {
      const line = html('tr', '', body);
      const name = html('td', '', line);
      html('strong', '', name, b.label);
      html('div', 'small muted', name, b.database + ' · ' + window.db2wormFormatTime(b.created_at_utc) + ' · ' + gib(b.size_gb));
      [percent(b.savings_percent), percent(b.expected_savings_percent), b.pack_minutes === null ? '–' : minutes(b.pack_minutes), minutes(b.expected_pack_minutes)]
        .forEach(function (value) { html('td', 'mono', line, value); });
    });
  }

  function drawTable(root, state) {
    const view = state.view;
    const metric = METRICS.find(function (m) { return m.key === state.metric; });
    const bar = html('div', 'bench-metrics', root);
    html('span', 'small muted', bar, t('Farbe und Wert:', 'Color and value:'));
    METRICS.forEach(function (m) {
      const button = html('button', 'btn btn-secondary btn-sm', bar, m.name);
      button.type = 'button';
      button.setAttribute('aria-pressed', String(m === metric));
      button.addEventListener('click', function () { state.metric = m.key; state.redraw(); });
    });
    html('span', 'small muted', bar, metric.key === 'cpu'
      ? t('kräftiger = weniger Last; darunter die Packzeit', 'stronger = less load; packing time below')
      : metric.key === 'time'
        ? t('kräftiger = schneller; darunter die Ersparnis', 'stronger = faster; savings below')
        : t('kräftiger = kleiner; darunter die Archivgröße', 'stronger = smaller; archive size below'));

    const values = cellsOf(view).map(metric.of).filter(function (v) { return v !== null; });
    // One extreme level must not make all the others look alike, so color follows the rank.
    const sorted = values.slice().sort(function (a, b) { return a - b; });
    const strength = function (v) {
      if (v === null || sorted.length < 2) return 0;
      const rank = sorted.indexOf(v) / (sorted.length - 1);
      return metric.lowIsGood ? 1 - rank : rank;
    };
    const table = html('table', 'bench-matrix', html('div', 'table-wrap', root));
    const head = html('tr', '', html('thead', '', table));
    html('th', '', head, t('Verfahren', 'Method'));
    view.columns.forEach(function (c) { html('th', '', head, COLUMN_NAMES[c] || c); });
    const body = html('tbody', '', table);
    view.rows.forEach(function (row) {
      const tr = html('tr', '', body);
      html('th', '', tr, row.label).scope = 'row';
      row.cells.forEach(function (cell) {
        const td = html('td', '', tr);
        if (!cell) return;
        const names = pickNames(view, cell);
        const button = html('button', 'bench-cell' + (cell.is_candidate ? '' : ' is-out') + (names.includes('Sweet Spot') ? ' is-sweet' : ''), td);
        button.type = 'button';
        button.style.setProperty('--strength', (6 + 40 * strength(metric.of(cell))).toFixed(0) + '%');
        button.setAttribute('aria-pressed', String(cell.result === state.selected));
        button.title = cell.label + ' · ' + describeTime(cell) + ' · ' + gib(cell.archive_gb);
        html('strong', '', button, metric.text(cell));
        html('span', '', button, metric.small(cell));
        names.forEach(function (name) { html('span', 'bench-mark', button, name); });
        button.addEventListener('click', function () { state.selected = cell.result; state.redraw(); });
      });
    });

    const cell = cellsOf(view).find(function (c) { return c.result === state.selected; });
    if (!cell) return;
    const detail = html('div', 'bench-detail', root);
    const text = html('div', '', detail);
    html('strong', '', text, cell.label + ' · ' + cell.threads + ' Threads');
    html('div', 'small muted', text, [
      describeTime(cell) + (cell.upload_minutes === null ? '' : ' = ' + minutes(cell.total_minutes)),
      gib(cell.archive_gb) + ' (' + number(cell.savings_percent, 1) + ' %' + t(' gespart)', ' saved)'),
      cell.cpu_percent === null ? '' : t('Server zu ', 'server load ') + percent(cell.cpu_percent) + t(' ausgelastet', '')
    ].filter(Boolean).join(' · '));
    if (!cell.is_candidate) {
      html('div', 'small', text, cell.exceeds_timeout
        ? t('Wird nicht vorgeschlagen: Das Packen dauert über 3,5 Stunden.', 'Not suggested: packing takes more than 3.5 hours.')
        : t('Wird nicht vorgeschlagen: Dieses Archiv wäre nicht verschlüsselt.', 'Not suggested: this archive would not be encrypted.'));
    }
    detail.appendChild(state.applyButton(cell));
  }

  function drawChart(root, state) {
    const view = state.view;
    // Settings far off would squeeze all others into one corner.
    const all = cellsOf(view);
    const fastest = Math.min.apply(null, all.map(function (c) { return c.total_minutes; }));
    const smallest = Math.min.apply(null, all.map(function (c) { return c.archive_gb; }));
    const near = all.filter(function (c) {
      return pickNames(view, c).includes('Sweet Spot') || (c.total_minutes <= fastest * 2.5 && c.archive_gb <= smallest * 2);
    });
    // The fastest can be far too large and the smallest far too slow.
    const cells = near.length ? near : all;
    html('h3', '', root, t('Zeit und Größe im Vergleich', 'Time against size'));
    html('p', 'small muted', root, t('Jeder Punkt ist ein Verfahren. Links unten ist am besten: schnell fertig und klein.', 'Each dot is one setting. Bottom left is best: finished soon and small.')
      + (cells.length < all.length ? ' ' + (all.length - cells.length) + t(' deutlich langsamere oder größere fehlen hier.', ' much slower or larger ones are left out.') : ''));
    const box = html('div', 'bench-chart', root);
    const width = Math.max(220, box.clientWidth);
    const height = 300;
    const pad = { left: 62, right: 18, top: 12, bottom: 40 };
    const range = function (values) {
      const low = Math.min.apply(null, values);
      const high = Math.max.apply(null, values);
      const step = niceStep(Math.max(high - low, high * 0.05, 0.1), 5);
      return { step: step, from: Math.max(0, Math.floor(low / step - 0.2) * step), to: Math.ceil(high / step + 0.2) * step };
    };
    const xs = range(cells.map(function (c) { return c.total_minutes; }));
    const ys = range(cells.map(function (c) { return c.archive_gb; }));
    const x = function (v) { return pad.left + (v - xs.from) / (xs.to - xs.from) * (width - pad.left - pad.right); };
    const y = function (v) { return height - pad.bottom - (v - ys.from) / (ys.to - ys.from) * (height - pad.top - pad.bottom); };
    const digits = function (step) { return step < 1 ? 1 : 0; };
    const svg = el('svg', { width: width, height: height, role: 'img', 'aria-label': t('Gesamtzeit und Archivgröße aller Verfahren', 'Total time and archive size of all settings') }, box);
    for (let v = xs.from; v <= xs.to + xs.step / 1000; v += xs.step) {
      el('line', { x1: x(v), x2: x(v), y1: pad.top, y2: height - pad.bottom, class: 'grid' }, svg);
      el('text', { x: x(v), y: height - pad.bottom + 16, 'text-anchor': 'middle' }, svg, number(v, digits(xs.step)));
    }
    for (let v = ys.from; v <= ys.to + ys.step / 1000; v += ys.step) {
      el('line', { x1: pad.left, x2: width - pad.right, y1: y(v), y2: y(v), class: 'grid' }, svg);
      el('text', { x: pad.left - 8, y: y(v) + 4, 'text-anchor': 'end' }, svg, number(v, digits(ys.step)));
    }
    el('text', { x: width - pad.right, y: height - 6, 'text-anchor': 'end' }, svg,
      view.upload_mbit_s === null ? t('Packzeit in Minuten', 'Packing time in minutes') : t('Packen + Upload in Minuten', 'Packing + upload in minutes'));
    el('text', { x: 4, y: 12 }, svg, 'GiB');

    const tip = html('div', 'run-tip', box);
    tip.hidden = true;
    const isPick = function (c) { return pickNames(view, c).length > 0; };
    const labels = [];
    cells.slice().sort(function (a, b) { return isPick(a) - isPick(b); }).forEach(function (cell) {
      const names = pickNames(view, cell);
      const cx = x(cell.total_minutes);
      const cy = y(cell.archive_gb);
      const kind = names.includes('Sweet Spot') ? ' is-sweet' : names.length ? ' is-pick' : '';
      const group = el('g', { class: 'bench-dot' + kind }, svg);
      el('circle', { cx: cx, cy: cy, r: 14, class: 'hit' }, group);
      el('circle', { cx: cx, cy: cy, r: kind ? 7 : 4.5, class: 'dot' }, group);
      if (names.length) labels.push({ x: cx, y: cy, text: names.join(' + ') });
      group.addEventListener('pointerenter', function () {
        tip.textContent = '';
        html('strong', '', tip, cell.label);
        [[t('Gesamt', 'Total'), minutes(cell.total_minutes)], [t('Packen', 'Packing'), minutes(cell.pack_minutes)],
          ['Upload', cell.upload_minutes === null ? '–' : minutes(cell.upload_minutes)], [t('Archiv', 'Archive'), gib(cell.archive_gb)],
          [t('Ersparnis', 'Savings'), number(cell.savings_percent, 1) + ' %']].forEach(function (pair) {
          const line = html('div', 'run-tip-row', tip);
          html('span', '', line, pair[0]);
          html('span', '', line, pair[1]);
        });
        tip.hidden = false;
        tip.style.left = Math.max(0, cx + 16 + tip.offsetWidth <= width ? cx + 16 : cx - 16 - tip.offsetWidth) + 'px';
        tip.style.top = Math.max(0, Math.min(cy - 20, height - tip.offsetHeight)) + 'px';
      });
      group.addEventListener('pointerleave', function () { tip.hidden = true; });
      group.addEventListener('click', function () { state.selected = cell.result; state.redraw(); });
    });
    // Labels last: above the dot, or below it when another label is already there.
    const placed = [];
    labels.sort(function (a, b) { return a.y - b.y; }).forEach(function (label) {
      const half = label.text.length * 3.6;
      const lx = Math.max(pad.left + half, Math.min(width - pad.right - half, label.x));
      const isTaken = placed.some(function (other) {
        return Math.abs(other.x - lx) < other.half + half && Math.abs(other.y - label.y) < 32;
      });
      const ly = label.y + (isTaken ? 24 : -13);
      placed.push({ x: lx, y: label.y, half: half });
      el('text', { x: lx, y: ly, 'text-anchor': 'middle', class: 'bench-dot-label' }, svg, label.text);
    });
  }

  function drawThreads(root, state) {
    const tests = state.record.matrix.thread_tests || [];
    if (!tests.length) return;
    html('h3', '', root, t('Wie viele CPU-Threads lohnen sich?', 'How many CPU threads pay off?'));
    html('p', 'small muted', root, t('Gewählt ist die kleinste Zahl, die mindestens 90 % der besten Geschwindigkeit erreicht. Reichen weniger Threads, bleiben Kerne für den Datenbankserver frei.', 'The smallest number that reaches at least 90% of the best speed is chosen. If fewer threads are enough, cores stay free for the database server.'));
    const grid = html('div', 'field-grid-2', root);
    [['lz_lab', 'LZLab'], ['seven_zip', '7-Zip / ZIP']].forEach(function (family) {
      const own = tests.filter(function (test) { return test.family === family[0]; });
      if (!own.length) return;
      const best = Math.max.apply(null, own.map(function (test) { return test.mib_per_sec; }));
      const box = html('div', 'bench-threads', grid);
      html('strong', '', box, family[1]);
      own.forEach(function (test) {
        const line = html('div', 'bench-thread' + (test.chosen ? ' is-chosen' : ''), box);
        html('span', '', line, test.threads + (test.threads === 1 ? ' Thread' : ' Threads'));
        html('span', 'bench-bar', html('span', 'bench-track', line)).style.width = (100 * test.mib_per_sec / best).toFixed(1) + '%';
        html('span', '', line, number(test.mib_per_sec, 0) + ' MiB/s' + (typeof test.cpu_percent === 'number' ? ' · CPU ' + percent(test.cpu_percent) : '') + (test.chosen ? ' ✓' : ''));
      });
    });
  }

  function drawNotes(root, state) {
    const skipped = state.record.matrix.skipped || [];
    if (skipped.length) {
      const box = html('details', '', root);
      html('summary', 'small', box, t('Nicht gemessen: ', 'Not measured: ') + skipped.length);
      skipped.forEach(function (s) { html('div', 'small muted', box, s.label + ': ' + s.reason); });
    }
    if (state.record.sample_source.kind === 'synthetic_db_pages') {
      html('p', 'small muted', root, t('Gemessen mit erzeugten Beispieldaten. Wie viel Platz du sparst und welches Verfahren vorn liegt, hängt von deinen Daten ab. Genauer ist oben die Messung mit deiner Datenbank.', 'Measured with generated sample data. How much space you save and which method wins depends on your data. The measurement with your database, above, is more accurate.'));
    }
    html('p', 'small muted', root, t('Die Zeit gilt für das Packen samt Prüfung und den Upload. Nicht enthalten: das Backup der Datenbank selbst, eine langsame Festplatte und das Zurücklesen vom Speicher. LZLab enthält immer Reparaturdaten.', 'The time covers packing with its check and the upload. Not included: the database backup itself, a slow disk, and reading back from the storage. LZLab always includes repair data.'));
  }

  // Shows `record` in `root`. `applyButton(row, threads)` returns the button that takes over a row.
  window.db2wormShowBenchMatrix = function (root, record, applyButton) {
    root.textContent = '';
    const inputs = html('div', 'bench-inputs', root);
    const field = function (label, value, attrs) {
      const box = html('label', 'field', inputs);
      html('span', 'field-label', box, label);
      const input = html('input', '', box);
      input.type = 'number';
      Object.assign(input, attrs);
      input.value = value;
      return input;
    };
    const size = field(t('Datenbankgröße (GiB)', 'Database size (GiB)'), record.projected_db_gb, { min: 1, max: 100000, id: 'matrix_db_gb' });
    const upload = field('Upload (Mbit/s)', record.upload_speed ? Math.round(record.upload_speed.mb_per_sec * 8) : '', { min: 1, max: 100000, step: 'any', id: 'matrix_upload' });
    const note = html('span', 'small muted', inputs);
    const output = html('div', 'bench-output', root);
    const state = {
      record: record,
      view: null,
      backups: [],
      metric: 'time',
      selected: null,
      applyButton: function (cell) { return applyButton(record.results[cell.result], cell.threads); }
    };
    state.redraw = function () {
      const top = window.scrollY;
      output.textContent = '';
      [drawPicks, drawBackups, drawTable, drawChart, drawThreads, drawNotes].forEach(function (draw) { draw(output, state); });
      window.scrollTo(window.scrollX, top);
    };
    const sources = {
      backup: t('Upload gemessen beim letzten großen Backup.', 'Upload measured during the last large backup.'),
      benchmark: t('Upload gemessen im Upload-Test.', 'Upload measured in the upload test.')
    };
    let latest = 0;
    let isUploadEdited = false;
    async function load() {
      const request = ++latest;
      const query = new URLSearchParams({ id: record.id });
      if (size.value) query.set('db_gb', size.value);
      if (isUploadEdited && upload.value) query.set('upload_mbit_s', upload.value);
      try {
        const response = await fetch('/api/benchmark/compression/matrix?' + query, { cache: 'no-store' });
        const data = await window.db2wormParseJsonResponse(response);
        if (request !== latest) return;
        if (!data.ok) {
          note.textContent = data.error;
          return;
        }
        state.view = data.view;
        state.backups = data.backups || [];
        if (state.selected === null && data.view.picks) state.selected = data.view.picks.sweet_spot;
        note.textContent = data.view.upload_mbit_s === null
          ? t('Upload-Geschwindigkeit eintragen, sonst zählt nur das Packen.', 'Enter the upload speed, otherwise only packing counts.')
          : (sources[data.view.upload_source] ? sources[data.view.upload_source] + ' ' : '') + t('Änderungen rechnen sofort um, ohne neue Messung.', 'Changes apply at once, without a new measurement.');
        state.redraw();
      } catch (err) {
        if (request === latest) note.textContent = String(err);
      }
    }
    let timer;
    const later = function () {
      clearTimeout(timer);
      timer = setTimeout(load, 250);
    };
    size.addEventListener('input', later);
    upload.addEventListener('input', function () { isUploadEdited = true; later(); });
    load();
  };
})();
