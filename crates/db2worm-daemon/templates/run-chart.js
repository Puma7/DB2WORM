// Steps and server load of one run on a common time axis.
(function () {
  const isDe = document.documentElement.lang === 'de';
  const t = function (de, en) { return isDe ? de : en; };
  const SVG = 'http://www.w3.org/2000/svg';
  const MIB = 1024 * 1024;
  const RIGHT = 14;
  const PANEL_HEIGHT = 84;
  const ROW_HEIGHT = 24;

  function el(name, attrs, parent, text) {
    const node = document.createElementNS(SVG, name);
    Object.keys(attrs).forEach(function (key) { node.setAttribute(key, attrs[key]); });
    if (text !== undefined) node.textContent = text;
    if (parent) parent.appendChild(node);
    return node;
  }
  function html(name, className, parent, text) {
    const node = document.createElement(name);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    if (parent) parent.appendChild(node);
    return node;
  }
  function number(value, digits) {
    return value.toLocaleString(isDe ? 'de-DE' : 'en-US', { minimumFractionDigits: digits, maximumFractionDigits: digits });
  }
  const percent = function (v) { return number(v, v < 10 ? 1 : 0) + ' %'; };
  const speed = function (v) { return number(v / 1e6, 1) + ' MB/s'; };
  const memory = function (v) { return number(v / MIB / 1024, 1) + ' GiB'; };
  function elapsed(ms) {
    const s = Math.round(ms / 1000);
    const two = function (n) { return String(n).padStart(2, '0'); };
    return s >= 3600
      ? Math.floor(s / 3600) + ':' + two(Math.floor(s / 60) % 60) + ':' + two(s % 60)
      : Math.floor(s / 60) + ':' + two(s % 60);
  }
  // Smallest of 1, 2, 5, 10, 20, … that is not below `value`.
  function niceCeil(value) {
    const base = Math.pow(10, Math.floor(Math.log10(value)));
    return [1, 2, 5, 10].map(function (f) { return f * base; }).find(function (v) { return v >= value; });
  }
  function timeStep(duration) {
    const steps = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 14400];
    return 1000 * (steps.find(function (s) { return duration / 1000 / s <= 8; }) || 28800);
  }

  const total = { name: t('Server gesamt', 'Whole server'), css: 'total', area: true };
  const groups = [
    { name: t('Datenbankserver', 'Database server'), css: 'db', key: 'db' },
    { name: '7-Zip / LZLab', css: 'pack', key: 'pack' },
    { name: 'DB2WORM', css: 'own', key: 'own' }
  ];
  function withGroups(field) {
    return [Object.assign({ of: function (s) { return s[field]; } }, total)].concat(groups.map(function (g) {
      return Object.assign({ of: function (s) { return s[g.key][field]; } }, g);
    }));
  }
  function inAndOut(inName, inKey, outName, outKey) {
    return [
      { name: inName, css: 'in', of: function (s) { return s[inKey]; } },
      { name: outName, css: 'out', of: function (s) { return s[outKey]; } }
    ];
  }
  function panels(run) {
    const steps = run.samples.some(function (s) { return typeof s.progress === 'number'; })
      ? [{ title: t('Fortschritt im Schritt', 'Progress of the step'), series: [{ name: t('erledigt', 'done'), css: 'progress', of: function (s) { return s.progress; } }], max: 100, format: percent }]
      : [];
    return steps.concat([
      { title: 'CPU', series: withGroups('cpu'), max: 100, format: percent },
      { title: 'RAM', series: withGroups('mem'), max: run.memoryTotal, format: memory },
      { title: t('Festplatte', 'Disk'), series: inAndOut(t('Lesen', 'Read'), 'disk_read', t('Schreiben', 'Write'), 'disk_write'), format: speed },
      { title: t('Netzwerk', 'Network'), series: inAndOut(t('Empfangen', 'Received'), 'net_in', t('Senden', 'Sent'), 'net_out'), format: speed }
    ]);
  }

  function draw() {
    const root = document.getElementById('run-chart');
    if (!root) return;
    const run = JSON.parse(root.dataset.run);
    const samples = run.samples;
    root.textContent = '';
    const width = Math.max(300, root.clientWidth);
    const left = width < 620 ? 78 : 230;
    const plot = width - left - RIGHT;
    const duration = Math.max(1, run.duration);
    const x = function (ms) { return left + Math.min(1, ms / duration) * plot; };
    const cursors = [];

    function svg(height, label) {
      const node = el('svg', { width: width, height: height, viewBox: '0 0 ' + width + ' ' + height, role: 'img', 'aria-label': label }, root);
      for (let ms = 0; ms <= duration; ms += timeStep(duration)) {
        el('line', { x1: x(ms), x2: x(ms), y1: 0, y2: height, class: 'grid' }, node);
      }
      return node;
    }
    function addCursor(node, height) {
      cursors.push(el('line', { x1: 0, x2: 0, y1: 0, y2: height, class: 'cursor', visibility: 'hidden' }, node));
    }

    const labels = Array.from(new Set(run.steps.map(function (s) { return s.label; })));
    html('h3', '', root, t('Schritte', 'Steps'));
    const isNarrow = left < 100;
    const row = isNarrow ? ROW_HEIGHT + 14 : ROW_HEIGHT;
    const stepsHeight = labels.length * row + 4;
    const steps = svg(stepsHeight, t('Schritte des Laufs', 'Steps of the run'));
    labels.forEach(function (label, i) {
      el('text', isNarrow ? { x: 2, y: i * row + 11 } : { x: left - 10, y: i * row + 16, 'text-anchor': 'end' }, steps, label);
    });
    run.steps.forEach(function (step) {
      const y = labels.indexOf(step.label) * row + (isNarrow ? 16 : 4);
      el('rect', { x: x(step.start), y: y, width: Math.max(2, x(step.end) - x(step.start)), height: ROW_HEIGHT - 8, rx: 3, class: 'step' }, steps);
    });
    addCursor(steps, stepsHeight);

    if (!samples.length) {
      html('p', 'muted', root, t('Der Lauf war zu kurz für Messwerte der Serverlast.', 'The run was too short to measure the server load.'));
    }
    const shown = samples.length ? panels(run) : [];
    shown.forEach(function (panel) {
      const head = html('div', 'run-panel-head', root);
      html('h3', '', head, panel.title);
      const legend = html('div', 'run-legend', head);
      // A program that did not run on this server gets no line.
      panel.series = panel.series.filter(function (s) { return s.area || !s.key || samples.some(function (p) { return s.of(p) > 0; }); });
      panel.series.forEach(function (s) { html('span', 'key ' + s.css, legend, s.name); });
      const highest = Math.max.apply(null, panel.series.map(function (s) { return Math.max.apply(null, samples.map(function (p) { return s.of(p) || 0; })); }));
      const max = panel.max || niceCeil(Math.max(highest, 1e6));
      const y = function (v) { return 6 + (1 - Math.min(1, v / max)) * (PANEL_HEIGHT - 12); };
      const node = svg(PANEL_HEIGHT, panel.title);
      [0, max / 2, max].forEach(function (v) {
        el('line', { x1: left, x2: left + plot, y1: y(v), y2: y(v), class: v ? 'grid' : 'axis' }, node);
        el('text', { x: left - 8, y: Math.min(PANEL_HEIGHT - 3, y(v) + 4), 'text-anchor': 'end' }, node, panel.format(v).replace(/[.,]0(?= )/, ''));
      });
      panel.series.forEach(function (s) {
        // The progress has gaps, and it starts again at 0 in the next step.
        const runs = [[]];
        let last = null;
        samples.forEach(function (p) {
          const v = s.of(p);
          if (typeof v !== 'number' || (s.css === 'progress' && last !== null && v < last)) runs.push([]);
          last = typeof v === 'number' ? v : null;
          if (last !== null) runs[runs.length - 1].push(x(p.t).toFixed(1) + ',' + y(v).toFixed(1));
        });
        if (s.area) {
          el('polygon', { points: x(samples[0].t) + ',' + y(0) + ' ' + runs[0].join(' ') + ' ' + x(samples[samples.length - 1].t) + ',' + y(0), class: 'area' }, node);
        }
        runs.forEach(function (points) {
          if (points.length === 1) {
            const at = points[0].split(',');
            el('circle', { cx: at[0], cy: at[1], r: samples.length === 1 ? 4 : 2, class: 'dot ' + s.css }, node);
          } else if (points.length) {
            el('polyline', { points: points.join(' '), class: 'line ' + s.css }, node);
          }
        });
      });
      addCursor(node, PANEL_HEIGHT);
    });

    const axis = el('svg', { width: width, height: 20, 'aria-hidden': 'true' }, root);
    for (let ms = 0; ms <= duration; ms += timeStep(duration)) {
      el('text', { x: x(ms), y: 14, 'text-anchor': 'middle' }, axis, elapsed(ms));
    }

    const tip = html('div', 'run-tip', root);
    tip.hidden = true;
    const clock = new Intl.DateTimeFormat(isDe ? 'de-DE' : 'en-GB', { timeZone: document.body.dataset.timeZone || 'UTC', timeStyle: 'medium' });
    function showAt(event) {
      const box = root.getBoundingClientRect();
      const px = event.clientX - box.left;
      if (px < left || px > left + plot) return hide();
      const ms = (px - left) / plot * duration;
      cursors.forEach(function (c) {
        c.setAttribute('x1', px);
        c.setAttribute('x2', px);
        c.setAttribute('visibility', 'visible');
      });
      tip.textContent = '';
      html('strong', '', tip, elapsed(ms) + ' · ' + clock.format(new Date(Date.parse(run.started) + ms)));
      run.steps.filter(function (s) { return s.start <= ms && ms < s.end; }).forEach(function (s) {
        html('div', '', tip, s.label + (s.database ? ' · ' + s.database : ''));
      });
      const sample = samples.find(function (s) { return s.t >= ms; }) || samples[samples.length - 1];
      if (sample) {
        shown.forEach(function (panel) {
          html('div', 'run-tip-title', tip, panel.title);
          panel.series.forEach(function (s) {
            const line = html('div', 'run-tip-row', tip);
            html('span', 'key ' + s.css, line, s.name);
            const value = s.of(sample);
            html('span', '', line, typeof value === 'number' ? panel.format(value) : '–');
          });
        });
      }
      tip.hidden = false;
      const beside = px + 16 + tip.offsetWidth <= width ? px + 16 : px - 16 - tip.offsetWidth;
      tip.style.left = Math.max(0, beside) + 'px';
      tip.style.top = Math.max(0, Math.min(event.clientY - box.top - 20, root.clientHeight - tip.offsetHeight)) + 'px';
    }
    function hide() {
      tip.hidden = true;
      cursors.forEach(function (c) { c.setAttribute('visibility', 'hidden'); });
    }
    root.onpointermove = showAt;
    root.onpointerdown = showAt;
    root.onpointerleave = hide;
  }

  async function refresh() {
    const body = document.getElementById('run-body');
    if (body.dataset.live !== 'true') return;
    try {
      const response = await fetch(window.location.href, { cache: 'no-store' });
      const page = new DOMParser().parseFromString(await response.text(), 'text/html');
      const fresh = page.getElementById('run-body');
      const chart = document.getElementById('run-chart');
      // Do not pull the values away from under the mouse.
      if (fresh && !(chart && chart.matches(':hover') && fresh.dataset.live === 'true')) {
        body.replaceWith(fresh);
        draw();
      }
    } catch (_) {
      // The next attempt may work again.
    }
    setTimeout(refresh, 3000);
  }

  draw();
  let lastWidth = window.innerWidth;
  window.addEventListener('resize', function () {
    if (window.innerWidth === lastWidth) return;
    lastWidth = window.innerWidth;
    draw();
  });
  setTimeout(refresh, 3000);
})();
