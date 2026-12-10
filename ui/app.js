// Secret Guard's page: the findings dashboard, scans with progress, the live paste-box check, the baseline and the pre-commit hook per repo.
(function () {
  'use strict';
  const { h, api, guard, toast, table, empty, badge, stat, bar, actions, tabs, when, pickPath, confirm, watchJob } = window.kit;
  const root = document.getElementById('app');
  const SEV = ['critical', 'high', 'medium', 'low'];
  const SEV_KIND = { critical: 'bad', high: 'warn', medium: 'info', low: '' };
  // A link can open the paste box with text in it: #check&text=... (the text never leaves the page's address).
  const linked = new URLSearchParams(location.hash.slice(1));
  let linkedText = location.hash.startsWith('#check&') ? linked.get('text') || '' : '';
  if (linkedText) history.replaceState(null, '', '#check');
  const state = { tab: 'findings', filters: { severity: '', detector: '', q: '' }, summary: null, watching: new Set() };

  const sevBadge = (s) => h('span', { class: 'sg-sev sg-sev--' + s, text: s });
  const where = (f) => {
    let w = (f.file || 'text') + (f.line ? ':' + f.line : '');
    return h('div', { class: 'sg-where' }, h('span', { class: 'mono', text: w }),
      f.commit_id ? h('span', { class: 'k-muted k-small', text: ' @' + f.commit_id.slice(0, 8) + (f.author_date ? ' · ' + f.author_date.slice(0, 10) : '') }) : null,
      f.kind && f.target ? h('div', { class: 'k-muted k-small sg-target', title: f.target + ' · seen ' + when(f.last_seen), text: (f.kind === 'git' ? 'history of ' : 'in ') + f.target.split(/[\\/]/).filter(Boolean).pop() }) : null);
  };

  async function scan(kind) {
    const path = await pickPath({ title: kind === 'git' ? 'Choose a git repository' : 'Choose a folder to scan' });
    if (!path) return;
    const job = await guard(() => api('api/scan', { body: { kind, path } }));
    if (job) { toast('Scanning ' + path, 'info'); follow(job.id); if (state.tab === 'findings') show('findings'); }
  }

  async function follow(id) {
    if (state.watching.has(id)) return;
    state.watching.add(id);
    const job = await watchJob(id, (j) => {
      const el = document.querySelector('[data-job="' + id + '"]');
      if (el) el.replaceWith(jobCard(j));
    }, 600).catch(() => null);
    state.watching.delete(id);
    if (job) toast(job.state === 'done' ? (job.text || 'Scan done').split('\n')[0] : job.title + ': ' + job.state, job.state === 'done' ? 'ok' : 'error', 7000);
    if (state.tab === 'findings') show('findings');
  }

  function jobCard(j) {
    return h('div', { class: 'k-card sg-job', 'data-job': j.id },
      h('div', { class: 'k-row' }, h('span', { class: 'k-spin' }), h('b', { class: 'k-grow', text: j.title }),
        h('span', { class: 'k-muted k-small', text: j.total ? Math.round(j.done) + ' of ' + Math.round(j.total) : '' }),
        h('button', { class: 'k-btn k-btn--ghost', text: 'Stop', onclick: () => guard(() => api('api/_kit/jobs/' + j.id + '/cancel', { method: 'POST' })) })),
      bar(j.done || 0, j.total || 0), h('div', { class: 'k-muted k-small mono sg-msg', text: j.message || 'starting…' }));
  }

  async function accept(f) {
    const reason = h('input', { class: 'k-input', placeholder: 'Why it is fine, like "test fixture"', style: { width: '100%' } });
    const ok = await window.kit.sheet('Accept as a false positive?', h('div', { class: 'k-field' },
      h('p', null, f.name + ' ', h('code', { text: f.preview }), ' in ' + (f.file || 'text') + '. It will no longer be reported anywhere, the pre-commit hooks included.'),
      reason), [['Cancel', false], ['Accept', true, 'primary']]);
    if (!ok) return;
    if (await guard(() => api('api/baseline', { body: { fingerprint: f.fingerprint, reason: reason.value } }), 'Accepted')) show(state.tab);
  }

  async function findingsView() {
    const [s, list] = await Promise.all([api('api/summary'), api('api/findings', { query: Object.assign({ limit: 300 }, state.filters) })]);
    state.summary = s;
    for (const j of s.running) follow(j.id);
    const running = s.running.map(jobCard);
    if (!s.total && !s.scans.length) {
      return [...running, h('div', { class: 'k-card' }, empty('No scans yet',
        'Scan a project folder to find API keys, tokens, private keys and passwords in it. ' + s.detector_count + ' detectors, nothing leaves this PC.',
        h('div', { class: 'k-row' }, h('button', { class: 'k-btn k-btn--primary', text: 'Scan a folder', onclick: () => scan('path') }),
          h('button', { class: 'k-btn', text: 'Scan git history', onclick: () => scan('git') }))))];
    }
    const tiles = h('div', { class: 'sg-tiles' },
      h('div', { class: 'k-card sg-tile sg-tile--total' }, stat(String(s.total), s.total === 1 ? 'open finding' : 'open findings')),
      SEV.map((k) => h('div', { class: 'k-card sg-tile sg-tile--' + k + (state.filters.severity === k ? ' is-on' : ''), onclick: () => { state.filters.severity = state.filters.severity === k ? '' : k; show('findings'); } },
        stat(String(s.severity[k] || 0), k))),
      h('div', { class: 'k-card sg-tile' }, stat(String(s.baseline), 'accepted')));
    const groups = h('div', { class: 'k-grid' }, groupCard('By detector', s.detectors, 'detector'), groupCard('By file', s.files, 'file'));
    const filterBar = h('div', { class: 'k-row' },
      h('select', { class: 'k-select', onchange: (e) => { state.filters.severity = e.target.value; show('findings'); } },
        h('option', { value: '', text: 'Every severity' }), SEV.map((k) => h('option', { value: k, text: k, selected: state.filters.severity === k }))),
      h('select', { class: 'k-select', onchange: (e) => { state.filters.detector = e.target.value; show('findings'); } },
        h('option', { value: '', text: 'Every detector' }), s.detectors.map((d) => h('option', { value: d.key, text: d.label, selected: state.filters.detector === d.key }))),
      searchBox(),
      (state.filters.severity || state.filters.detector || state.filters.q) ? h('button', { class: 'k-btn k-btn--ghost', text: 'Clear filters', onclick: () => { state.filters = { severity: '', detector: '', q: '' }; show('findings'); } }) : null,
      h('span', { class: 'k-muted k-small', text: list.total + ' shown' }));
    const rows = table(list.findings, [
      { label: 'Severity', render: (f) => sevBadge(f.severity) },
      { label: 'Secret', render: (f) => h('div', { class: 'sg-secret' }, h('b', { text: f.name }), h('div', { class: 'k-muted k-small', text: f.detector + ' · ' + f.confidence + ' confidence' + (f.note ? ' · ' + f.note : '') })) },
      { label: 'Where', render: where },
      { label: 'Preview', render: (f) => h('code', { class: 'sg-preview', text: f.preview }) },
      { label: 'Fingerprint', render: (f) => h('code', { class: 'k-muted', text: f.fingerprint }) },
      { label: '', render: (f) => h('button', { class: 'k-btn k-btn--ghost', text: 'Accept', title: 'Accept as a false positive', onclick: (e) => { e.stopPropagation(); accept(f); } }) },
    ], { height: '62vh', empty: s.total ? 'No findings match these filters.' : 'No open findings: every scan came back clean.' });
    const scans = s.scans.length ? h('div', { class: 'k-card' }, h('h3', { text: 'Recent scans' }), table(s.scans, [
      { label: 'Kind', render: (x) => badge(x.kind === 'git' ? 'git history' : 'files', x.kind === 'git' ? 'info' : '') },
      { label: 'Target', render: (x) => h('span', { class: 'mono k-small', text: x.target }) },
      { label: 'State', render: (x) => badge(x.state, x.state === 'done' ? 'ok' : x.state === 'running' ? 'info' : 'warn') },
      { label: 'Files / commits', num: true, render: (x) => String(x.files) },
      { label: 'Findings', num: true, render: (x) => String(x.findings) },
      { label: 'When', render: (x) => when(x.started) },
    ])) : null;
    return [...running, tiles, groups, h('div', { class: 'k-card' }, h('h2', { text: 'Findings' }), filterBar, h('div', { style: { height: '10px' } }), rows), scans];
  }

  function searchBox() {
    const input = h('input', { class: 'k-input k-grow', placeholder: 'Search file, detector or fingerprint', value: state.filters.q });
    let t;
    input.addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => { state.filters.q = input.value; show('findings', true); }, 350); });
    return input;
  }

  function groupCard(title, items, key) {
    const max = Math.max(1, ...items.map((i) => i.n));
    return h('div', { class: 'k-card' }, h('h3', { text: title }),
      items.length ? h('div', { class: 'sg-groups' }, items.slice(0, 6).map((i) => h('div', { class: 'sg-group', onclick: () => {
        if (key === 'detector') state.filters.detector = i.key; else state.filters.q = i.key;
        show('findings');
      } }, h('span', { class: 'sg-group__label', title: i.key, text: key === 'detector' ? i.label : (i.key || 'text') }), h('span', { class: 'sg-group__n', text: String(i.n) }), bar(i.n, max)))) : h('p', { class: 'k-muted', text: 'Nothing yet.' }));
  }

  function checkView() {
    const area = h('textarea', { class: 'k-textarea sg-paste', rows: 12, spellcheck: 'false', placeholder: 'Paste code, a config, a log or a prompt here. It is checked as you type, on this PC only, and not saved.' });
    const verdict = h('div', { class: 'k-row' }, badge('Waiting for text'));
    const marked = h('pre', { class: 'sg-marked k-card' });
    const listBox = h('div');
    let redacted = '';
    let t;
    const copy = h('button', { class: 'k-btn', text: 'Copy redacted text', disabled: true, onclick: async () => {
      try { await navigator.clipboard.writeText(redacted); toast('Redacted text copied', 'ok'); } catch (e) { toast('The clipboard is not available here', 'error'); }
    } });
    async function run() {
      const text = area.value;
      if (!text.trim()) { verdict.replaceChildren(badge('Waiting for text')); marked.replaceChildren(); listBox.replaceChildren(); copy.disabled = true; return; }
      verdict.replaceChildren(h('span', { class: 'k-spin' }));
      const got = await guard(() => api('api/check', { body: { text } }));
      if (!got || area.value !== text) return;
      redacted = got.redacted; copy.disabled = !got.findings.length;
      const v = JSON.parse(got.verdict || '{}');
      const live = got.findings.filter((f) => !f.baselined);
      verdict.replaceChildren(v.block ? badge('A hook would block this', 'bad') : live.length ? badge('Possible secret: a hook would warn', 'warn') : badge('Safe to send', 'ok'),
        h('span', { class: 'k-muted k-small', text: live.length ? live.length + ' finding(s)' : 'no secrets found' }));
      const parts = []; let at = 0;
      for (const f of got.findings.slice().sort((a, b) => a.start - b.start)) {
        parts.push(text.slice(at, f.start));
        parts.push(h('mark', { class: 'sg-mark sg-mark--' + f.severity + (f.baselined ? ' is-accepted' : ''), title: f.name + ' (' + f.confidence + ')', text: text.slice(f.start, f.end) }));
        at = f.end;
      }
      parts.push(text.slice(at));
      marked.replaceChildren(...parts);
      listBox.replaceChildren(table(got.findings, [
        { label: 'Severity', render: (f) => sevBadge(f.severity) },
        { label: 'Secret', render: (f) => f.name + (f.baselined ? ' (accepted)' : '') },
        { label: 'Line', num: true, render: (f) => String(f.line) },
        { label: 'Preview', render: (f) => h('code', { text: f.preview }) },
        { label: 'Confidence', render: (f) => f.confidence },
      ], { empty: 'No secrets in this text.' }));
    }
    area.addEventListener('input', () => { clearTimeout(t); t = setTimeout(run, 300); });
    if (linkedText) { area.value = linkedText; linkedText = ''; setTimeout(run, 0); }
    return [h('div', { class: 'k-card' }, h('h2', { text: 'Check text before you share it' }), area, h('div', { class: 'k-row', style: { marginTop: '10px' } }, verdict, h('span', { class: 'k-grow' }), copy)),
      h('div', { class: 'k-grid sg-check' }, h('div', null, h('h3', { class: 'sg-h', text: 'Marked' }), marked), h('div', null, h('h3', { class: 'sg-h', text: 'Findings' }), listBox))];
  }

  async function baselineView() {
    const got = await api('api/baseline');
    return [h('div', { class: 'k-card' }, h('h2', { text: 'Accepted false positives' }),
      h('p', { class: 'k-muted', text: 'Findings accepted here are left out of scans, the message hook and the pre-commit hooks. Remove one to report it again.' }),
      table(got.baseline, [
        { label: 'Fingerprint', render: (b) => h('code', { text: b.fingerprint }) },
        { label: 'Detector', render: (b) => b.detector || '' },
        { label: 'Preview', render: (b) => h('code', { text: b.preview || '' }) },
        { label: 'Reason', render: (b) => b.reason || h('span', { class: 'k-muted', text: 'none given' }) },
        { label: 'Added', render: (b) => when(b.added) },
        { label: '', render: (b) => h('button', { class: 'k-btn k-btn--ghost k-btn--danger', text: 'Remove', onclick: async () => {
          if (await guard(() => api('api/baseline/remove', { body: { fingerprint: b.fingerprint } }), 'Removed from the baseline')) show('baseline');
        } }) },
      ], { empty: 'Nothing accepted yet. Use Accept on a finding that is not a real secret.' }))];
  }

  async function setHook(repo, on) {
    let chain = false;
    if (on && repo.state === 'foreign') {
      chain = await confirm('This repo already has its own pre-commit hook. Keep it and run it first, then Secret Guard?', 'Keep it and add Secret Guard');
      if (!chain) return show('hooks');
    }
    if (!on && !(await confirm('Remove Secret Guard\'s pre-commit hook from ' + repo.path + '?', 'Remove', 'danger'))) return show('hooks');
    if (await guard(() => api('api/repos/hook', { body: { path: repo.path, on, chain } }), on ? 'Pre-commit hook on' : 'Pre-commit hook removed')) show('hooks');
    else show('hooks');
  }

  async function hooksView() {
    const got = await api('api/repos');
    const add = h('button', { class: 'k-btn k-btn--primary', text: 'Add a repository', onclick: async () => {
      const path = await pickPath({ title: 'Choose a git repository' });
      if (path) setHook({ path, state: 'none' }, true);
    } });
    return [h('div', { class: 'k-card' }, h('div', { class: 'k-row' }, h('h2', { class: 'k-grow', text: 'Pre-commit hook' }), add),
      h('p', { class: 'k-muted', text: 'A hook in the repo that checks every commit for secrets and stops it when it finds one. It has the detectors built in, so it works without the AGI, in any terminal or editor. Its own hook, when a repo has one, is kept and run first. ' + (got.git ? '' : 'git was not found on this PC.') }),
      table(got.repos, [
        { label: 'On', render: (r) => h('label', { class: 'sg-switch' }, h('input', { type: 'checkbox', checked: r.state === 'installed', onchange: (e) => setHook(r, e.target.checked) }), h('i')) },
        { label: 'Repository', render: (r) => h('div', null, h('b', { text: r.name }), h('div', { class: 'k-muted k-small mono', text: r.path })) },
        { label: 'State', render: (r) => r.state === 'installed' ? badge(r.chained ? 'on, after its own hook' : 'on', 'ok') : r.state === 'foreign' ? badge('has its own hook', 'warn') : badge('off') },
      ], { empty: 'No repositories yet. Scan one, or add one here.' }))];
  }

  const views = { findings: findingsView, check: checkView, baseline: baselineView, hooks: hooksView };
  let seq = 0;
  async function show(id, keepFocus) {
    state.tab = id;
    const mine = ++seq;
    if (id === 'check' && root.dataset.tab === 'check') return;
    if (!keepFocus) root.replaceChildren(h('div', { class: 'k-card k-row' }, h('span', { class: 'k-spin' }), h('span', { class: 'k-muted', text: 'Loading…' })));
    try {
      const out = await views[id]();
      if (mine !== seq) return;
      const focused = keepFocus && document.activeElement && document.activeElement.tagName === 'INPUT' ? document.activeElement.selectionStart : null;
      root.dataset.tab = id;
      root.replaceChildren(...[].concat(out).filter(Boolean));
      if (focused != null) { const i = root.querySelector('.k-row input.k-input'); if (i) { i.focus(); i.setSelectionRange(focused, focused); } }
    } catch (e) {
      root.replaceChildren(h('div', { class: 'k-card' }, empty('Could not load this', e.message)));
    }
  }

  actions(h('button', { class: 'k-btn', text: 'Scan git history', onclick: () => scan('git') }),
    h('button', { class: 'k-btn k-btn--primary', text: 'Scan a folder', onclick: () => scan('path') }));
  tabs([['findings', 'Findings'], ['check', 'Check text'], ['baseline', 'Baseline'], ['hooks', 'Pre-commit']], (id) => { root.dataset.tab = ''; show(id); });
})();
