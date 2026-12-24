/* Log Pseudonymizer: the page. Every piece of log text goes into the page as text, never as HTML. */
(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  function fmt(n) { return Number(n).toLocaleString('en-US'); }
  function fmtSize(b) {
    if (b < 1024) return b + ' bytes';
    if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
    return (b / 1048576).toFixed(1) + ' MB';
  }
  function count(n, one, many) { return fmt(n) + ' ' + (n === 1 ? one : many); }
  function cap(s) { return s.charAt(0).toUpperCase() + s.slice(1); }
  function tick() { return new Promise(function (r) { setTimeout(r, 0); }); }
  function now() { return (window.performance && performance.now) ? performance.now() : Date.now(); }
  function listWithMore(items, max) {
    return items.slice(0, max).join(', ') + (items.length > max ? ' and ' + fmt(items.length - max) + ' more' : '');
  }
  var hasOwn = Object.prototype.hasOwnProperty;

  var ACTIONS = ['swap', 'clean', 'keep', 'remove'];
  var ACTION_LABEL = { swap: 'Swap', clean: 'Clean', keep: 'Keep', remove: 'Remove' };
  var KIND_OPTION = { user: 'user', host: 'computer', domain: 'domain', ip: 'IP address', mac: 'MAC address', id: 'ID', org: 'organisation', other: 'other' };
  var ROW_LIMIT = 400, LIST_LIMIT = 300, PREVIEW_LIMIT = 50;
  var COPY_LIMIT = 25 * 1048576, SIZE_LIMIT = 450 * 1048576;
  var SESSION_FORMAT = 'log-pseudonymizer-swap-list';
  var OLD_FORMATS = ['log-anonymizer-swap-list'];

  var st = {
    mode: 'anon', step: 'open',
    name: '', size: 0, parsed: null, fields: null, rules: new Map(), records: null,
    session: null, sessionName: '', revList: null, revResult: null,
    filter: 'all', query: '', showAll: false,
    result: null, running: false, runId: 0, pv: 0, listQuery: '', lastText: null
  };

  /* ---------- reading files ---------- */

  function readBytes(file) {
    if (file.arrayBuffer) return file.arrayBuffer();
    return new Promise(function (res, rej) {
      var r = new FileReader();
      r.onload = function () { res(r.result); };
      r.onerror = function () { rej(r.error); };
      r.readAsArrayBuffer(file);
    });
  }
  /* Windows tools often save logs as UTF-16. Look at the first bytes to tell. */
  function decode(buf) {
    var b = new Uint8Array(buf, 0, Math.min(4, buf.byteLength)), enc = 'utf-8';
    if (b[0] === 0xFF && b[1] === 0xFE) enc = 'utf-16le';
    else if (b[0] === 0xFE && b[1] === 0xFF) enc = 'utf-16be';
    else if (b.length === 4 && b[0] !== 0 && b[1] === 0 && b[2] !== 0 && b[3] === 0) enc = 'utf-16le';
    else if (b.length === 4 && b[0] === 0 && b[1] !== 0 && b[2] === 0 && b[3] !== 0) enc = 'utf-16be';
    var t = new TextDecoder(enc).decode(buf);
    return t.charCodeAt(0) === 0xFEFF ? t.slice(1) : t;
  }
  function unpack(buf) {
    var b = new Uint8Array(buf, 0, Math.min(2, buf.byteLength));
    if (b[0] !== 0x1F || b[1] !== 0x8B) return buf;
    if (typeof DecompressionStream === 'undefined') throw new Error('NOGZIP');
    return new Response(new Blob([buf]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();
  }
  function tooBig(bytes) {
    return 'This file is ' + fmtSize(bytes) + ', which is more than a browser can read in one piece. Split it into files under about 400 MB and do them one at a time. Load the swap list from the first one before you do the others, so the stand-ins stay the same.';
  }
  function isSession(o) {
    return !!o && typeof o === 'object' && (o.format === SESSION_FORMAT || OLD_FORMATS.indexOf(o.format) !== -1) && Array.isArray(o.mappings);
  }

  /* ---------- moving between the steps ---------- */

  var STEPS = ['open', 'fields', 'run', 'results'];
  function reachable(name) {
    if (name === 'open') return true;
    if (name === 'fields' || name === 'run') return !!st.parsed;
    return !!st.result;
  }
  function go(name) {
    if (!reachable(name)) return;
    st.step = name;
    document.querySelector('.workspace').classList.toggle('simple', name === 'open' || name === 'results');
    STEPS.forEach(function (k) { $('step-' + k).hidden = k !== name; });
    updateRail();
    var top = document.querySelector('.workspace');
    if (top && top.getBoundingClientRect().top < 0) window.scrollTo(0, 0);
    var h = $('step-' + name).querySelector('h1');
    if (h) { h.setAttribute('tabindex', '-1'); h.focus({ preventScroll: true }); }
  }
  function updateRail() {
    var cur = STEPS.indexOf(st.step);
    STEPS.forEach(function (k, i) {
      var b = $('go-' + k);
      b.disabled = !reachable(k);
      if (k === st.step) b.setAttribute('aria-current', 'step'); else b.removeAttribute('aria-current');
      b.classList.toggle('done', reachable(k) && i < cur && (k !== 'results'));
      b.classList.toggle('stale', k === 'results' && !!st.result && $('step-results').classList.contains('stale'));
    });
    $('sub-open').textContent = st.parsed ? st.name : 'JSON or a SIEM export';
    if (st.parsed) {
      var c = counts();
      $('sub-fields').textContent = fmt(c.swap) + ' swap, ' + fmt(c.clean) + ' clean, ' + fmt(c.remove) + ' remove';
    } else {
      $('sub-fields').textContent = 'What happens to each field';
    }
    $('open-nav').hidden = !st.result;
    $('fields-back').textContent = $('run-back').textContent = st.result ? 'Back to the result' : 'Back';
    $('sub-results').textContent = !st.result ? 'Copy for the AI'
      : $('step-results').classList.contains('stale') ? 'Out of date: create again' : 'Ready';
  }
  function counts() {
    var c = { all: 0, swap: 0, clean: 0, keep: 0, remove: 0 };
    st.rules.forEach(function (r) { c.all++; c[r.action]++; });
    return c;
  }

  /* ---------- step 1: opening a log ---------- */

  function showError(msg, offerReverse) {
    var box = $('open-error');
    box.textContent = '';
    box.hidden = !msg;
    if (!msg) return;
    box.appendChild(el('p', null, msg));
    if (offerReverse) {
      var p = el('p');
      p.appendChild(document.createTextNode('Is this an answer from an AI chat? '));
      var b = el('button', 'linkbtn', 'Put the real names back into it');
      b.type = 'button';
      b.addEventListener('click', function () {
        $('rev-input').value = st.lastText || '';
        st.lastText = null;
        showError('');
        setMode('rev');
      });
      p.appendChild(b);
      box.appendChild(p);
    }
  }
  function setBusy(msg) {
    $('busy').hidden = !msg;
    $('busy').textContent = msg || '';
  }

  function openFile(file) {
    cancelRun();
    go('open');
    showError('');
    if (file.size > SIZE_LIMIT) { showError(tooBig(file.size)); return; }
    setBusy('Reading ' + file.name + '…');
    readBytes(file).then(unpack).then(function (buf) {
      if (buf.byteLength > SIZE_LIMIT) { showError(tooBig(buf.byteLength)); return null; }
      var text = decode(buf), size = buf.byteLength;
      buf = null;
      return tick().then(function () { loadText(text, file.name.replace(/\.gz$/i, ''), size); });
    }).catch(function (e) {
      if (e && e.message === 'NOGZIP') showError('This file is gzip-compressed and this browser cannot unpack it. Unpack it first, or open this page in a current version of Chrome, Edge or Firefox.');
      else showError('This file could not be read. ' + ((e && e.message) || ''));
    }).then(function () { if (!st.running) setBusy(''); });
  }

  function loadText(text, name, size) {
    var parsed;
    try { parsed = Core.parseInput(text); }
    catch (e) {
      st.lastText = !/^\s*[\[{]/.test(text.slice(0, 200)) && text.length < 5e6 ? text : null;
      showError(e.message + ' Open a file that holds JSON records: one JSON array, or one record per line.', !!st.lastText);
      return;
    }
    if (parsed.format === 'json-object' && isSession(parsed.docs[0])) { applySession(parsed.docs[0], name); return; }

    var fields = Core.discover(parsed.docs);
    if (!fields.size) { showError('This file has no records with values in them.'); return; }

    st.name = name; st.size = size; st.parsed = parsed; st.fields = fields;
    var inner = parsed.format === 'json-object' ? Core.findRecords(parsed.docs[0]) : null;
    st.records = inner || { label: '', path: '', items: parsed.docs };
    st.rules = new Map();
    fields.forEach(function (f, path) {
      var s = Core.suggest(f);
      st.rules.set(path, { action: s.action, kind: s.kind, why: s.why });
    });
    if (st.session) applySessionRules();
    st.filter = 'all'; st.query = ''; st.showAll = false;
    $('field-search').value = '';
    var nestedAny = false;
    fields.forEach(function (f, path) { if (path.indexOf('{}') !== -1) nestedAny = true; });
    $('nested-hint').hidden = !nestedAny;
    clearResult();
    renderFileInfo();
    renderFilters();
    renderFields();
    renderRunButton();
    run();
  }

  function single() { return st.parsed.format === 'json-object' && !st.records.label; }

  function renderFileInfo() {
    var p = st.parsed, n = p.docs.length;
    $('drop').hidden = true;
    $('fileinfo').hidden = false;
    $('how').hidden = true;
    document.querySelector('.demo').hidden = true;
    $('file-name').textContent = st.name;
    var shape = p.format === 'ndjson' ? count(n, 'record', 'records') + ', one per line'
      : p.format === 'json-array' ? count(n, 'record', 'records') + ' in a JSON array'
      : st.records.label ? 'one JSON document with ' + count(st.records.items.length, 'record', 'records') + ' under "' + st.records.label + '"'
      : 'one JSON document';
    $('file-facts').textContent = fmtSize(st.size) + ', ' + shape + ', ' + count(st.fields.size, 'field', 'fields');
    var skip = $('skip-note');
    skip.hidden = !p.skipped;
    skip.textContent = p.skipped ? count(p.skipped, 'line was', 'lines were') + ' not valid JSON. They are left out of the pseudonymized copy.' : '';
  }

  /* ---------- swap list from last time ---------- */

  function applySession(o, name) {
    var maps = [];
    o.mappings.forEach(function (m) {
      if (m && typeof m.original === 'string' && typeof m.replacement === 'string' && m.original && m.replacement) {
        maps.push({ type: typeof m.type === 'string' ? m.type : 'other', original: m.original, replacement: m.replacement,
          count: +(m.times_used || m.count || 0) || 0 });
      }
    });
    st.session = {
      mappings: maps,
      fields: (o.fields && typeof o.fields === 'object' && !Array.isArray(o.fields)) ? o.fields : null
    };
    st.sessionName = name;
    st.revList = { origin: 'file', name: name, mappings: maps };
    if (o.options && typeof o.options === 'object') applyOptions(o.options);
    if (st.parsed) { applySessionRules(); renderFilters(); renderFields(); }
    renderSession();
    renderRevList();
    runReverse();
    showError('');
    revError('');
    if (st.running) run(); else markStale();
  }

  function openSessionFile(file, onError) {
    readBytes(file).then(function (buf) {
      var o;
      try { o = JSON.parse(decode(buf)); } catch (e) { o = null; }
      if (!isSession(o)) {
        onError('This is not a swap list from this page. Choose the JSON file you saved with "save the swap list".');
        return;
      }
      applySession(o, file.name);
    }).catch(function (e) { onError('This file could not be read. ' + ((e && e.message) || '')); });
  }

  function applySessionRules() {
    var f = st.session && st.session.fields;
    if (!f) return;
    st.rules.forEach(function (r, path) {
      if (!hasOwn.call(f, path)) return;
      var s = f[path];
      if (!s || ACTIONS.indexOf(s.action) === -1 || !allowed(st.fields.get(path), s.action)) return;
      r.action = s.action;
      if (typeof s.kind === 'string' && hasOwn.call(KIND_OPTION, s.kind)) r.kind = s.kind;
      r.why = 'your choice from last time';
    });
  }

  function renderSession() {
    var s = st.session;
    $('session-chip').hidden = !s;
    if (!s) return;
    $('session-text').textContent = 'Swap list loaded from ' + st.sessionName + ': ' + count(s.mappings.length, 'value', 'values') +
      '. They get the same stand-ins as last time' + (s.fields ? ', and your field choices and settings are back.' : '.');
  }

  /* ---------- step 2: the field table ---------- */

  function displayPath(p) {
    var base = st.records && st.records.path ? st.records.path + '.' : '';
    if (base && p.indexOf(base) === 0) p = p.slice(base.length);
    return (p || '(value)').replace(/\{\}\./g, ' › ').replace(/\{\}/g, ' ›');
  }

  function allowed(f, action) {
    if (!f) return false;
    if (action === 'swap') return f.types.string > 0 || f.types.number > 0;
    if (action === 'clean') return f.types.string > 0;
    return true;
  }

  function filtered() {
    var q = st.query.trim().toLowerCase(), out = [];
    st.fields.forEach(function (f, path) {
      var r = st.rules.get(path);
      if (st.filter !== 'all' && r.action !== st.filter) return;
      if (q && path.toLowerCase().indexOf(q) === -1 && displayPath(path).toLowerCase().indexOf(q) === -1 &&
          !f.samples.some(function (s) { return s.toLowerCase().indexOf(q) !== -1; })) return;
      out.push(f);
    });
    return out;
  }

  function renderFilters() {
    var c = counts();
    Object.keys(c).forEach(function (k) { $('n-' + k).textContent = fmt(c[k]); });
    $('fields-lead').textContent = 'Found ' + count(c.all, 'field', 'fields') + ' in ' +
      (single() ? 'this document' : count(st.records.items.length, 'record', 'records')) + '. ' +
      fmt(c.swap) + ' will be swapped, ' + fmt(c.clean) + ' cleaned, ' + fmt(c.keep) + ' kept and ' + fmt(c.remove) + ' removed. ' +
      'These are guesses from the field names and values, so check them: you know your data better than this page does.';
    updateRail();
    var btns = $('filters').querySelectorAll('button');
    for (var i = 0; i < btns.length; i++) {
      btns[i].setAttribute('aria-pressed', String(btns[i].getAttribute('data-filter') === st.filter));
    }
  }

  function buildRow(f) {
    var r = st.rules.get(f.path), shown = displayPath(f.path);
    var tr = el('tr', 'act-' + r.action);
    tr.setAttribute('data-path', f.path);

    var c1 = el('td', 'c-field');
    c1.appendChild(el('span', 'path', shown));
    if (r.why) c1.appendChild(el('span', 'why', r.why));
    tr.appendChild(c1);

    var c2 = el('td', 'c-samples');
    if (f.samples.length) {
      f.samples.forEach(function (s) { var d = el('div', null, s); d.title = s; c2.appendChild(d); });
    } else {
      var kinds = [];
      if (f.types.boolean) kinds.push('true / false');
      if (f.types['null']) kinds.push('empty');
      c2.appendChild(el('div', null, kinds.join(', ') || 'empty text'));
    }
    tr.appendChild(c2);

    var c3 = el('td', 'c-seen');
    c3.appendChild(el('div', null, count(f.count, 'value', 'values')));
    if (f.types.string || f.types.number) {
      c3.appendChild(el('div', null, (f.distinctCapped ? '1,000+' : fmt(f.distinct.size)) + ' different'));
    }
    tr.appendChild(c3);

    var c4 = el('td', 'c-action');
    var seg = el('div', 'seg');
    seg.setAttribute('role', 'group');
    seg.setAttribute('aria-label', 'What to do with ' + shown);
    ACTIONS.forEach(function (a) {
      var b = el('button', null, ACTION_LABEL[a]);
      b.type = 'button';
      b.setAttribute('data-act', a);
      b.setAttribute('aria-pressed', String(r.action === a));
      if (!allowed(f, a)) { b.disabled = true; b.title = a === 'swap' ? 'This field has no text or numbers to swap' : 'This field has no text to clean'; }
      seg.appendChild(b);
    });
    c4.appendChild(seg);
    var sel = el('select', 'kind');
    sel.setAttribute('aria-label', 'Kind of value in ' + shown);
    Object.keys(KIND_OPTION).forEach(function (k) {
      var o = el('option', null, 'Stand-in: ' + KIND_OPTION[k]);
      o.value = k;
      if (k === r.kind) o.selected = true;
      sel.appendChild(o);
    });
    c4.appendChild(sel);
    tr.appendChild(c4);
    return tr;
  }

  function renderFields() {
    var list = filtered(), body = $('fields-body');
    var shown = st.showAll ? list.length : Math.min(list.length, ROW_LIMIT);
    var frag = document.createDocumentFragment();
    for (var i = 0; i < shown; i++) frag.appendChild(buildRow(list[i]));
    body.textContent = '';
    body.appendChild(frag);
    $('fields-empty').hidden = list.length > 0;
    $('fields-table').hidden = list.length === 0;
    $('fields-more').hidden = shown >= list.length;
    $('fields-more-btn').textContent = 'Show all ' + fmt(list.length) + ' fields';
    $('bulk-label').textContent = list.length === st.fields.size ? 'Set all ' + fmt(list.length) + ' fields to' : 'Set the ' + fmt(list.length) + ' shown to';
    $('bulk').style.visibility = list.length ? 'visible' : 'hidden';
  }

  function setAction(path, action) {
    var r = st.rules.get(path), f = st.fields.get(path);
    if (!r || !allowed(f, action) || r.action === action) return false;
    r.action = action;
    r.why = '';
    return true;
  }

  function rowFor(path) {
    var rows = $('fields-body').children;
    for (var i = 0; i < rows.length; i++) if (rows[i].getAttribute('data-path') === path) return rows[i];
    return null;
  }

  function refreshRow(tr) {
    var path = tr.getAttribute('data-path'), r = st.rules.get(path);
    tr.className = 'act-' + r.action;
    var btns = tr.querySelectorAll('.seg button');
    for (var i = 0; i < btns.length; i++) btns[i].setAttribute('aria-pressed', String(btns[i].getAttribute('data-act') === r.action));
    var why = tr.querySelector('.why');
    if (why && !r.why) why.remove();
  }

  /* ---------- step 3: settings and running ---------- */

  function radio(name) { var r = document.querySelector('input[name="' + name + '"]:checked'); return r ? r.value : ''; }
  function setRadio(name, v) {
    var rs = document.querySelectorAll('input[name="' + name + '"]');
    for (var i = 0; i < rs.length; i++) rs[i].checked = rs[i].value === v;
  }
  function lines(id) {
    return $(id).value.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
  }

  function readOptions() {
    return {
      ipStyle: radio('ipstyle') || 'part',
      keepPublicIps: $('keep-public').checked,
      patterns: {
        ipv4: $('pat-ipv4').checked, ipv6: $('pat-ipv6').checked, email: $('pat-email').checked, mac: $('pat-mac').checked,
        windows: $('pat-windows').checked, secrets: $('pat-secrets').checked, decode: $('pat-decode').checked
      },
      orgDomains: lines('org-domains'), keepOtherDomains: $('keep-other').checked, orgNames: lines('org-names'),
      roleTags: $('role-tags').checked, lookalikes: $('lookalikes').checked, keepOU: $('keep-ou').checked,
      removeStyle: radio('removestyle') || 'delete',
      words: lines('words'), keep: lines('keep'),
      context: $('context').value
    };
  }

  function applyOptions(o) {
    function strings(a) { return a.filter(function (x) { return typeof x === 'string'; }).join('\n'); }
    var style = o.ipStyle || o.style;
    if (style === 'part' || style === 'label' || style === 'valid') setRadio('ipstyle', style);
    if (o.removeStyle === 'mark' || o.removeStyle === 'delete') setRadio('removestyle', o.removeStyle);
    var bools = { keepPublicIps: 'keep-public', keepOtherDomains: 'keep-other', roleTags: 'role-tags', lookalikes: 'lookalikes', keepOU: 'keep-ou' };
    Object.keys(bools).forEach(function (k) { if (typeof o[k] === 'boolean') $(bools[k]).checked = o[k]; });
    if (o.patterns && typeof o.patterns === 'object') {
      ['ipv4', 'ipv6', 'email', 'mac', 'windows', 'secrets', 'decode'].forEach(function (k) {
        if (typeof o.patterns[k] === 'boolean') $('pat-' + k).checked = o.patterns[k];
      });
    }
    var areas = { keep: 'keep', words: 'words', orgDomains: 'org-domains', orgNames: 'org-names' };
    Object.keys(areas).forEach(function (k) { if (Array.isArray(o[k])) $(areas[k]).value = strings(o[k]); });
    if (typeof o.context === 'string') $('context').value = o.context;
    syncKeepOther();
  }

  function syncKeepOther() { $('keep-other').disabled = !lines('org-domains').length; }

  function renderRunButton() {
    $('run-btn').textContent = 'Create pseudonymized copy' + (single() ? '' : ' of ' + count(st.records.items.length, 'record', 'records'));
  }

  function setProgress(x) {
    var pct = Math.round(x * 100) + '%';
    $('progress-bar').style.width = pct;
    if (st.running && st.step !== 'run') setBusy('Hiding names… ' + pct);
  }

  /* The settings step has its own progress bar. Everywhere else the line at the top of the page shows the progress. */
  function showRunning(on) {
    st.running = on;
    ['run-btn', 'fields-run', 'stale-run'].forEach(function (id) { $(id).disabled = on; });
    $('progress').hidden = !on;
    $('run-status').textContent = on ? 'Working…' : '';
    setProgress(0);
    if (!on) setBusy('');
  }
  function cancelRun() {
    st.runId++;
    if (st.running) showRunning(false);
  }

  /* Starting again while a run is going replaces that run, so the result always has the latest choices. */
  function run() {
    if (!st.parsed) return;
    cancelRun();
    var id = st.runId;
    $('run-error').hidden = true;
    showRunning(true);

    var parsed = st.parsed, docs = parsed.docs, n = docs.length;
    var opts = readOptions();
    var rules = new Map();
    st.rules.forEach(function (r, path) { rules.set(path, { action: r.action, kind: r.kind }); });
    var eng = Core.createEngine({
      rules: rules, ipStyle: opts.ipStyle, patterns: opts.patterns, keep: opts.keep, words: opts.words,
      keepPublicIps: opts.keepPublicIps, orgDomains: opts.orgDomains, keepOtherDomains: opts.keepOtherDomains,
      orgNames: opts.orgNames, roleTags: opts.roleTags, lookalikes: opts.lookalikes, keepOU: opts.keepOU,
      removeStyle: opts.removeStyle, context: Core.parseContext(opts.context),
      mappings: st.session ? st.session.mappings : []
    });
    var parts = [], chunk = '', size = 0, i = 0, stage = 0, started = now();

    function slice() {
      var t0 = now();
      if (stage === 0) {
        while (i < n && now() - t0 < 60) { eng.collect(docs[i]); i++; }
        setProgress(n ? 0.3 * i / n : 0.3);
        if (i >= n) { eng.finalize(); stage = 1; i = 0; }
        return false;
      }
      while (i < n && now() - t0 < 60) {
        chunk += Core.serializeDoc(parsed, eng.apply(docs[i]), i, n);
        if (chunk.length > 4000000) { parts.push(chunk); size += chunk.length; chunk = ''; }
        i++;
      }
      setProgress(n ? 0.3 + 0.7 * i / n : 1);
      return i >= n;
    }
    function loop() { return tick().then(function () { return id !== st.runId || slice() ? null : loop(); }); }

    loop().then(function () {
      if (id !== st.runId) return;
      if (chunk) { parts.push(chunk); size += chunk.length; }
      if (n === 0) { parts = ['[]\n']; size = 3; }
      var ctx = eng.aiContext();
      var maps = eng.mappings();
      var order = {};
      Core.TYPE_ORDER.forEach(function (k, idx) { order[k] = idx; });
      maps.sort(function (a, b) {
        return ((order[a.type] || 50) - (order[b.type] || 50)) || a.replacement.localeCompare(b.replacement, 'en', { numeric: true });
      });
      st.result = {
        eng: eng, opts: opts, rules: rules, mappings: maps, ctx: ctx,
        blob: new Blob(parts, { type: 'application/json' }),
        logText: size <= COPY_LIMIT ? parts.join('') : null,
        seconds: (now() - started) / 1000
      };
      st.revList = { origin: 'run', name: st.name, mappings: maps };
      st.pv = 0; st.listQuery = '';
      $('list-search').value = '';
      renderResult();
      renderRevList();
    }).catch(function (e) {
      if (id !== st.runId) return;
      var msg = 'Something went wrong: ' + ((e && e.message) || e) + '. Nothing was saved. If the file is very large, try splitting it.';
      if (st.step === 'run') { $('run-error').hidden = false; $('run-error').textContent = msg; }
      else { go('open'); showError(msg); }
    }).then(function () { if (id === st.runId) showRunning(false); });
  }

  /* ---------- step 4: results ---------- */

  function clearResult() {
    st.result = null;
    $('step-results').classList.remove('stale');
    $('stale-note').hidden = true;
    if (st.step === 'results') go('open'); else updateRail();
  }
  function markStale() {
    if (!st.result) return;
    $('step-results').classList.add('stale');
    $('stale-note').hidden = false;
    updateRail();
  }

  function note(cls, lead) {
    var n = el('div', 'note ' + cls);
    if (lead) n.appendChild(el('p', null, lead));
    return n;
  }

  function goButton(step, text) {
    var b = el('button', 'linkbtn', text);
    b.type = 'button';
    b.setAttribute('data-goto', step);
    return b;
  }

  function renderResult() {
    var res = st.result, eng = res.eng, n = st.records.items.length;
    var step = $('step-results');
    step.classList.remove('stale');
    $('stale-note').hidden = true;

    var used = res.mappings.filter(function (m) { return m.count > 0 && m.type !== 'ipgroup'; }).length;
    var text = (single() ? 'In this document, ' : 'In ' + count(n, 'record', 'records') + ', ') +
      count(used, 'different value was', 'different values were') + ' swapped in ' + count(eng.stats.replacements, 'place', 'places');
    text += eng.stats.removed ? ', and ' + count(eng.stats.removed, 'field value was', 'field values were') + ' removed.' : '.';
    var extra = [];
    if (eng.stats.secrets) extra.push(count(eng.stats.secrets, 'password or token was', 'passwords or tokens were') + ' taken out of text');
    if (eng.stats.decoded) extra.push(count(eng.stats.decoded, 'encoded PowerShell command was', 'encoded PowerShell commands were') + ' decoded');
    if (extra.length) text += ' ' + cap(extra.join(', and ')) + '.';
    $('summary').textContent = text;

    var check = $('check');
    check.textContent = '';
    if (st.parsed.skipped) check.appendChild(note('warn', $('skip-note').textContent));
    if (!used && !eng.stats.removed) {
      var none = note('warn', 'Nothing was swapped or removed, so the copy may still hold real names. ');
      none.firstChild.appendChild(goButton('fields', 'Set the identifying fields to Swap'));
      check.appendChild(none);
    } else if (eng.leftovers.size) {
      var warn = note('warn', count(eng.leftovers.size, 'field that is kept as it is still contains', 'fields that are kept as they are still contain') + ' values that were swapped elsewhere:');
      var ul = el('ul');
      eng.leftovers.forEach(function (l) {
        var li = el('li');
        li.appendChild(el('code', null, displayPath(l.path)));
        li.appendChild(document.createTextNode(' in ' + count(l.count, 'place', 'places') + ', for example '));
        li.appendChild(el('code', null, l.examples.join(', ')));
        li.appendChild(document.createTextNode('. '));
        var b = el('button', 'linkbtn', 'Set this field to Clean');
        b.type = 'button';
        b.setAttribute('data-fix', l.path);
        li.appendChild(b);
        ul.appendChild(li);
      });
      warn.appendChild(ul);
      check.appendChild(warn);
    } else {
      check.appendChild(note('ok', 'Checked: none of the swapped values is left in the fields that are kept as they are.'));
    }

    var looks = eng.lookalikes(), kp = eng.keptPublic(), ext = eng.keptExternal();
    if (looks.length || kp.distinct || ext.length) {
      var info = note('', 'Left readable on purpose, because they are clues:');
      var ul2 = el('ul');
      if (looks.length) {
        ul2.appendChild(el('li', null, count(looks.length, 'account name imitates', 'account names imitate') + ' a built-in account: ' +
          listWithMore(looks.map(function (x) { return x.value + ' (like ' + x.target + ')'; }), 6) + '.'));
      }
      if (kp.distinct) {
        ul2.appendChild(el('li', null, count(kp.distinct, 'public IP address', 'public IP addresses') + ', in ' + count(kp.uses, 'place', 'places') + '.' +
          (kp.userIps ? ' ' + count(kp.userIps, 'home address of your own users was', 'home addresses of your own users were') + ' swapped all the same.' : '')));
      }
      if (ext.length) {
        var le = el('li', null, count(ext.length, 'domain name', 'domain names') + ' outside your organisation: ' +
          listWithMore(ext.map(function (x) { return x.value + ' (' + fmt(x.count) + ')'; }), 8) +
          '. Is one of them yours? ');
        le.appendChild(goButton('run', 'Add it to your domains'));
        ul2.appendChild(le);
      }
      info.appendChild(ul2);
      check.appendChild(info);
    }

    var ci = Core.parseContext(res.opts.context);
    if (ci.length) {
      var cn = note(res.ctx.unmatched.length ? 'warn' : 'ok',
        fmt(res.ctx.entities) + ' of ' + fmt(ci.length) + (ci.length === 1 ? ' description was' : ' descriptions were') + ' added to the context for the AI.');
      if (res.ctx.unmatched.length) {
        cn.appendChild(el('p', null, 'Not found in this log, so left out: ' + listWithMore(res.ctx.unmatched, 10) + '.'));
      }
      check.appendChild(cn);
    }

    var est = $('token-est'), large = res.logText === null;
    $('copy-both').hidden = large;
    $('hero-dl').hidden = $('hero-ctx').hidden = !large;
    $('h-results').textContent = large ? 'Ready to download' : 'Ready to paste';
    if (large) {
      est.textContent = 'The log is too large to copy. Attach the file instead.';
    } else {
      est.textContent = 'About ' + fmt(Math.round((res.ctx.text.length + res.logText.length) / 4)) + ' tokens, a rough count.';
    }
    $('ctx-pre').textContent = res.ctx.text;

    showTab('diff');
    renderList();
    renderPreview();
    go('results');
  }

  function renderList() {
    var q = st.listQuery.trim().toLowerCase(), body = $('swap-body');
    var all = st.result.mappings, list = !q ? all : all.filter(function (m) {
      return m.original.toLowerCase().indexOf(q) !== -1 || m.replacement.toLowerCase().indexOf(q) !== -1;
    });
    var frag = document.createDocumentFragment(), shown = Math.min(list.length, LIST_LIMIT);
    for (var i = 0; i < shown; i++) {
      var m = list[i], tr = el('tr');
      tr.appendChild(el('td', 't', Core.TYPE_LABEL[m.type] || 'Other'));
      tr.appendChild(el('td', null, m.original));
      tr.appendChild(el('td', null, m.replacement));
      tr.appendChild(el('td', 'n', fmt(m.count)));
      frag.appendChild(tr);
    }
    body.textContent = '';
    body.appendChild(frag);
    $('list-count').textContent = !list.length ? (q ? 'No value matches.' : 'The swap list is empty.')
      : shown < list.length ? 'Showing the first ' + fmt(shown) + ' of ' + fmt(list.length) + '. The downloads contain all of them.'
      : count(list.length, 'value', 'values');
  }

  function renderPreview() {
    var docs = st.records.items, max = Math.min(docs.length, PREVIEW_LIMIT);
    var before = $('pv-before'), after = $('pv-after');
    if (!max) { before.textContent = ''; after.textContent = ''; $('pv-pos').textContent = 'No records.'; return; }
    st.pv = Math.max(0, Math.min(st.pv, max - 1));
    var pv = st.result.eng.preview(docs[st.pv], st.records.path);
    /* markedHtml escapes everything from the log and only adds its own <mark> and <del> tags. */
    var b = Core.markedHtml(pv.before), a = Core.markedHtml(pv.after);
    if (b.length > 400000) {
      before.textContent = 'This record is too large to show here. Open the downloaded file to check it.';
      after.textContent = '';
    } else {
      before.innerHTML = b;
      after.innerHTML = a;
    }
    $('pv-pos').textContent = single() ? 'The whole document'
      : 'Record ' + fmt(st.pv + 1) + ' of ' + fmt(docs.length) + (docs.length > max ? ' (the first ' + max + ' can be viewed here)' : '');
    $('pv-prev').disabled = st.pv === 0;
    $('pv-next').disabled = st.pv >= max - 1;
  }

  function showTab(which) {
    ['diff', 'list', 'ctx'].forEach(function (k) {
      $('tab-' + k).setAttribute('aria-selected', String(k === which));
      $('panel-' + k).hidden = k !== which;
    });
  }

  /* ---------- copying and downloads ---------- */

  function flash(btn, msg) {
    var label = btn.getAttribute('data-label') || btn.textContent;
    btn.setAttribute('data-label', label);
    btn.textContent = msg;
    clearTimeout(btn._flash);
    btn._flash = setTimeout(function () { btn.textContent = label; }, 2200);
  }
  function copyText(text, btn) {
    function fallback() {
      var ta = el('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed'; ta.style.top = '-1000px'; ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
      ta.remove();
      flash(btn, ok ? 'Copied' : 'Copying failed: use the download');
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(function () { flash(btn, 'Copied'); }, fallback);
    } else {
      fallback();
    }
  }
  function aiText() { return st.result.ctx.text + '\n--- Logs ---\n' + st.result.logText; }

  function baseName() {
    var m = /^(.*?)(\.[A-Za-z0-9]{1,6})?$/.exec(st.name || 'log.json');
    return { base: m[1] || 'log', ext: m[2] || '.json' };
  }
  function download(blob, name) {
    var url = URL.createObjectURL(blob), a = el('a');
    a.href = url;
    a.download = name;
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 60000);
  }
  function sessionJson() {
    var res = st.result, fields = {};
    res.rules.forEach(function (r, path) { fields[path] = r.action === 'swap' ? { action: r.action, kind: r.kind } : { action: r.action }; });
    return JSON.stringify({
      format: SESSION_FORMAT, version: 2,
      note: 'Swap list from Log Pseudonymizer. Keep this file private: it turns the stand-ins back into real names.',
      source: st.name, created: new Date().toISOString(),
      options: res.opts, fields: fields,
      mappings: res.mappings.map(function (m) { return { type: m.type, original: m.original, replacement: m.replacement, times_used: m.count }; })
    }, null, 2);
  }

  /* ---------- putting real names back ---------- */

  function setMode(m) {
    st.mode = m;
    $('mode-btn-anon').setAttribute('aria-selected', String(m === 'anon'));
    $('mode-btn-rev').setAttribute('aria-selected', String(m === 'rev'));
    $('mode-btn-anon').tabIndex = m === 'anon' ? 0 : -1;
    $('mode-btn-rev').tabIndex = m === 'rev' ? 0 : -1;
    $('mode-anon').hidden = m !== 'anon';
    $('mode-rev').hidden = m !== 'rev';
    if (m === 'rev') { renderRevList(); runReverse(); }
  }

  function revError(msg) {
    $('rev-error').hidden = !msg;
    $('rev-error').textContent = msg || '';
  }

  function renderRevList() {
    var l = st.revList, t = $('rev-list-text');
    t.textContent = '';
    if (!l) {
      t.appendChild(el('span', null, 'No swap list yet. Load the JSON swap list you downloaded when you created the pseudonymized copy.'));
      $('rev-list-btn').textContent = 'Load a swap list';
      return;
    }
    t.appendChild(el('span', 'name', l.name));
    t.appendChild(el('span', 'facts', (l.origin === 'run' ? 'from the log you just pseudonymized, ' : 'loaded, ') + count(l.mappings.length, 'value', 'values')));
    $('rev-list-btn').textContent = 'Load a different swap list';
  }

  function runReverse() {
    var text = $('rev-input').value;
    var out = $('rev-output'), sum = $('rev-summary'), unk = $('rev-unknown');
    st.revResult = null;
    $('rev-copy').disabled = true;
    $('rev-dl').disabled = true;
    if (!text.trim()) {
      sum.textContent = st.revList ? 'The answer with the real names appears here.' : 'Load a swap list, then paste the answer.';
      out.textContent = '';
      unk.hidden = true;
      return;
    }
    if (!st.revList) {
      sum.textContent = 'Load a swap list first. Without it the stand-ins cannot be turned back into real values.';
      out.textContent = '';
      unk.hidden = true;
      return;
    }
    var r = Core.reverse(text, st.revList.mappings);
    st.revResult = r;
    sum.textContent = r.restored
      ? 'Put back ' + count(r.restored, 'real value', 'real values') + (r.distinct < r.restored ? ', ' + fmt(r.distinct) + ' different.' : '.')
      : 'No stand-ins from this swap list were found in the text.';
    unk.hidden = !r.unknown.length;
    unk.textContent = r.unknown.length
      ? 'These look like stand-ins but are not in the swap list: ' + r.unknown.join(', ') + '. The AI may have made them up, or they come from a different swap list.'
      : '';
    var frag = document.createDocumentFragment();
    r.segments.forEach(function (s) {
      if (s.was) { var m = el('mark', null, s.t); m.title = 'was ' + s.was; frag.appendChild(m); }
      else frag.appendChild(document.createTextNode(s.t));
    });
    out.textContent = '';
    out.appendChild(frag);
    $('rev-copy').disabled = false;
    $('rev-dl').disabled = false;
  }

  function openRevText(file) {
    revError('');
    readBytes(file).then(function (buf) {
      var text = decode(buf), o = null;
      if (/^\s*\{/.test(text)) { try { o = JSON.parse(text); } catch (e) { o = null; } }
      if (isSession(o)) { applySession(o, file.name); return; }
      $('rev-input').value = text;
      runReverse();
    }).catch(function (e) { revError('This file could not be read. ' + ((e && e.message) || '')); });
  }

  /* ---------- sample data (invented) ---------- */

  function sampleExport() {
    function ps(s) { var b = ''; for (var i = 0; i < s.length; i++) { var c = s.charCodeAt(i); b += String.fromCharCode(c & 255, c >> 8); } return btoa(b); }
    var D = 'orvanta-labs.example', SID = 'S-1-5-21-3920571846-1187402953-2675139024-1104';
    var msgs = [
      { timestamp: '2026-03-02T07:58:12.000Z', source_ip: '186.38.107.80', account: 't.ondraso@' + D, authentication_target: 'vpn.' + D,
        result: 'SUCCESS', assigned_ip: '10.47.200.14', geoip_city: 'Lakeside', geoip_country_code: 'CH', geoip_organization: 'Example Telecom' },
      { timestamp: '2026-03-02T08:14:02.123Z', destination_account: 'adminstrator', destination_domain: 'ORV', destination_asset: 'dc01.orv.' + D,
        destination_asset_address: '10.47.5.10', source_asset_address: '152.78.124.121', service: 'NTLM', result: 'FAILED_BAD_LOGIN' },
      { timestamp: '2026-03-02T08:15:40.001Z', destination_account: 'r.velnik', destination_account_sid: SID, destination_domain: 'ORV',
        destination_asset: 'lt-rvelnik.orv.' + D, destination_asset_address: '10.47.8.55', source_asset_address: '10.47.8.55',
        service: 'winlogon', logon_type: 'INTERACTIVE', result: 'SUCCESS',
        r7_context: { destination_user: { name: 'Rina Velnik', rrn: 'rrn:uba:eu:b7e04c91-2d6a-4f35-8c1e-9a0f3d72e5b4:user:7Q2XK1M9ZP' } },
        source_data: 'An account was successfully logged on.\r\n\r\nNew Logon:\r\n\tSecurity ID:\t\t' + SID + '\r\n\tAccount Name:\t\tr.velnik\r\n\tAccount Domain:\t\tORV\r\n\r\nNetwork Information:\r\n\tWorkstation Name:\tLT-RVELNIK\r\n\tSource Network Address:\t10.47.8.55' },
      { timestamp: '2026-03-02T08:20:00.000Z', hostname: 'LT-RVELNIK', asset: 'lt-rvelnik.orv.' + D,
        process: { name: 'powershell.exe', exe_path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
          cmd_line: 'powershell.exe -NoProfile -enc ' + ps('net user r.velnik /domain; Get-ChildItem \\\\fs01\\hr$ -Recurse'), username: 'ORV\\r.velnik' },
        parent_process: { name: 'explorer.exe', exe_path: 'C:\\Windows\\explorer.exe', username: 'ORV\\r.velnik' } },
      { timestamp: '2026-03-02T08:21:03.000Z', query: 'update-check.evil-cdn.example', top_private_domain: 'evil-cdn.example',
        source_address: '10.47.8.55', asset: 'lt-rvelnik.orv.' + D, user: 'r.velnik' },
      { timestamp: '2026-03-02T08:31:44.000Z', hostname: 'SRV-BKP01', asset: 'srv-bkp01.orv.' + D,
        process: { name: 'net.exe', exe_path: 'C:\\Windows\\System32\\net.exe', cmd_line: 'net use \\\\fs01\\finance$ Winter2026! /user:ORV\\svc-backup',
          username: 'ORV\\svc-backup', working_dir: 'C:\\Users\\svc-backup\\Documents' } },
      { timestamp: '2026-03-02T09:02:10.000Z', source_account: 'adm-pkorvel', source_domain: 'ORV', destination_asset: 'dc01.orv.' + D, event_code: 4728,
        source_data: 'A member was added to a security-enabled global group.\r\n\r\nSubject:\r\n\tAccount Name:\t\tadm-pkorvel\r\n\tAccount Domain:\t\tORV\r\n\r\nMember:\r\n\tSecurity ID:\t\t' + SID + '\r\n\tAccount Name:\t\tCN=Rina Velnik,OU=Finance,OU=Lakeside,DC=orv,DC=orvanta-labs,DC=example\r\n\r\nGroup:\r\n\tGroup Name:\t\tDomain Admins\r\n\tGroup Domain:\t\tORV' }
    ];
    return {
      events: msgs.map(function (m, i) {
        return { labels: [], timestamp: Date.parse(m.timestamp), sequence_number: 4100 + i,
          log_id: '7c1f0b2a-4d5e-4f60-8a9b-0c1d2e3f4a5b', message: JSON.stringify(m) };
      })
    };
  }

  /* ---------- wiring ---------- */

  $('keep').value = Core.DEFAULT_KEEP.join('\n');
  syncKeepOther();

  $('mode-btn-anon').addEventListener('click', function () { setMode('anon'); });
  $('mode-btn-rev').addEventListener('click', function () { setMode('rev'); });
  document.querySelector('.modes').addEventListener('keydown', function (e) {
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
    var next = st.mode === 'anon' ? 'rev' : 'anon';
    setMode(next);
    $(next === 'anon' ? 'mode-btn-anon' : 'mode-btn-rev').focus();
    e.preventDefault();
  });
  $('goto-rev').addEventListener('click', function () { setMode('rev'); $('rev-input').focus(); window.scrollTo(0, 0); });

  document.querySelector('.stepper').addEventListener('click', function (e) {
    var b = e.target.closest ? e.target.closest('button[data-go]') : null;
    if (b && !b.disabled) go(b.getAttribute('data-go'));
  });
  function backToResult() { go(st.result ? 'results' : 'open'); }
  $('open-next').addEventListener('click', function () { go('results'); });
  $('fields-back').addEventListener('click', backToResult);
  $('fields-run').addEventListener('click', run);
  $('fields-next').addEventListener('click', function () { go('run'); });
  $('run-back').addEventListener('click', backToResult);
  $('to-fields').addEventListener('click', function () { go('fields'); });
  $('adjust-btn').addEventListener('click', function () { go('run'); });
  $('stale-run').addEventListener('click', run);
  $('stale-go').addEventListener('click', function () { go('run'); });
  $('results-new').addEventListener('click', function () { go('open'); $('pick').click(); });

  $('pick-btn').addEventListener('click', function () { $('pick').click(); });
  $('pick-again').addEventListener('click', function () { $('pick').click(); });
  $('pick').addEventListener('change', function () {
    if (this.files && this.files[0]) openFile(this.files[0]);
    this.value = '';
  });
  $('session-btn').addEventListener('click', function () { $('pick-session').click(); });
  $('rev-list-btn').addEventListener('click', function () { $('pick-session').click(); });
  $('pick-session').addEventListener('change', function () {
    if (this.files && this.files[0]) openSessionFile(this.files[0], st.mode === 'rev' ? revError : function (m) { showError(m); });
    this.value = '';
  });
  $('session-forget').addEventListener('click', function () {
    if (st.revList && st.revList.origin === 'file') { st.revList = null; renderRevList(); runReverse(); }
    st.session = null; st.sessionName = '';
    renderSession();
    markStale();
  });
  $('sample-btn').addEventListener('click', function () {
    var text = JSON.stringify(sampleExport(), null, 2) + '\n';
    showError('');
    loadText(text, 'sample-rapid7-export.json', text.length);
  });

  $('context-load').addEventListener('click', function () { $('pick-context').click(); });
  $('pick-context').addEventListener('change', function () {
    var f = this.files && this.files[0];
    this.value = '';
    if (!f) return;
    readBytes(f).then(function (buf) { $('context').value = decode(buf).replace(/\s+$/, '') + '\n'; markStale(); });
  });
  $('org-domains').addEventListener('input', syncKeepOther);

  /* Dropping a file anywhere on the page opens it, and never navigates away. */
  var dragDepth = 0;
  function dropZone() { return st.mode === 'rev' ? $('rev-input') : $('drop'); }
  window.addEventListener('dragenter', function (e) { e.preventDefault(); dragDepth++; dropZone().classList.add('over'); });
  window.addEventListener('dragleave', function () {
    dragDepth = Math.max(0, dragDepth - 1);
    if (!dragDepth) { $('drop').classList.remove('over'); $('rev-input').classList.remove('over'); }
  });
  window.addEventListener('dragover', function (e) { e.preventDefault(); });
  window.addEventListener('drop', function (e) {
    e.preventDefault();
    dragDepth = 0;
    $('drop').classList.remove('over');
    $('rev-input').classList.remove('over');
    var f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (!f) return;
    if (st.mode === 'rev') openRevText(f);
    else if (!st.running) openFile(f);
  });

  var searchTimer = null;
  $('field-search').addEventListener('input', function () {
    var v = this.value;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(function () { st.query = v; st.showAll = false; renderFields(); }, 120);
  });
  $('filters').addEventListener('click', function (e) {
    var b = e.target.closest ? e.target.closest('button[data-filter]') : null;
    if (!b) return;
    st.filter = b.getAttribute('data-filter');
    st.showAll = false;
    renderFilters();
    renderFields();
  });
  $('bulk').addEventListener('click', function (e) {
    var b = e.target.closest ? e.target.closest('button[data-bulk]') : null;
    if (!b) return;
    var action = b.getAttribute('data-bulk'), changed = false;
    filtered().forEach(function (f) { if (setAction(f.path, action)) changed = true; });
    if (changed) { renderFilters(); renderFields(); markStale(); }
  });
  $('fields-more-btn').addEventListener('click', function () { st.showAll = true; renderFields(); });
  $('fields-body').addEventListener('click', function (e) {
    var b = e.target.closest ? e.target.closest('button[data-act]') : null;
    if (!b || b.disabled) return;
    var tr = b.closest('tr');
    if (setAction(tr.getAttribute('data-path'), b.getAttribute('data-act'))) {
      refreshRow(tr);
      renderFilters();
      markStale();
    }
  });
  $('fields-body').addEventListener('change', function (e) {
    if (!e.target.classList || !e.target.classList.contains('kind')) return;
    var r = st.rules.get(e.target.closest('tr').getAttribute('data-path'));
    if (r) { r.kind = e.target.value; markStale(); }
  });

  $('step-run').addEventListener('input', markStale);
  $('step-run').addEventListener('change', markStale);
  $('run-btn').addEventListener('click', run);

  $('check').addEventListener('click', function (e) {
    var b = e.target.closest ? e.target.closest('button[data-fix], button[data-goto]') : null;
    if (!b) return;
    if (b.hasAttribute('data-goto')) { go(b.getAttribute('data-goto')); return; }
    if (!setAction(b.getAttribute('data-fix'), 'clean')) return;
    var tr = rowFor(b.getAttribute('data-fix'));
    if (tr) refreshRow(tr);
    renderFilters();
    b.replaceWith(document.createTextNode('Set to Clean.'));
    run();
  });

  function saveLog() {
    if (!st.result) return;
    var n = baseName();
    download(st.result.blob, n.base + '.pseudonymized' + n.ext);
  }
  function saveList() {
    if (!st.result) return;
    download(new Blob([sessionJson()], { type: 'application/json' }), baseName().base + '.swap-list.json');
  }
  function copyContext() { if (st.result) copyText(st.result.ctx.text, this); }
  $('dl-file').addEventListener('click', saveLog);
  $('hero-dl').addEventListener('click', saveLog);
  $('dl-ctx').addEventListener('click', function () {
    if (!st.result) return;
    download(new Blob([st.result.ctx.text], { type: 'text/plain;charset=utf-8' }), baseName().base + '.ai-context.txt');
  });
  $('dl-csv').addEventListener('click', function () {
    if (!st.result) return;
    download(new Blob([Core.toCsv(st.result.mappings)], { type: 'text/csv' }), baseName().base + '.swap-list.csv');
  });
  $('dl-json').addEventListener('click', saveList);
  $('save-list').addEventListener('click', saveList);
  $('copy-both').addEventListener('click', function () { if (st.result && st.result.logText !== null) copyText(aiText(), this); });
  $('copy-ctx').addEventListener('click', copyContext);
  $('hero-ctx').addEventListener('click', copyContext);

  $('tab-list').addEventListener('click', function () { showTab('list'); });
  $('tab-diff').addEventListener('click', function () { showTab('diff'); });
  $('tab-ctx').addEventListener('click', function () { showTab('ctx'); });
  var listTimer = null;
  $('list-search').addEventListener('input', function () {
    var v = this.value;
    clearTimeout(listTimer);
    listTimer = setTimeout(function () { st.listQuery = v; if (st.result) renderList(); }, 120);
  });
  $('pv-prev').addEventListener('click', function () { st.pv--; renderPreview(); });
  $('pv-next').addEventListener('click', function () { st.pv++; renderPreview(); });

  var revTimer = null;
  $('rev-input').addEventListener('input', function () {
    clearTimeout(revTimer);
    revTimer = setTimeout(runReverse, 150);
  });
  $('rev-open').addEventListener('click', function () { $('pick-rev').click(); });
  $('pick-rev').addEventListener('change', function () {
    if (this.files && this.files[0]) openRevText(this.files[0]);
    this.value = '';
  });
  $('rev-copy').addEventListener('click', function () { if (st.revResult) copyText(st.revResult.text, this); });
  $('rev-dl').addEventListener('click', function () {
    if (st.revResult) download(new Blob([st.revResult.text], { type: 'text/plain;charset=utf-8' }), 'answer-with-real-names.txt');
  });

  renderRevList();
  updateRail();
  runReverse();
})();
