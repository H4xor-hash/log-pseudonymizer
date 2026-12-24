// End-to-end test: opens index.html from disk (file://) in Chromium and goes through both modes.
// Needs Playwright:  npm install --no-save playwright && npx playwright install chromium
// Optional: CHROME_PATH=/path/to/chrome, PLAYWRIGHT_PATH=/path/to/playwright, SHOTS=folder for screenshots.
'use strict';
const { chromium } = require(process.env.PLAYWRIGHT_PATH || 'playwright');
const path = require('path'), fs = require('fs'), os = require('os'), zlib = require('zlib'), assert = require('assert');

const PAGE = 'file://' + path.resolve(__dirname, '../index.html');
const DL = fs.mkdtempSync(path.join(os.tmpdir(), 'pseudo-test-'));
const SHOTS = process.env.SHOTS ? path.resolve(process.env.SHOTS) : null;
if (SHOTS) fs.mkdirSync(SHOTS, { recursive: true });
const launchOpts = process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH, args: ['--no-sandbox'] } : {};

function log(...a) { console.log(...a); }

(async () => {
  const browser = await chromium.launch(launchOpts);
  const ctx = await browser.newContext({ viewport: { width: 1360, height: 860 }, acceptDownloads: true });
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write']).catch(() => {});
  const page = await ctx.newPage();
  page.setDefaultTimeout(10000);   // a missing button fails quickly; creating a copy has its own limit in ready()
  const problems = [], requests = [];
  page.on('console', m => { if (m.type() === 'error' || m.type() === 'warning') problems.push(m.type() + ': ' + m.text()); });
  page.on('pageerror', e => problems.push('pageerror: ' + e.message));
  page.on('request', r => { if (!/^(file|blob|data):/.test(r.url())) requests.push(r.url()); });

  const grab = async sel => {
    const [d] = await Promise.all([page.waitForEvent('download'), page.click(sel)]);
    const p = path.join(DL, d.suggestedFilename()); await d.saveAs(p); return p;
  };
  const shot = async (name, full) => { if (SHOTS) { await page.waitForTimeout(500); await page.screenshot({ path: path.join(SHOTS, name), fullPage: !!full }); } };
  const ready = () => page.waitForFunction(() => {
    const r = document.getElementById('step-results');
    return !document.getElementById('run-btn').disabled && !r.hidden && !r.classList.contains('stale');
  }, null, { timeout: 240000 });

  await page.goto(PAGE);
  await page.waitForTimeout(1500);
  await shot('screenshot-start.png');
  assert.strictEqual(await page.isDisabled('#go-fields'), true, 'later steps are locked before a file is open');
  assert(await page.isHidden('.rail') && await page.isHidden('#open-nav'), 'the start page shows only what is needed');

  // ---------- sample data: a Rapid7 export with JSON inside "message" ----------
  // The quick path: opening a log leads straight to a copy that is ready to paste.
  await page.click('#sample-btn');
  await ready();
  assert(await page.isHidden('#step-open') && await page.isHidden('.rail') && await page.isHidden('#files'));
  assert(await page.isVisible('#copy-both') && await page.isHidden('#hero-dl'));
  const quick = fs.readFileSync(await grab('#save-list'), 'utf8');
  assert.strictEqual(JSON.parse(quick).format, 'log-pseudonymizer-swap-list');
  await page.click('#more-files summary');
  const quickOut = fs.readFileSync(await grab('#dl-file'), 'utf8');
  for (const s of ['r.velnik', 't.ondraso', 'Rina Velnik', 'orvanta', '10.47.', '152.78.124.', 'Winter2026', 'fs01', 'svc-backup', 'dc01']) {
    assert(!quickOut.includes(s), 'leak on the quick path: ' + s);
  }
  await page.click('#more-files summary');
  await shot('screenshot-quick.png');
  log('quick path: ready without a click');

  // ---------- adjust: the field table ----------
  await page.click('#adjust-btn');
  assert(await page.isVisible('.rail') && await page.isVisible('#step-run'));
  await page.click('#to-fields');
  await page.waitForSelector('#step-fields:not([hidden])');
  log('lead:', await page.textContent('#fields-lead'));
  log('rail:', (await page.textContent('.stepper')).replace(/\s+/g, ' ').trim());
  const rows = Object.fromEntries(await page.$$eval('#fields-body tr', trs => trs.map(tr => [tr.getAttribute('data-path'), tr.className])));
  const P = 'events[].message{}.';
  assert.strictEqual(rows[P + 'destination_account'], 'act-swap');
  assert.strictEqual(rows[P + 'source_data'], 'act-clean');
  assert.strictEqual(rows[P + 'geoip_city'], 'act-remove');
  assert.strictEqual(rows['events[].message'], 'act-clean');
  assert.strictEqual(await page.textContent(`tr[data-path="${P}r7_context.destination_user.name"] .path`), 'message › r7_context.destination_user.name');
  await shot('screenshot-fields.png');

  // ---------- settings and creating the copy ----------
  await page.click('#fields-next');
  await page.waitForSelector('#step-run:not([hidden])');
  await page.fill('#org-domains', 'orvanta-labs.example');
  await page.fill('#context', 'dc01 = Primary domain controller, Tier 0\nORV\\adm-pkorvel = Domain admin of the IT team\n10.47.5.0/24 = Server VLAN\nfs01 = File server with HR and payroll shares\nprinter9 = Not in this log');
  await shot('screenshot-settings.png');
  await page.click('#run-btn');
  await ready();
  log('summary:', await page.textContent('#summary'));
  log('notes:', (await page.textContent('#check')).replace(/\s+/g, ' ').trim());
  log('tokens:', await page.textContent('#token-est'));
  await shot('screenshot-results.png');

  // downloads
  await page.click('#more-files summary');
  const fOut = await grab('#dl-file'), fCtx = await grab('#dl-ctx'), fCsv = await grab('#dl-csv'), fJson = await grab('#dl-json');
  log('downloaded:', [fOut, fCtx, fCsv, fJson].map(p => path.basename(p)).join(', '));
  const outText = fs.readFileSync(fOut, 'utf8'), ctxText = fs.readFileSync(fCtx, 'utf8');
  const out = JSON.parse(outText);
  const msgs = out.events.map(e => JSON.parse(e.message));
  for (const s of ['r.velnik', 't.ondraso', 'Rina Velnik', 'ORV', 'orvanta', '10.47.', '186.38.107', '152.78.124.', 'Winter2026', 'Lakeside',
    'lt-rvelnik', 'LT-RVELNIK', 'fs01', 'svc-backup', 'adm-pkorvel', 'srv-bkp01', 'SRV-BKP01', 'b7e04c91', '3920571846', 'dc01', 'Finance']) {
    assert(!outText.includes(s), 'leak in file: ' + s);
    assert(!ctxText.includes(s), 'leak in context: ' + s);
  }
  assert.strictEqual(msgs[4].query, 'update-check.evil-cdn.example', 'outside domains stay readable');
  assert.strictEqual(msgs[1].destination_account, 'adminstrator', 'look-alike accounts stay readable');
  assert(/\[decoded: net user user-\d{3} \/domain/.test(msgs[3].process.cmd_line), msgs[3].process.cmd_line);
  assert(msgs[5].process.cmd_line.includes('[REMOVED]'), msgs[5].process.cmd_line);
  assert(ctxText.includes(': Primary domain controller, Tier 0') && ctxText.includes('ip-int-01.5.0/24: Server VLAN'), ctxText);
  const sess = JSON.parse(fs.readFileSync(fJson, 'utf8'));
  assert.strictEqual(sess.format, 'log-pseudonymizer-swap-list');
  assert(fs.readFileSync(fCsv, 'utf8').startsWith('﻿type,original,stand_in,times_used'));

  // copy for an AI chat (the clipboard can be off limits in some headless setups, so this part only reports)
  await page.click('#copy-both');
  await page.waitForTimeout(400);
  const clip = await page.evaluate(() => navigator.clipboard.readText()).catch(() => null);
  log('copy:', await page.textContent('#copy-both'), '| clipboard has context and log:', clip ? clip.startsWith('How to read these logs') && clip.includes('--- Logs ---') : 'not readable here');

  // tabs
  assert(await page.isVisible('#panel-diff'));
  await page.click('#pv-next'); await page.click('#pv-next');
  assert((await page.textContent('#pv-after')).includes('"message": {'), 'nested JSON shown as an object');
  assert(await page.$$eval('#pv-after mark', m => m.length) > 5);
  await page.click('#tab-ctx');
  assert((await page.textContent('#ctx-pre')).includes('How to read these logs'));
  await page.click('#tab-list');
  assert((await page.textContent('#list-count')).includes('values'));

  // a changed setting marks the files as out of date
  await page.click('#adjust-btn');
  await page.check('#keep-public');
  await page.click('#go-results');
  assert(await page.isVisible('#stale-note'));
  log('rail after a change:', await page.textContent('#sub-results'));
  await page.click('#stale-go');
  await page.uncheck('#keep-public');
  await page.click('#run-back');
  await page.click('#stale-run');
  await ready();
  assert(await page.isHidden('#stale-note'));

  // ---------- put the real names back ----------
  const tok = v => sess.mappings.find(m => m.original === v).replacement;
  const answer = `**Summary.** The account ${tok('r.velnik')} logged on to ${tok('lt-rvelnik')} (${tok('10.47.8.55')}), ran an encoded PowerShell command and listed \\\\${tok('fs01')}\\hr$.\n` +
    `The admin ${tok('adm-pkorvel')} then added SID ${tok('S-1-5-21-3920571846-1187402953-2675139024')}-1104 to Domain Admins on ${tok('dc01')}.\n\n` +
    `Query: where(destination_account="${tok('r.velnik').toUpperCase()}" AND source_asset_address="${tok('10.47.8.55')}")\nAlso check user-777 and the subnet ip-int-01.5.0/24.`;
  await page.click('#goto-rev');
  await page.fill('#rev-input', answer);
  await page.waitForFunction(() => document.getElementById('rev-summary').textContent.startsWith('Put back'));
  const restored = await page.textContent('#rev-output');
  log('restore:', await page.textContent('#rev-summary'), '|', (await page.textContent('#rev-unknown')).trim());
  assert(restored.includes('The account r.velnik logged on to lt-rvelnik (10.47.8.55)'), restored);
  assert(restored.includes('S-1-5-21-3920571846-1187402953-2675139024-1104') && restored.includes('destination_account="r.velnik"') && restored.includes('10.47.5.0/24'), restored);
  assert((await page.textContent('#rev-unknown')).includes('user-777'));
  assert.strictEqual(fs.readFileSync(await grab('#rev-dl'), 'utf8'), restored);
  await shot('screenshot-restore.png');

  // a fresh page: restore with only the swap list file
  await page.reload();
  await page.click('#mode-btn-rev');
  assert((await page.textContent('#rev-summary')).includes('Load a swap list'));
  await page.setInputFiles('#pick-session', fJson);
  await page.waitForFunction(() => document.getElementById('rev-list-btn').textContent.includes('different'));
  await page.fill('#rev-input', `Look at ${tok('dc01')}.`);
  await page.waitForFunction(() => document.getElementById('rev-output').textContent === 'Look at dc01.');

  // plain text opened as a log is offered to the restore view
  fs.writeFileSync(path.join(DL, 'answer.txt'), `The user ${tok('t.ondraso')} connected from ${tok('186.38.107.80')}.`);
  await page.click('#mode-btn-anon');
  await page.setInputFiles('#pick', path.join(DL, 'answer.txt'));
  await page.waitForSelector('#open-error:not([hidden])');
  await page.click('#open-error button');
  await page.waitForFunction(() => document.getElementById('rev-output').textContent.includes('t.ondraso'));
  log('text file offered to restore:', await page.textContent('#rev-output'));

  // a second run with the loaded swap list gives the same stand-ins and restores the settings
  await page.click('#mode-btn-anon');
  await page.click('#sample-btn');
  await ready();
  assert.strictEqual(await page.inputValue('#org-domains'), 'orvanta-labs.example');
  assert((await page.inputValue('#context')).includes('dc01 = Primary'));
  await page.click('#more-files summary');
  const out2 = JSON.parse(fs.readFileSync(await grab('#dl-file'), 'utf8'));
  assert.strictEqual(out2.events[2].message, out.events[2].message);
  log('second run reused the stand-ins');
  await page.click('#adjust-btn');
  await page.fill('#org-domains', '');      // the loaded swap list brought these settings back; start clean
  await page.fill('#context', '');

  // ---------- file formats ----------
  const recs = [
    { '@timestamp': '2026-03-02T08:14:02Z', host: { name: 'pc-brüvatek', ip: ['10.1.2.3'] }, user: { name: 'e.brüvatek', email: 'e.bruevatek@uni.example' }, source: { ip: '152.78.124.64' }, message: 'Login by e.brüvatek on pc-brüvatek from 152.78.124.64' },
    { '@timestamp': '2026-03-02T08:15:02Z', host: { name: 'pc-ondraso', ip: ['10.1.2.4'] }, user: { name: 't.ondraso', email: 't.ondraso@uni.example' }, source: { ip: '152.78.124.64' }, message: 'Login by t.ondraso on pc-ondraso from 152.78.124.64' }];
  const files = {
    'utf16.json': Buffer.concat([Buffer.from([0xFF, 0xFE]), Buffer.from(recs.map(r => JSON.stringify(r)).join('\r\n') + '\r\n', 'utf16le')]),
    'alerts.json.gz': zlib.gzipSync(recs.map(r => JSON.stringify(r)).join('\n') + '\n'),
    'elastic.json': Buffer.from(JSON.stringify({ took: 3, hits: { total: { value: 2 }, hits: recs.map((r, i) => ({ _index: 'logs', _id: 'id' + i, _source: r })) } })),
    'pretty.json': Buffer.from(JSON.stringify(recs, null, 2)),
  };
  for (const [name, buf] of Object.entries(files)) {
    fs.writeFileSync(path.join(DL, name), buf);
    await page.setInputFiles('#pick', path.join(DL, name));
    await page.waitForFunction(n => document.getElementById('file-name').textContent === n, name.replace(/\.gz$/, ''));
    await ready();
    const text = fs.readFileSync(await grab('#dl-file'), 'utf8');
    for (const s of ['brüvatek', 'ondraso', 'bruevatek', '10.1.2', '152.78.124.', 'uni.example']) assert(!text.includes(s), name + ': leak ' + s);
    if (name === 'elastic.json') assert.strictEqual(JSON.parse(text).hits.hits.length, 2);
    if (name === 'pretty.json') assert(text.startsWith('[\n  {\n    "@timestamp"'));
    log('format ok:', name, '|', await page.textContent('#file-facts'));
  }

  // ---------- a field wrongly set to Keep: one click cleans it and creates the copy again ----------
  await page.click('#adjust-btn');
  await page.click('#go-fields');
  await page.click('tr[data-path="message"] button[data-act="keep"]');
  await page.click('#fields-run');
  await ready();
  assert(fs.readFileSync(await grab('#dl-file'), 'utf8').includes('Login by e.brüvatek'));
  await page.click('#check button[data-fix="message"]');
  await ready();
  assert.strictEqual(await page.$$eval('#check button[data-fix]', b => b.length), 0);
  assert(!fs.readFileSync(await grab('#dl-file'), 'utf8').includes('brüvatek'));
  log('one-click fix: ok');

  // ---------- broken lines are reported next to the copy button ----------
  fs.writeFileSync(path.join(DL, 'broken.ndjson'), JSON.stringify(recs[0]) + '\n{"cut off\n' + JSON.stringify(recs[1]) + '\n');
  await page.setInputFiles('#pick', path.join(DL, 'broken.ndjson'));
  await page.waitForFunction(() => document.getElementById('file-name').textContent === 'broken.ndjson');
  await ready();
  assert((await page.textContent('#check')).includes('1 line was not valid JSON'), await page.textContent('#check'));

  // ---------- a log too large for the clipboard is offered as a download ----------
  const big = JSON.stringify({ user: 'e.brüvatek', message: 'x'.repeat(1000) }) + '\n';
  fs.writeFileSync(path.join(DL, 'big.ndjson'), big.repeat(27000));
  await page.setInputFiles('#pick', path.join(DL, 'big.ndjson'));
  await page.waitForFunction(() => document.getElementById('file-name').textContent === 'big.ndjson');
  await ready();
  assert(await page.isHidden('#copy-both') && await page.isVisible('#hero-dl') && await page.isVisible('#hero-ctx'));
  assert(!fs.readFileSync(await grab('#hero-dl'), 'utf8').includes('brüvatek'));
  log('large log: offered as a download');

  // ---------- hostile content is shown as text, never run ----------
  const evil = '<img src=x onerror="window.__pwned=1">';
  fs.writeFileSync(path.join(DL, 'evil.json'), JSON.stringify([{ user: evil, ['<b onmouseover=window.__pwned=1>k</b>']: 'v', message: 'hi ' + evil + ' <script>window.__pwned=1<\/script>', src_ip: '8.8.8.8', nested: JSON.stringify({ user: evil }) }]));
  await page.setInputFiles('#pick', path.join(DL, 'evil.json'));
  await page.waitForFunction(() => document.getElementById('file-name').textContent === 'evil.json');
  await ready();
  assert(await page.isVisible('#copy-both'));
  await page.click('#mode-btn-rev');
  await page.fill('#rev-input', evil + ' user-001');
  await page.waitForTimeout(400);
  await page.click('#mode-btn-anon');
  assert.strictEqual(await page.evaluate(() => window.__pwned), undefined);
  assert.strictEqual(await page.$$eval('main img, main b[onmouseover], .rev img', e => e.length), 0);
  log('script injection: blocked');

  // ---------- dark mode and a phone-sized screen ----------
  if (SHOTS) {
    const dark = await browser.newContext({ viewport: { width: 1360, height: 860 }, colorScheme: 'dark' });
    const p2 = await dark.newPage();
    await p2.goto(PAGE); await p2.click('#sample-btn');
    await p2.waitForSelector('#step-results:not([hidden])'); await p2.waitForTimeout(800);
    await p2.screenshot({ path: path.join(SHOTS, 'screenshot-dark.png') });
    const phone = await browser.newContext({ viewport: { width: 390, height: 844 } });
    const p3 = await phone.newPage();
    await p3.goto(PAGE); await p3.waitForTimeout(1500);
    await p3.screenshot({ path: path.join(SHOTS, 'screenshot-phone.png'), fullPage: true });
    await p3.click('#sample-btn'); await p3.waitForSelector('#step-results:not([hidden])'); await p3.waitForTimeout(500);
    await p3.screenshot({ path: path.join(SHOTS, 'screenshot-phone-result.png') });
  }

  log('network requests made by the page:', requests.length, requests);
  log('console problems:', problems.length, problems);
  await browser.close();
  fs.rmSync(DL, { recursive: true, force: true });
  assert.strictEqual(requests.length, 0, 'the page must not make network requests');
  assert.strictEqual(problems.length, 0, 'the page must not log errors');
  log('\nAll browser checks passed.');
})().catch(e => { console.error('BROWSER TEST FAILED:', e.message); process.exit(1); });
