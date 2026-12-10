// Benchmark: generates a large Wazuh-style log and times each stage.
// Usage: node tests/benchmark.js [records] [optional output file]
const Core = require('../src/core.js');
const fs = require('fs');
const N = +process.argv[2] || 50000;
const out = process.argv[3];

let seed = 42;
const rnd = n => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
const users = Array.from({ length: 400 }, (_, i) => ['a', 'm', 'j', 's', 'p'][i % 5] + '.name' + i);
const hosts = Array.from({ length: 300 }, (_, i) => (i % 2 ? 'LT-' : 'srv-') + 'box' + i);
const lines = [];
for (let i = 0; i < N; i++) {
  const u = users[rnd(users.length)], h = hosts[rnd(hosts.length)];
  const ip = '10.' + rnd(4) + '.' + rnd(250) + '.' + (1 + rnd(250)), ext = (11 + rnd(200)) + '.' + rnd(250) + '.' + rnd(250) + '.' + (1 + rnd(250));
  lines.push(JSON.stringify({
    timestamp: '2026-12-09T08:' + String(i % 60).padStart(2, '0') + ':02.123+0100',
    rule: { level: 3 + (i % 9), description: 'sshd: authentication failed for a user on a host.', id: String(5700 + (i % 40)), firedtimes: i, mail: false, groups: ['syslog', 'sshd', 'authentication_failed'], mitre: { id: ['T1110'], tactic: ['Credential Access'] } },
    agent: { id: String(i % 300).padStart(3, '0'), name: h, ip }, manager: { name: 'wazuh-mgr' }, id: '1765264442.' + i,
    full_log: 'Dec  9 08:14:02 ' + h + ' sshd[' + (1000 + rnd(30000)) + ']: Failed password for ' + u + ' from ' + ext + ' port ' + (1024 + rnd(60000)) + ' ssh2; session opened by ' + u + '@corp.pharmalab.example using Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36 path C:\\Users\\' + u + '\\AppData\\Local\\Temp\\x.tmp',
    predecoder: { program_name: 'sshd', timestamp: 'Dec  9 08:14:02', hostname: h }, decoder: { name: 'sshd', parent: 'sshd' },
    data: { srcip: ext, srcport: String(1024 + rnd(60000)), dstuser: u, win: { eventdata: { targetUserName: u, workstationName: h, ipAddress: ip, hash: 'SHA256=' + 'ab12cd34'.repeat(8), commandLine: 'powershell.exe -nop -w hidden -enc ' + 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo'.repeat(6) } } },
    location: '/var/log/auth.log', GeoLocation: { city_name: 'Rivertown', country_name: 'Germany', location: { lat: 50.11, lon: 8.68 } }
  }));
}
const text = lines.join('\n') + '\n';
if (out) fs.writeFileSync(out, text);
console.log('records', N, 'size MB', (text.length / 1e6).toFixed(1));

let t0 = Date.now(); const tick = l => { const t = Date.now(); console.log(l.padEnd(10), ((t - t0) / 1000).toFixed(2) + 's'); t0 = t; };
const parsed = Core.parseInput(text); tick('parse');
const fields = Core.discover(parsed.docs); tick('discover');
const rules = new Map(); fields.forEach((f, p) => rules.set(p, Core.suggest(f)));
const eng = Core.createEngine({ rules, ipStyle: 'part', patterns: { ipv4: true, ipv6: true, mac: true, email: true, windows: true, secrets: true, decode: true }, roleTags: true, lookalikes: true, keep: Core.DEFAULT_KEEP, words: [], mappings: [] });
parsed.docs.forEach(d => eng.collect(d)); tick('collect');
eng.finalize(); tick('finalize');
let bytes = 0; const sample = [];
parsed.docs.forEach((d, i) => { const s = Core.serializeDoc(parsed, eng.apply(d), i, parsed.docs.length); bytes += s.length; if (i < 2) sample.push(s); }); tick('apply');
console.log('mappings', eng.mappings().length, 'replacements', eng.stats.replacements, 'removed', eng.stats.removed, 'leftover fields', eng.leftovers.size);
console.log(sample[0].slice(0, 900));
const all = users.concat(hosts);
let leaks = 0; parsed.docs.slice(0, 3000).forEach(d => { const s = JSON.stringify(eng.apply(d)).toLowerCase(); for (const v of all) if (s.includes(v.toLowerCase() + '"') || s.includes(v.toLowerCase() + ' ')) { leaks++; break; } });
console.log('records with a surviving user/host (first 3000):', leaks);
