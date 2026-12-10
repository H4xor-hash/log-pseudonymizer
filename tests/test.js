const Core = require('../src/core.js');
const assert = require('assert');

let passed = 0, failed = 0;
function t(name, fn) {
  try { fn(); passed++; }
  catch (e) { failed++; console.log('FAIL', name, '\n   ', String(e.message).split('\n').slice(0, 8).join('\n    ')); }
}

const docs = [
  { timestamp: '2026-12-09T08:14:02.123+0100',
    rule: { level: 5, description: 'sshd: authentication failed.', id: '5716', mail: false, groups: ['syslog', 'sshd'] },
    agent: { id: '004', name: 'srv-web01', ip: '10.47.4.17' }, manager: { name: 'wazuh-mgr' }, id: '1765264442.1234',
    full_log: 'Dec  9 08:14:02 srv-web01 sshd[2211]: Failed password for r.velnik from 83.28.206.93 port 51122 ssh2',
    predecoder: { program_name: 'sshd', timestamp: 'Dec  9 08:14:02', hostname: 'srv-web01' },
    data: { srcip: '83.28.206.93', srcport: '51122', dstuser: 'r.velnik' }, location: '/var/log/auth.log',
    GeoLocation: { city_name: 'Rivertown', country_name: 'Germany', location: { lat: 50.11, lon: 8.68 } } },
  { timestamp: '2026-12-09T08:15:40.001+0100',
    rule: { level: 3, description: 'Windows logon success.', id: '60106', mail: false, groups: ['windows'] },
    agent: { id: '011', name: 'LT-RVELNIK', ip: '10.47.8.55' }, manager: { name: 'wazuh-mgr' },
    data: { win: { system: { computer: 'LT-RVELNIK.corp.pharmalab.example', eventID: '4624',
      message: 'An account was successfully logged on. Account Name: r.velnik Workstation: LT-RVELNIK Source Network Address: 10.47.8.55' },
      eventdata: { targetUserName: 'r.velnik', targetDomainName: 'CORP', subjectUserSid: 'S-1-5-18', subjectUserName: 'LT-RVELNIK$',
        ipAddress: '10.47.8.55', workstationName: 'LT-RVELNIK', logonType: '3', user: 'CORP\\r.velnik',
        processName: 'C:\\Users\\r.velnik\\AppData\\Local\\Temp\\setup.exe', targetLogonId: '0x3e7' } } }, location: 'EventChannel' },
  { timestamp: '2026-12-09T08:20:00.000+0100',
    rule: { level: 3, description: 'sudo to ROOT executed.', id: '5402', mail: false, groups: ['sudo'] },
    agent: { id: '004', name: 'srv-web01', ip: '10.47.4.17' }, manager: { name: 'wazuh-mgr' },
    full_log: 'Dec  9 08:20:00 srv-web01 sudo: t.ondraso : TTY=pts/0 ; PWD=/home/t.ondraso ; USER=root ; COMMAND=/usr/bin/curl -H "Authorization: x" http://10.47.4.99:8080/api?mail=t.ondraso@pharmalab.example',
    data: { srcuser: 't.ondraso', dstuser: 'root', tty: 'pts/0', pwd: '/home/t.ondraso', command: '/usr/bin/curl http://10.47.4.99:8080/api' },
    location: '/var/log/auth.log' },
  { timestamp: '2026-12-09T08:21:10.000+0100',
    rule: { level: 4, description: 'DHCP lease', id: '100200', mail: false, groups: ['dhcp'] },
    agent: { id: '000', name: 'wazuh-mgr' }, manager: { name: 'wazuh-mgr' },
    full_log: 'dhcpd: DHCPACK on 10.47.8.55 to 8e:3d:51:a0:4f:c6 (LT-RVELNIK) via eth0; user agent Mozilla/5.0 Chrome/120.0.0.0 Safari/537.36; v6 fe80::84d1:2cff:fe67:a90b; lo 127.0.0.1 ::1',
    data: { mac: '8E-3D-51-A0-4F-C6', email: 'r.velnik@pharmalab.example', api_token: 'abc123secret', url: 'https://intranet.pharmalab.example/login?user=r.velnik' },
    location: 'srv-web01->/var/log/dhcp.log' },
];

const BASIC = { ipv4: true, ipv6: true, mac: true, email: true };
const ALL = { ipv4: true, ipv6: true, mac: true, email: true, windows: true, secrets: true, decode: true };

function buildRules(fields, overrides) {
  const rules = new Map();
  fields.forEach((f, path) => { const s = Core.suggest(f); rules.set(path, { action: s.action, kind: s.kind, why: s.why }); });
  Object.entries(overrides || {}).forEach(([k, v]) => rules.set(k, Object.assign({ kind: 'other' }, v)));
  return rules;
}
function run(docsIn, opt) {
  opt = opt || {};
  const fields = Core.discover(docsIn);
  const rules = buildRules(fields, opt.rules);
  const eng = Core.createEngine(Object.assign({
    rules, style: 'label', patterns: BASIC, keep: Core.DEFAULT_KEEP, words: [], mappings: []
  }, opt, { rules }));
  docsIn.forEach(d => eng.collect(d));
  eng.finalize();
  const out = docsIn.map(d => eng.apply(d));
  const ctx = eng.aiContext();
  return { fields, rules, eng, out, text: JSON.stringify(out), maps: eng.mappings(), ctx };
}
const mapOf = r => Object.fromEntries(r.maps.map(m => [m.original, m.replacement]));
const one = (value, opt) => run([{ msg: value }], Object.assign({ patterns: ALL }, opt || {})).out[0].msg;

// ===================== suggestions =====================
t('suggestions (Wazuh)', () => {
  const fields = Core.discover(docs);
  const s = p => { const f = fields.get(p); assert(f, 'missing field ' + p); return Core.suggest(f); };
  const exp = {
    'timestamp': ['keep'], 'rule.description': ['clean'], 'rule.mail': ['keep'], 'rule.level': ['keep'],
    'agent.id': ['swap', 'id'], 'agent.name': ['swap', 'host'], 'agent.ip': ['swap', 'ip'], 'manager.name': ['swap', 'host'],
    'full_log': ['clean'], 'predecoder.hostname': ['swap', 'host'], 'predecoder.program_name': ['clean'],
    'data.srcip': ['swap', 'ip'], 'data.dstuser': ['swap', 'user'], 'data.srcuser': ['swap', 'user'], 'data.pwd': ['clean'],
    'location': ['clean'], 'GeoLocation.city_name': ['remove'], 'GeoLocation.country_name': ['clean'],
    'GeoLocation.location.lat': ['remove'], 'GeoLocation.location.lon': ['remove'],
    'data.win.system.computer': ['swap', 'host'], 'data.win.eventdata.targetUserName': ['swap', 'user'],
    'data.win.eventdata.targetDomainName': ['swap', 'domain'], 'data.win.eventdata.subjectUserSid': ['swap', 'user'],
    'data.win.eventdata.ipAddress': ['swap', 'ip'], 'data.win.eventdata.workstationName': ['swap', 'host'],
    'data.win.eventdata.logonType': ['clean'], 'data.win.eventdata.user': ['swap', 'user'],
    'data.win.eventdata.processName': ['clean'], 'data.win.eventdata.targetLogonId': ['clean'],
    'data.mac': ['swap', 'mac'], 'data.email': ['swap', 'user'], 'data.api_token': ['remove'], 'data.url': ['clean'],
    'rule.groups[]': ['clean'], 'data.win.system.message': ['clean'],
  };
  for (const [p, [a, k]] of Object.entries(exp)) {
    const g = s(p);
    assert.strictEqual(g.action, a, p + ' action: got ' + g.action);
    if (k) assert.strictEqual(g.kind, k, p + ' kind: got ' + g.kind);
  }
});

t('suggestions for ECS / Sentinel / CloudTrail names', () => {
  const d = [{ source: { ip: '1.2.3.4', geo: { city_name: 'x', country_iso_code: 'CH' }, domain: 'a.b' }, destination: { domain: 'google.com', address: 'srv1' },
    host: { name: 'h', hostname: 'h', id: 'abc', os: { name: 'Windows' }, mac: ['aa:bb:cc:dd:ee:01'], ip: ['10.0.0.1'] },
    user: { name: 'u', id: 'S-1-5-21-1-2-3-1001', domain: 'CORP', full_name: 'U V', email: 'u@x.ch', roles: ['admin'], target: { name: 'v' } },
    related: { user: ['u'], ip: ['10.0.0.1'], hosts: ['h'] }, user_agent: { original: 'Mozilla', name: 'Chrome' },
    process: { name: 'cmd.exe', command_line: 'cmd /c whoami', user: { name: 'u' } }, url: { full: 'http://a/b', domain: 'a' },
    cloud: { account: { id: '123456789012' }, instance: { id: 'i-0abc' } }, event: { original: 'raw', kind: 'event' },
    DeviceName: 'pc1', AccountName: 'u', AccountUpn: 'u@x.ch', RemoteIP: '8.8.8.8', TenantId: 't-1', UserPrincipalName: 'u@x.ch', AccountType: 'User',
    userIdentity: { arn: 'arn:aws:iam::123456789012:user/u', accountId: '123456789012', userName: 'u', type: 'IAMUser', accessKeyId: 'AKIAxxx' },
    sourceIPAddress: '9.9.9.9', warn: 'yes', description: 'zip', membership: 'x', TokenElevationType: '%%1936', password_hash: 'x',
    PasswordLastSet: '2026-01-01', '@timestamp': '2026-01-01T00:00:00Z', organization: { name: 'Acme' }, hmac: 'ff', dns: { question: { name: 'x.y' } } }];
  const fields = Core.discover(d);
  const s = p => { const f = fields.get(p); assert(f, 'missing field ' + p); return Core.suggest(f); };
  const exp = {
    'source.ip': 'swap:ip', 'source.geo.city_name': 'remove', 'source.geo.country_iso_code': 'clean', 'source.domain': 'swap:domain',
    'destination.domain': 'clean', 'destination.address': 'swap:host',
    'host.name': 'swap:host', 'host.hostname': 'swap:host', 'host.id': 'swap:id', 'host.os.name': 'clean', 'host.mac[]': 'swap:mac', 'host.ip[]': 'swap:ip',
    'user.name': 'swap:user', 'user.id': 'swap:user', 'user.domain': 'swap:domain', 'user.full_name': 'swap:user', 'user.email': 'swap:user', 'user.roles[]': 'clean', 'user.target.name': 'swap:user',
    'related.user[]': 'swap:user', 'related.ip[]': 'swap:ip', 'related.hosts[]': 'swap:host',
    'user_agent.original': 'clean', 'user_agent.name': 'clean', 'process.name': 'clean', 'process.command_line': 'clean', 'process.user.name': 'swap:user',
    'url.full': 'clean', 'url.domain': 'clean', 'cloud.account.id': 'swap:id', 'cloud.instance.id': 'swap:id', 'event.original': 'clean', 'event.kind': 'clean',
    'DeviceName': 'swap:host', 'AccountName': 'swap:user', 'AccountUpn': 'swap:user', 'RemoteIP': 'swap:ip', 'TenantId': 'swap:id', 'UserPrincipalName': 'swap:user', 'AccountType': 'clean',
    'userIdentity.arn': 'swap:id', 'userIdentity.accountId': 'swap:id', 'userIdentity.userName': 'swap:user', 'userIdentity.type': 'clean', 'userIdentity.accessKeyId': 'swap:id',
    'sourceIPAddress': 'swap:ip', 'warn': 'clean', 'description': 'clean', 'membership': 'clean', 'TokenElevationType': 'clean', 'password_hash': 'remove',
    'PasswordLastSet': 'keep', '@timestamp': 'keep', 'organization.name': 'swap:org', 'hmac': 'clean', 'dns.question.name': 'clean',
  };
  const bad = [];
  for (const [p, e] of Object.entries(exp)) {
    const g = s(p), got = g.action + (g.action === 'swap' ? ':' + g.kind : '');
    if (got !== e) bad.push(p + ' expected ' + e + ' got ' + got);
  }
  assert.strictEqual(bad.length, 0, bad.join('\n    '));
});

// A Rapid7 InsightIDR log search export: the event sits as JSON text inside "message".
const r7msg = [
  { timestamp: '2026-03-02T08:15:40.001Z', destination_account: 'r.velnik', destination_account_sid: 'S-1-5-21-3920571846-1187402953-2675139024-1104',
    destination_domain: 'ORV', destination_asset: 'lt-rvelnik.orv.orvanta.example', destination_asset_address: '10.47.8.55',
    source_asset_address: '10.47.8.55', service: 'winlogon', logon_type: 'INTERACTIVE', result: 'SUCCESS',
    r7_context: { destination_user: { name: 'Rina Velnik', rrn: 'rrn:uba:eu:b7e04c91-2d6a-4f35-8c1e-9a0f3d72e5b4:user:7Q2XK1M9ZP' } },
    source_data: 'An account was successfully logged on.\r\n\r\nNew Logon:\r\n\tSecurity ID:\t\tS-1-5-21-3920571846-1187402953-2675139024-1104\r\n\tAccount Name:\t\tr.velnik\r\n\tAccount Domain:\t\tORV\r\n\r\nNetwork Information:\r\n\tWorkstation Name:\tLT-RVELNIK\r\n\tSource Network Address:\t10.47.8.55' },
  { timestamp: '2026-03-02T07:58:12.000Z', source_ip: '186.38.107.80', account: 't.ondraso@orvanta.example', authentication_target: 'vpn.orvanta.example',
    result: 'SUCCESS', assigned_ip: '10.47.200.14', geoip_city: 'Lakeside', geoip_country_code: 'CH', geoip_organization: 'Example Telecom' },
  { timestamp: '2026-03-02T08:14:02.123Z', destination_account: 'adminstrator', destination_domain: 'ORV', destination_asset: 'dc01.orv.orvanta.example',
    destination_asset_address: '10.47.5.10', source_asset_address: '152.78.124.121', service: 'NTLM', result: 'FAILED_BAD_LOGIN' },
  { timestamp: '2026-03-02T08:21:03.000Z', query: 'update-check.evil-cdn.example', top_private_domain: 'evil-cdn.example', source_address: '10.47.8.55',
    asset: 'lt-rvelnik.orv.orvanta.example', user: 'r.velnik', process: { name: 'chrome.exe', username: 'ORV\\r.velnik', exe_path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', cmd_line: 'chrome.exe --profile-directory=Default' } },
];
const r7 = { events: r7msg.map((m, i) => ({ labels: [], timestamp: 1772435642000 + i, sequence_number: 100 + i, log_id: '7c1f0b2a-4d5e-4f60-8a9b-0c1d2e3f4a5b', message: JSON.stringify(m) })) };

t('Rapid7 export: records found, nested JSON fields discovered and suggested', () => {
  const rec = Core.findRecords(r7);
  assert.strictEqual(rec.path, 'events[]'); assert.strictEqual(rec.items.length, 4);
  const fields = Core.discover([r7]);
  const s = p => { const f = fields.get(p); assert(f, 'missing field ' + p + '\n' + [...fields.keys()].join('\n')); const g = Core.suggest(f); return g.action + (g.action === 'swap' ? ':' + g.kind : ''); };
  const P = 'events[].message{}.';
  const exp = {
    'events[].message': 'clean', 'events[].timestamp': 'keep', 'events[].log_id': 'clean',
    [P + 'timestamp']: 'keep', [P + 'destination_account']: 'swap:user', [P + 'destination_account_sid']: 'swap:user',
    [P + 'destination_domain']: 'swap:domain', [P + 'destination_asset']: 'swap:host', [P + 'destination_asset_address']: 'swap:ip',
    [P + 'source_asset_address']: 'swap:ip', [P + 'service']: 'clean', [P + 'logon_type']: 'clean', [P + 'result']: 'clean',
    [P + 'r7_context.destination_user.name']: 'swap:user', [P + 'r7_context.destination_user.rrn']: 'swap:id', [P + 'source_data']: 'clean',
    [P + 'source_ip']: 'swap:ip', [P + 'account']: 'swap:user', [P + 'authentication_target']: 'clean', [P + 'assigned_ip']: 'swap:ip',
    [P + 'geoip_city']: 'remove', [P + 'geoip_country_code']: 'clean', [P + 'geoip_organization']: 'clean',
    [P + 'query']: 'clean', [P + 'top_private_domain']: 'clean', [P + 'source_address']: 'swap:ip', [P + 'asset']: 'swap:host',
    [P + 'user']: 'swap:user', [P + 'process.name']: 'clean', [P + 'process.username']: 'swap:user', [P + 'process.exe_path']: 'clean', [P + 'process.cmd_line']: 'clean',
  };
  const bad = [];
  for (const [p, e] of Object.entries(exp)) { const g = s(p); if (g !== e) bad.push(p + ' expected ' + e + ' got ' + g); }
  assert.strictEqual(bad.length, 0, bad.join('\n    '));
});

t('Rapid7 export: nested message anonymized and written back as JSON text', () => {
  const r = run([r7], { ipStyle: 'part', patterns: ALL, roleTags: true, lookalikes: true });
  const ev = r.out[0].events.map(e => JSON.parse(e.message));
  const text = r.text;
  for (const s of ['r.velnik', 't.ondraso', 'Rina Velnik', 'lt-rvelnik', 'LT-RVELNIK', 'ORV', 'orvanta', '10.47.', '186.38.107', '152.78.124.', 'b7e04c91', '3920571846', 'Lakeside'])
    assert(!text.includes(s), 'still present: ' + s + '\n' + JSON.stringify(ev, null, 1));
  const m = mapOf(r);
  assert.strictEqual(ev[0].destination_account, m['r.velnik']);
  assert(/^sid-001-1104$/.test(ev[0].destination_account_sid), ev[0].destination_account_sid);
  assert.strictEqual(ev[0].destination_asset, m['lt-rvelnik'] + '.' + m['orv.orvanta.example']);
  assert(/^host-ws-\d{3}$/.test(m['lt-rvelnik']), m['lt-rvelnik']);
  assert.strictEqual(ev[0].destination_asset_address, 'ip-int-01.8.55');
  assert(ev[0].source_data.includes('Account Name:\t\t' + m['r.velnik'] + '\r\n'), ev[0].source_data);
  assert(ev[0].source_data.includes('Account Domain:\t\t' + m['ORV'] + '\r\n'));
  assert(ev[0].source_data.includes('Workstation Name:\t' + m['lt-rvelnik'] + '\r\n'));
  assert(ev[0].source_data.includes('Security ID:\t\tsid-001-1104'));
  assert(/^id-\d{3}$/.test(ev[0].r7_context.destination_user.rrn));
  assert.strictEqual(ev[2].destination_account, 'adminstrator', 'lookalike stays readable');
  assert(/^host-dc-\d{3}\./.test(ev[2].destination_asset), ev[2].destination_asset);
  assert.strictEqual(ev[2].destination_asset_address, 'ip-int-01.5.10');
  assert.strictEqual(ev[2].source_asset_address, 'ip-ext-02.124.121');
  assert(!('geoip_city' in ev[1]));
  assert.strictEqual(ev[1].authentication_target, 'vpn.' + m['orvanta.example']);
  assert.strictEqual(ev[3].query, 'update-check.evil-cdn.example', 'IOC domain stays readable');
  assert.strictEqual(ev[3].process.username, m['ORV'] + '\\' + m['r.velnik']);
  assert.strictEqual(ev[3].process.cmd_line, 'chrome.exe --profile-directory=Default');
  assert.strictEqual(r.out[0].events[0].log_id, r7.events[0].log_id);
  assert.strictEqual(r.out[0].events[0].timestamp, r7.events[0].timestamp);
  // preview shows the nested JSON as an object, with marks
  const pv = r.eng.preview(r7.events[0], 'events[]');
  assert.strictEqual(typeof pv.after.message, 'object');
  const html = Core.markedHtml(pv.after);
  assert(html.includes('<mark>' + m['r.velnik'] + '</mark>'), html.slice(0, 500));
});

// ===================== end to end, Wazuh =====================
const R = run(docs);
const M = mapOf(R);

t('no original identifier survives anywhere in the output', () => {
  const secrets = ['r.velnik', 't.ondraso', 'srv-web01', 'LT-RVELNIK', 'lt-rvelnik', 'wazuh-mgr', '10.47.4.17', '10.47.8.55', '83.28.206.93',
    '10.47.4.99', '8e:3d:51:a0:4f:c6', '8E-3D-51-A0-4F-C6', 'pharmalab', 'CORP', 'Rivertown', '50.11', 'abc123secret', 'fe80::84d1'];
  const left = secrets.filter(s => R.text.includes(s));
  assert.deepStrictEqual(left, [], 'still present: ' + left.join(', ') + '\n' + JSON.stringify(R.out, null, 1));
});

t('same value gets the same stand-in everywhere', () => {
  const u = M['r.velnik'];
  assert(u && /^user-\d{3}$/.test(u), 'r.velnik -> ' + u);
  assert.strictEqual(R.out[0].data.dstuser, u);
  assert(R.out[0].full_log.includes('Failed password for ' + u + ' from ' + M['83.28.206.93'] + ' port 51122'), R.out[0].full_log);
  assert.strictEqual(R.out[1].data.win.eventdata.targetUserName, u);
  assert.strictEqual(R.out[1].data.win.eventdata.user, M['CORP'] + '\\' + u);
  assert.strictEqual(R.out[1].data.win.eventdata.processName, 'C:\\Users\\' + u + '\\AppData\\Local\\Temp\\setup.exe');
  assert.strictEqual(R.out[3].data.email, u + '@' + M['pharmalab.example']);
  assert(R.out[3].data.url.includes('user=' + u), R.out[3].data.url);
});

t('hosts: short name and FQDN stay linked, case-insensitive', () => {
  const h = M['LT-RVELNIK'];
  assert(/^host-\d{3}$/.test(h));
  assert.strictEqual(R.out[1].agent.name, h);
  assert.strictEqual(R.out[1].data.win.system.computer, h + '.' + M['corp.pharmalab.example']);
  assert.strictEqual(R.out[1].data.win.eventdata.subjectUserName, h + '$');
  assert(R.out[3].full_log.includes('(' + h + ')'));
  assert.strictEqual(R.out[3].location, M['srv-web01'] + '->/var/log/dhcp.log');
});

t('IPs: internal and external labelled, loopback untouched, version strings untouched', () => {
  assert(/^ip-int-\d{3}$/.test(M['10.47.4.17']), M['10.47.4.17']);
  assert(/^ip-ext-\d{3}$/.test(M['83.28.206.93']), M['83.28.206.93']);
  assert(/^ip-int-\d{3}$/.test(M['10.47.4.99']), 'IP only seen inside text must be caught: ' + M['10.47.4.99']);
  const fl = R.out[3].full_log;
  assert(fl.includes('Chrome/120.0.0.0 Safari/537.36'), fl);
  assert(fl.includes('lo 127.0.0.1 ::1'), fl);
  assert(/v6 ip6-int-\d{3};/.test(fl), fl);
  assert(R.out[2].full_log.includes('http://' + M['10.47.4.99'] + ':8080/api?mail=' + M['t.ondraso'] + '@' + M['pharmalab.example']), R.out[2].full_log);
});

t('IPs: keep the last two numbers, same first two numbers share a group', () => {
  const d = [{ a: { ip: '10.47.5.17' } }, { a: { ip: '10.47.8.55' } }, { a: { ip: '10.30.1.1' } }, { a: { ip: '83.28.206.93' } }, { a: { ip: '83.28.140.184' } },
    { msg: 'from 10.47.5.17 to 172.16.0.5 and fd12::1 and 8.8.8.8 and 10.47.5.170' }];
  const r = run(d, { ipStyle: 'part' });
  assert.deepStrictEqual(r.out.slice(0, 5).map(x => x.a.ip), ['ip-int-01.5.17', 'ip-int-01.8.55', 'ip-int-02.1.1', 'ip-ext-01.206.93', 'ip-ext-01.140.184']);
  assert.strictEqual(r.out[5].msg, 'from ip-int-01.5.17 to ip-int-03.0.5 and ip6-int-001 and ip-ext-02.8.8 and ip-int-01.5.170');
  const g = r.maps.filter(m => m.type === 'ipgroup').map(m => m.original + '=' + m.replacement + ':' + m.count).sort();
  assert.deepStrictEqual(g, ['10.30=ip-int-02:1', '10.47=ip-int-01:4', '172.16=ip-int-03:1', '8.8=ip-ext-02:1', '83.28=ip-ext-01:2']);
  assert(r.ctx.text.includes('ip-int-01.5.17 and ip-ext-01.124.121'));
  // a second run with the saved list reuses the groups and continues numbering
  const r2 = run([{ a: { ip: '10.47.99.1' } }, { a: { ip: '10.40.1.1' } }], { ipStyle: 'part', mappings: r.maps });
  assert.deepStrictEqual(r2.out.map(x => x.a.ip), ['ip-int-01.99.1', 'ip-int-04.1.1']);
});

t('MAC: both spellings map to one stand-in', () => {
  const m = R.maps.filter(x => x.type === 'mac');
  assert.strictEqual(m.length, 1, JSON.stringify(m));
  assert.strictEqual(R.out[3].data.mac, m[0].replacement);
  assert(R.out[3].full_log.includes('to ' + m[0].replacement + ' ('));
});

t('removed fields are gone, empty parents pruned, kept values intact', () => {
  assert(!('api_token' in R.out[3].data));
  assert.deepStrictEqual(Object.keys(R.out[0].GeoLocation), ['country_name']);
  assert.strictEqual(R.out[0].GeoLocation.country_name, 'Germany');
  assert.strictEqual(R.out[0].timestamp, docs[0].timestamp);
  assert.strictEqual(R.out[0].rule.level, 5);
  assert.strictEqual(R.out[0].rule.mail, false);
  assert.deepStrictEqual(R.out[0].rule.groups, ['syslog', 'sshd']);
  assert.strictEqual(R.out[1].data.win.eventdata.subjectUserSid, 'S-1-5-18');
  assert.strictEqual(R.out[2].data.dstuser, 'root');
  assert(R.out[2].full_log.includes('USER=root'));
  assert.strictEqual(R.out[1].data.win.eventdata.logonType, '3');
  assert.strictEqual(R.out[0].data.srcport, '51122');
});

t('"Remove" can keep the field and write [REMOVED]', () => {
  const r = run(docs, { removeStyle: 'mark' });
  assert.strictEqual(r.out[3].data.api_token, '[REMOVED]');
  assert.strictEqual(r.out[0].GeoLocation.city_name, '[REMOVED]');
  assert.strictEqual(r.out[0].GeoLocation.location.lat, '[REMOVED]');
  assert(r.ctx.text.includes('[REMOVED]'));
});

t('input is not modified', () => {
  assert.strictEqual(docs[0].data.dstuser, 'r.velnik');
  assert.strictEqual(docs[0].GeoLocation.city_name, 'Rivertown');
});

t('counts add up and stats are set', () => {
  assert(R.eng.stats.replacements > 20);
  assert.strictEqual(R.eng.stats.removed, 4);
  const total = R.maps.reduce((a, m) => a + m.count, 0);
  assert.strictEqual(total, R.eng.stats.replacements);
});

t('valid-format style gives real-looking addresses', () => {
  const r = run(docs, { style: 'valid' }), m = mapOf(r);
  assert(/^10\.\d+\.\d+\.\d+$/.test(m['10.47.4.17']), m['10.47.4.17']);
  assert(/^198\.1[89]\.\d+\.\d+$/.test(m['83.28.206.93']), m['83.28.206.93']);
  assert(/^02:00:00:/.test(r.maps.find(x => x.type === 'mac').replacement));
  assert(/^fd00::/.test(m['fe80::84d1:2cff:fe67:a90b']), m['fe80::84d1:2cff:fe67:a90b']);
  assert(/\.example$/.test(m['pharmalab.example']));
  const fakes = r.maps.map(x => x.replacement.toLowerCase());
  assert.strictEqual(new Set(fakes).size, fakes.length, 'stand-ins must be unique');
  r.maps.forEach(x => assert(!r.maps.some(y => y.original.toLowerCase() === x.replacement.toLowerCase()), 'stand-in equals an original: ' + x.replacement));
});

t('valid style never hands out a stand-in that is also an original', () => {
  const d = [{ a: { ip: '10.0.0.1' } }, { a: { ip: '10.0.0.2' } }, { a: { ip: '10.0.0.3' } }];
  const r = run(d, { style: 'valid' });
  const o = new Set(d.map(x => x.a.ip));
  r.out.forEach(x => assert(!o.has(x.a.ip), x.a.ip));
  assert.strictEqual(new Set(r.out.map(x => x.a.ip)).size, 3);
});

t('a loaded swap list is reused and new values continue after it', () => {
  const prev = [{ type: 'user', original: 'r.velnik', replacement: 'user-007' }, { type: 'user', original: 'old.person', replacement: 'user-001' },
    { type: 'host', original: 'SRV-WEB01', replacement: 'host-042' }];
  const r = run(docs, { mappings: prev }), m = mapOf(r);
  assert.strictEqual(r.out[0].data.dstuser, 'user-007');
  assert.strictEqual(r.out[0].agent.name, 'host-042');
  assert(r.out[0].full_log.includes('host-042 sshd'));
  assert.notStrictEqual(m['t.ondraso'], 'user-001');
  assert.notStrictEqual(m['t.ondraso'], 'user-007');
  assert(r.maps.find(x => x.original === 'old.person'), 'unused loaded entries stay in the list');
});

t('running twice gives the same result', () => {
  assert.strictEqual(run(docs).text, R.text);
});

t('keep choice: untouched, and reported if it still holds swapped values', () => {
  const r = run(docs, { rules: { full_log: { action: 'keep' } } });
  assert.strictEqual(r.out[0].full_log, docs[0].full_log);
  const l = r.eng.leftovers.get('full_log');
  assert(l && l.count >= 4, JSON.stringify(l));
  assert.strictEqual(R.eng.leftovers.size, 0, JSON.stringify([...R.eng.leftovers.values()]));
});

t('extra words are swapped wherever they appear', () => {
  const d = [{ msg: 'Backup of Project Falcon finished on falcon-nas', note: 'falconry is unrelated' }];
  const r = run(d, { words: ['Project Falcon', 'falcon'] });
  assert.strictEqual(r.out[0].msg, 'Backup of term-001 finished on term-002-nas');
  assert.strictEqual(r.out[0].note, 'falconry is unrelated');
});

t('word boundaries, short values and plain numbers', () => {
  const d = [{ user: 'ann', uid_name: 'x', message: 'ann logged in; annex and joanne and ANN. ann_backup ann2', srcuser: 'al', other: 'al is short', pid_user: '1000', text: 'took 1000 ms' }];
  const r = run(d, { rules: { pid_user: { action: 'swap', kind: 'id' } } });
  const u = r.out[0].user;
  assert.strictEqual(r.out[0].message, u + ' logged in; annex and joanne and ' + u + '. ' + u + '_backup ann2');
  assert.notStrictEqual(r.out[0].srcuser, 'al');
  assert.strictEqual(r.out[0].other, 'al is short');
  assert.notStrictEqual(r.out[0].pid_user, '1000');
  assert.strictEqual(r.out[0].text, 'took 1000 ms');
});

t('everyday words held by a field are not hunted down in text', () => {
  const r = run([{ user: 'test', message: 'test run finished for test' }]);
  assert.notStrictEqual(r.out[0].user, 'test');
  assert.strictEqual(r.out[0].message, 'test run finished for test');
});

t('pattern edge cases inside text', () => {
  const cases = [
    'v1.2.3.4 and 1.2.3.4.5 and 300.1.1.1 and OID 1.3.6.1.4.1.311', 'time 12:34:56 and 2026-12-10T08:52:00.123Z',
    'Chrome/120.0.0.0 Edg/120.0.0.0', 'sha 0123456789abcdef0123456789abcdef', 'std::cout and bad::face and Foo::Bar',
    'uuid 550e8400-e29b-41d4-a716-446655440000', 'eui 00:11:22:33:44:55:66:77:88', 'no at sign here user@localhost',
  ];
  const d = [Object.fromEntries(cases.map((k, i) => ['m' + i, k]))];
  const r = run(d, { patterns: ALL });
  cases.forEach((k, i) => assert.strictEqual(r.out[0]['m' + i], k));
  const d2 = [{ a: 'src=192.168.1.10:443 dst=[2001:db8:85a3::8a2e:370:7334]:80 mapped ::ffff:192.168.1.10 if eth0:fe80::1 mac:aa:bb:cc:dd:ee:ff <pemo.rask@mail.example.org>, end 8.8.8.8.' }];
  const r2 = run(d2), o = r2.out[0].a, m = mapOf(r2);
  assert.strictEqual(o, 'src=' + m['192.168.1.10'] + ':443 dst=[' + m['2001:db8:85a3::8a2e:370:7334'] + ']:80 mapped ' + m['::ffff:192.168.1.10'] +
    ' if eth0:' + m['fe80::1'] + ' mac:' + m['aa:bb:cc:dd:ee:ff'] + ' <' + m['pemo.rask'] + '@' + m['mail.example.org'] + '>, end ' + m['8.8.8.8'] + '.');
  assert(/^ip6-int/.test(m['::ffff:192.168.1.10']) && /^ip6-ext/.test(m['2001:db8:85a3::8a2e:370:7334']) && /^ip6-int/.test(m['fe80::1']));
});

t('pattern switches can be turned off', () => {
  const d = [{ a: 'from 8.8.8.8 by x@y.ch at aa:bb:cc:dd:ee:ff' }];
  const r = run(d, { patterns: { ipv4: false, ipv6: false, mac: false, email: false } });
  assert.strictEqual(r.out[0].a, d[0].a);
});

t('values that already are stand-ins are left alone', () => {
  const d = [{ user: 'user-002' }, { user: 'host-dc-001' }, { msg: 'ip-int-01.5.17 talked to user-002' }];
  const r = run(d);
  assert.deepStrictEqual(r.out.map(x => x.user || x.msg), ['user-002', 'host-dc-001', 'ip-int-01.5.17 talked to user-002']);
});

t('odd structures: arrays, nulls, numbers, nested arrays, odd keys', () => {
  const d = [{ users: ['bob', 'eve', null], n: [1, 2], nested: [[{ ip: '10.1.1.1' }]], empty: {}, e2: [], z: null, 'a.b': 'bob', '__proto__x': 'k' }];
  const r = run(d, { rules: { 'users[]': { action: 'swap', kind: 'user' }, 'n[]': { action: 'remove' } } });
  const o = r.out[0];
  assert.strictEqual(o.users.length, 3); assert.strictEqual(o.users[2], null);
  assert.deepStrictEqual(o.n, []);
  assert(/^ip-int/.test(o.nested[0][0].ip));
  assert.deepStrictEqual(JSON.parse(JSON.stringify(o.empty)), {}); assert.deepStrictEqual(o.e2, []); assert.strictEqual(o.z, null);
  assert.strictEqual(o['a.b'], o.users[0]);
  const p = JSON.parse('[{"__proto__": {"user": "bob"}, "user": "bob"}]');
  const r2 = run(p);
  assert(JSON.stringify(r2.out).includes('"__proto__"'), JSON.stringify(r2.out));
  assert(!JSON.stringify(r2.out).includes('bob'));
  assert.strictEqual(({}).user, undefined);
});

// ===================== Windows and Active Directory inside text =====================
t('rendered Windows event messages', () => {
  const msg = 'An account was successfully logged on.\r\n\r\nSubject:\r\n\tSecurity ID:\t\tS-1-5-18\r\n\tAccount Name:\t\tWS01$\r\n\tAccount Domain:\t\tCORP\r\n' +
    'New Logon:\r\n\tAccount Name:\t\tjdoe\r\n\tAccount Domain:\t\tCORP\r\n\tLogon GUID:\t\t{00000000-0000-0000-0000-000000000000}\r\n' +
    'Network Information:\r\n\tWorkstation Name:\t-\r\n\tSource Network Address:\t10.1.2.3\r\n\tSource Port:\t\t0\r\n' +
    'Old: Account Name: NT AUTHORITY\\SYSTEM';
  const out = one(msg, { style: 'label' });
  assert(/Account Name:\t\thost-001\$\r\n/.test(out), out);
  assert(/Account Domain:\t\tdomain-001\r\n/.test(out), out);
  assert(/Account Name:\t\tuser-001\r\n/.test(out), out);
  assert(out.includes('Workstation Name:\t-\r\n'));
  assert(out.includes('Security ID:\t\tS-1-5-18'));
  assert(out.includes('Source Network Address:\tip-int-001'));
  assert(out.includes('Account Name: NT AUTHORITY\\SYSTEM'), out);
  assert(out.includes('{00000000-0000-0000-0000-000000000000}'));
});

t('Windows event XML, key=value pairs, DOMAIN\\user, UNC, profile folders', () => {
  const xml = "<Event><System><Computer>ws01.corp.local</Computer><Security UserID='S-1-5-21-111-222-333-1104'/></System><EventData>" +
    "<Data Name='TargetUserName'>jdoe</Data><Data Name='TargetDomainName'>CORP</Data><Data Name='IpAddress'>10.9.9.9</Data>" +
    "<Data Name='LogonType'>3</Data><Data Name='ProcessName'>C:\\Users\\jdoe.CORP\\x.exe</Data></EventData></Event>";
  const o = one(xml, { style: 'label' });
  assert(o.includes('<Computer>host-001.domain-001</Computer>'), o);
  assert(o.includes("UserID='sid-001-1104'"), o);
  assert(o.includes(">user-001</Data>") && o.includes("'TargetDomainName'>domain-002</Data>") && o.includes("'IpAddress'>ip-int-001</Data>"), o);
  assert(o.includes("'LogonType'>3</Data>"));
  assert(o.includes('C:\\Users\\user-001.domain-002\\x.exe'), o);

  const cef = 'CEF:0|Vendor|FW|1|100|Login|5|suser=jdoe duser=CORP\\lpravec dhost=fs01 src=10.9.9.9 dntdom=CORP act=allow msg=user jdoe';
  const c = one(cef, { style: 'label' });
  assert.strictEqual(c, 'CEF:0|Vendor|FW|1|100|Login|5|suser=user-001 duser=domain-001\\user-002 dhost=host-001 src=ip-int-001 dntdom=domain-001 act=allow msg=user user-001');

  const t2 = one('Logon by CORP\\jdoe on \\\\fs01\\finance$ and \\\\srv02.corp.local\\c$; path C:\\Windows\\System32\\cmd.exe; HKLM\\SOFTWARE\\Microsoft; SOFTWARE\\Microsoft\\Windows; NT AUTHORITY\\NETWORK SERVICE; /home/t.ondraso/.ssh and /Users/Public', { style: 'label' });
  assert.strictEqual(t2, 'Logon by domain-001\\user-001 on \\\\host-001\\finance$ and \\\\host-002.domain-002\\c$; path C:\\Windows\\System32\\cmd.exe; HKLM\\SOFTWARE\\Microsoft; SOFTWARE\\Microsoft\\Windows; NT AUTHORITY\\NETWORK SERVICE; /home/user-002/.ssh and /Users/Public');
});

t('distinguished names, SIDs and Rapid7 resource names', () => {
  const o = one('Member: CN=Velnik\\, Rina,OU=Finance,OU=Lakeside,DC=orv,DC=orvanta,DC=example; group CN=Domain Admins,CN=Users,DC=orv,DC=orvanta,DC=example; sid S-1-5-21-3920571846-1187402953-2675139024-500 and S-1-5-21-3920571846-1187402953-2675139024-1104; S-1-5-32-544; rrn:investigation:eu:b7e04c91-2d6a:investigation:ABC123', { style: 'label' });
  assert.strictEqual(o, 'Member: CN=user-001,OU=ou-001,OU=ou-002,DC=domain-001; group CN=Domain Admins,CN=Users,DC=domain-001; sid sid-001-500 and sid-001-1104; S-1-5-32-544; id-001');
  const k = one('CN=jdoe,OU=Finance,DC=corp,DC=local', { keepOU: true, style: 'label' });
  assert.strictEqual(k, 'CN=user-001,OU=Finance,DC=domain-001');
  const cert = one('subject CN=www.google.com, O=Google LLC', { style: 'label' });
  assert.strictEqual(cert, 'subject CN=www.google.com, O=Google LLC', 'a certificate subject is not an AD name');
});

t('a distinguished name ends at the end of its line', () => {
  const o = one('Account Name:\t\tCN=Rina Velnik,OU=Finance,DC=orv,DC=corp,DC=local\r\n\r\nGroup:\r\n\tGroup Name:\t\tDomain Admins\r\n\tGroup Domain:\t\tORV', { style: 'label', rules: {} });
  assert(o.startsWith('Account Name:\t\tCN=user-001,OU=ou-001,DC=domain-001\r\n\r\nGroup:\r\n\tGroup Name:\t\tDomain Admins\r\n'), JSON.stringify(o));
});

t('a guess from text gives way to what a field says', () => {
  const d = [{ msg: 'CN=WS01,OU=Computers,DC=corp,DC=local' }, { host: { name: 'WS01' } }];
  const r = run(d, { patterns: ALL });
  assert(/^host-\d{3}$/.test(r.out[1].host.name), r.out[1].host.name);
  assert(r.out[0].msg.startsWith('CN=' + r.out[1].host.name + ','), r.out[0].msg);
});

t('environment variables of a process', () => {
  const d = [{ process: { env_vars: [{ var: 'USERNAME', val: 'jdoe' }, { var: 'COMPUTERNAME', val: 'WS01' }, { var: 'USERDOMAIN', val: 'CORP' }, { var: 'PATH', val: 'C:\\Windows' }, { var: 'constructor', val: 'x' }] } }];
  const r = run(d, { patterns: ALL });
  const ev = r.out[0].process.env_vars.map(e => e.val);
  assert(/^user-/.test(ev[0]) && /^host-/.test(ev[1]) && /^domain-/.test(ev[2]) && ev[3] === 'C:\\Windows' && ev[4] === 'x', ev.join(' '));
});

// ===================== secrets and encoded commands =====================
t('passwords and tokens are removed from text, look-alikes are not', () => {
  const cases = {
    'curl -u x https://h/api?user=a&password=S3cr3t!&x=1': 'curl -u x https://h/api?user=a&password=[REMOVED]&x=1',
    'body {"username":"x","password":"hunter2"} sent': 'body {"username":"x","password":"[REMOVED]"} sent',
    'net use \\\\fs01\\c$ Winter2026! /user:CORP\\svc-bkp': 'net use \\\\fs01\\c$ [REMOVED] /user:CORP\\svc-bkp',
    'net use Z: \\\\fs01\\c$ /user:CORP\\svc-bkp Pa55w0rd': 'net use Z: \\\\fs01\\c$ /user:CORP\\svc-bkp [REMOVED]',
    'net user bob P@ss123 /add': 'net user bob [REMOVED] /add',
    'net user bob /domain': 'net user bob /domain',
    'mysql -u root -pS3cret db': 'mysql -u root -p[REMOVED] db',
    'sshpass -p hunter2 ssh x': 'sshpass -p [REMOVED] ssh x',
    'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U': 'Authorization: Bearer [REMOVED]',
    'Basic authentication succeeded': 'Basic authentication succeeded',
    'token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U end': 'token [REMOVED] end',
    "$p = ConvertTo-SecureString 'Summer2026!' -AsPlainText -Force": "$p = ConvertTo-SecureString '[REMOVED]' -AsPlainText -Force",
    'git clone https://deploy:ghp_abcdef123456@github.com/x/y': 'git clone https://deploy:[REMOVED]@github.com/x/y',
    'https://x.blob.core.windows.net/c?sv=2022&sig=AbC%2Fdef123': 'https://x.blob.core.windows.net/c?sv=2022&sig=[REMOVED]',
    'ssh -p 22 host and mkdir -p /var/x': 'ssh -p 22 host and mkdir -p /var/x',
    'sudo: TTY=pts/0 ; PWD=/var/www ; USER=root': 'sudo: TTY=pts/0 ; PWD=/var/www ; USER=root',
    'Password Last Set: 01/01/2026 and Token Elevation Type: %%1936': 'Password Last Set: 01/01/2026 and Token Elevation Type: %%1936',
    'Invoke-Thing -Password "Pa55" -Verbose': 'Invoke-Thing -Password "[REMOVED]" -Verbose',
  };
  const keys = Object.keys(cases);
  const r = run([Object.fromEntries(keys.map((k, i) => ['m' + i, k]))], { patterns: { secrets: true } });
  const bad = keys.filter((k, i) => r.out[0]['m' + i] !== cases[k]).map((k, i) => k + '\n      -> ' + r.out[0]['m' + keys.indexOf(k)]);
  assert.strictEqual(bad.length, 0, bad.join('\n    '));
  assert.strictEqual(r.eng.stats.secrets, 13);
});

t('PowerShell -EncodedCommand is decoded and anonymized', () => {
  const enc = s => Buffer.from(s, 'utf16le').toString('base64');
  const cmd = 'powershell.exe -NoP -enc ' + enc('net user jdoe /domain; Get-ChildItem \\\\fs01\\hr$; $pw="x"; Invoke-WebRequest http://10.9.9.9/a');
  const r = run([{ user: 'jdoe', process: { cmd_line: cmd, other: 'powershell -EncodedCommand ' + enc('whoami') + ' -e notbase64here' } }], { patterns: ALL, style: 'label' });
  const o = r.out[0].process.cmd_line;
  assert.strictEqual(o, 'powershell.exe -NoP -enc [decoded: net user user-001 /domain; Get-ChildItem \\\\host-001\\hr$; $pw="x"; Invoke-WebRequest http://ip-int-001/a]');
  assert.strictEqual(r.out[0].process.other, 'powershell -EncodedCommand [decoded: whoami] -e notbase64here');
  assert.strictEqual(r.eng.stats.decoded, 2);
  assert(r.ctx.text.includes('[decoded: ...]'));
  // a value that only appears inside the encoded command is still known elsewhere
  const r2 = run([{ msg: 'x -enc ' + enc('net use \\\\secret-srv\\c$') }, { msg: 'later secret-srv again' }], { patterns: ALL, style: 'label' });
  assert.strictEqual(r2.out[1].msg, 'later host-001 again');
  // turned off: left as it is
  assert.strictEqual(run([{ msg: cmd }], { patterns: BASIC }).out[0].msg, cmd);
});

// ===================== organisation, public IPs, roles, lookalikes =====================
t('organisation domains and names; other domains stay readable', () => {
  const d = [
    { host: { name: 'intranet.cliento.example' }, dest: { host: 'evil.example' }, url: 'https://portal.cliento.example/x and https://login.cliento.example.evil.example/', mail: 'boss@gmail.com', note: 'Velmora AG invoice for VELMORA AG' },
    { msg: 'connect to a.b.corp.local and to CORP.LOCAL and google.com' }];
  const r = run(d, { patterns: ALL, orgDomains: ['cliento.example', '.corp.local'], keepOtherDomains: true, orgNames: ['Velmora AG'], style: 'label' });
  const o = r.out[0], m = mapOf(r);
  assert.strictEqual(o.host.name, m['intranet'] + '.' + m['cliento.example']);
  assert.strictEqual(o.dest.host, 'evil.example');
  assert.strictEqual(o.url, 'https://' + m['portal'] + '.' + m['cliento.example'] + '/x and https://login.' + m['cliento.example'] + '.evil.example/');
  assert.strictEqual(o.mail, m['boss'] + '@gmail.com');
  assert.strictEqual(o.note, 'org-001 invoice for org-001');
  assert.strictEqual(r.out[1].msg, 'connect to ' + m['a'] + '.' + m['b.corp.local'] + ' and to ' + m['corp.local'] + ' and google.com');
  const ext = r.eng.keptExternal().map(x => x.value).sort();
  assert.deepStrictEqual(ext, ['evil.example', 'gmail.com']);
  assert(r.ctx.text.includes('Domain names outside our organisation are real.'));
  // without "keep other domains", host names are swapped as before
  const r2 = run(d, { patterns: ALL, orgDomains: ['cliento.example'], keepOtherDomains: false, style: 'label' });
  assert(/^host-\d{3}\.domain-\d{3}$/.test(r2.out[0].dest.host), r2.out[0].dest.host);
});

t('public IPs stay readable, users\' own addresses in VPN logins do not', () => {
  const d = [
    { event_type: 'INGRESS_AUTHENTICATION', source_ip: '186.38.107.80', account: 't.ondraso' },
    { source_ip: '152.78.124.121', destination_ip: '10.1.1.1', msg: 'from 186.38.107.80 and 152.78.124.121' }];
  const r = run(d, { keepPublicIps: true, style: 'label' });
  assert(/^ip-ext-/.test(r.out[0].source_ip));
  assert.strictEqual(r.out[1].source_ip, '152.78.124.121');
  assert(/^ip-int-/.test(r.out[1].destination_ip));
  assert.strictEqual(r.out[1].msg, 'from ' + r.out[0].source_ip + ' and 152.78.124.121');
  const kp = r.eng.keptPublic();
  assert.strictEqual(kp.distinct, 1); assert.strictEqual(kp.uses, 2); assert.strictEqual(kp.userIps, 1);
  assert(!r.maps.some(m => m.original === '152.78.124.121'));
  assert(r.ctx.text.includes('Public IP addresses are real'));
});

t('role tags come from the real names', () => {
  const d = [{ host: { name: 'dc01' } }, { host: { name: 'LT-RVELNIK' } }, { host: { name: 'srv-sql-prod01' } }, { host: { name: 'DESKTOP-4F7Q2ZK' } }, { host: { name: 'siem-mgr' } },
    { user: 'adm-pkorvel' }, { user: 'svc-backup' }, { user: 'r.velnik' }, { user: 'guest.partner' }, { user: 'da-velnik' }];
  const r = run(d, { roleTags: true });
  assert.deepStrictEqual(r.out.map(x => x.host ? x.host.name : x.user),
    ['host-dc-001', 'host-ws-001', 'host-sql-prod-001', 'host-default-001', 'host-001', 'user-adm-001', 'user-svc-001', 'user-001', 'user-ext-001', 'user-adm-002']);
  assert(r.ctx.text.includes('- host-dc-...: domain controller'));
  assert(r.ctx.text.includes('- ...-prod-...: production'));
  assert(r.ctx.text.includes('- user-adm-...: admin or privileged account'));
});

t('names that imitate built-in accounts stay readable and are reported', () => {
  const d = [{ user: 'adminstrator' }, { user: 'krbtgt1' }, { user: 'administrator' }, { user: 'r.velnik' }, { msg: 'Failed for adminstrator' }];
  const r = run(d, { lookalikes: true, patterns: ALL });
  assert.deepStrictEqual(r.out.slice(0, 4).map(x => x.user).slice(0, 3), ['adminstrator', 'krbtgt1', 'administrator']);
  assert(/^user-/.test(r.out[3].user));
  assert.strictEqual(r.out[4].msg, 'Failed for adminstrator');
  const l = r.eng.lookalikes().map(x => x.value + '>' + x.target).sort();
  assert.deepStrictEqual(l, ['adminstrator>administrator', 'krbtgt1>krbtgt']);
  assert(r.ctx.text.includes('"adminstrator" (like "administrator")'));
  const off = run(d, { lookalikes: false });
  assert(/^user-/.test(off.out[0].user));
});

// ===================== context for the AI =====================
t('descriptions of known entities, anonymized, only when seen', () => {
  const d = [{ host: { name: 'dc01.corp.local', ip: '10.47.5.10' } }, { user: 'CORP\\adm-pkorvel' }, { user: 'b.zantor' }, { src_ip: '10.47.3.44' }, { msg: 'fs01 mentioned only in text' }];
  const ctx = Core.parseContext([
    '# comment', '', 'dc01 = Primary domain controller, Tier 0', 'CORP\\adm-pkorvel = Domain admin of the IT team',
    'b.zantor = Regular employee, works remotely', '10.47.5.0/24 = Server VLAN', '10.47.3.0/24 = Client VLAN', '10.99.0.0/16 = Not in this log',
    'fs01 = File server with HR shares', 'nothere = not in the log', 'bad line without equals', '10.47.5.10 = Backup of dc01 at 10.47.5.10'].join('\n'));
  assert.strictEqual(ctx.length, 9);
  const r = run(d, { ipStyle: 'part', roleTags: true, patterns: ALL, context: ctx });
  const text = r.ctx.text;
  assert(text.includes('- host-dc-001: Primary domain controller, Tier 0'), text);
  assert(text.includes('- user-adm-001: Domain admin of the IT team'), text);
  assert(text.includes('- user-001: Regular employee, works remotely'), text);
  assert(text.includes('- ip-int-01.5.0/24: Server VLAN'), text);
  assert(text.includes('- ip-int-01.3.0/24: Client VLAN'), text);
  assert(text.includes('- host-fs-001: File server with HR shares'), text);
  assert(text.includes('- ip-int-01.5.10: Backup of host-dc-001 at ip-int-01.5.10'), text);
  assert.deepStrictEqual(r.ctx.unmatched, ['10.99.0.0/16', 'nothere']);
  assert.strictEqual(r.out[4].msg, 'host-fs-001 mentioned only in text');
  for (const s of ['dc01', 'adm-pkorvel', 'b.zantor', 'fs01', '10.47.']) assert(!text.includes(s), 'context leaks ' + s);
  assert(r.maps.some(m => m.type === 'ipgroup' && m.replacement === 'ip-int-01'));
});

t('context text lists only what is used', () => {
  const r = run([{ user: 'bob' }], {});
  assert(r.ctx.text.includes('- user-001: a user account.'));
  assert(!r.ctx.text.includes('host-001'));
  assert(!r.ctx.text.includes('[REMOVED]'));
  assert(!r.ctx.text.includes('Role tags'));
  assert(r.ctx.text.trim().endsWith('exactly as it appears in the logs.'));
});

// ===================== putting real names back =====================
t('real names are put back into an answer', () => {
  const list = [
    { type: 'user', original: 'r.velnik', replacement: 'user-001' }, { type: 'user', original: 'adm-pkorvel', replacement: 'user-adm-001' },
    { type: 'host', original: 'dc01', replacement: 'host-dc-001' }, { type: 'domain', original: 'corp.local', replacement: 'domain-001' },
    { type: 'ip', original: '10.47.5.17', replacement: 'ip-int-01.5.17' }, { type: 'ipgroup', original: '10.47', replacement: 'ip-int-01' },
    { type: 'sid', original: 'S-1-5-21-111-222-333', replacement: 'sid-001' }, { type: 'ip', original: '10.47.5.1', replacement: '10.0.0.1' },
  ];
  const answer = 'User-001 logged on to `host-dc-001.domain-001` from ip-int-01.5.17, then ip-int-01.5.170 and the subnet ip-int-01.5.0/24. ' +
    'SID sid-001-500 is the admin. Query: where(user="USER-ADM-001"). Not: user-0011, xuser-001, user-099, host-007. 10.0.0.1 and 110.0.0.1.';
  const r = Core.reverse(answer, list);
  assert.strictEqual(r.text, 'r.velnik logged on to `dc01.corp.local` from 10.47.5.17, then 10.47.5.170 and the subnet 10.47.5.0/24. ' +
    'SID S-1-5-21-111-222-333-500 is the admin. Query: where(user="adm-pkorvel"). Not: user-0011, xuser-001, user-099, host-007. 10.47.5.1 and 110.0.0.1.');
  assert.strictEqual(r.restored, 9);
  assert.deepStrictEqual(r.unknown, ['user-0011', 'user-099', 'host-007']);
  assert.strictEqual(r.segments.filter(s => s.was).length, 9);
  assert.strictEqual(Core.reverse('', list).text, '');
  assert.strictEqual(Core.reverse('nothing here', []).restored, 0);
});

t('round trip: anonymize, then reverse the anonymized text', () => {
  const r = run([r7], { ipStyle: 'part', patterns: ALL, roleTags: true, lookalikes: true });
  const back = Core.reverse(r.out[0].events[0].message, r.maps).text;
  const orig = JSON.parse(r7.events[0].message), restored = JSON.parse(back);
  assert.strictEqual(restored.destination_account, orig.destination_account);
  assert.strictEqual(restored.destination_asset, orig.destination_asset);
  assert.strictEqual(restored.destination_asset_address, orig.destination_asset_address);
  assert.strictEqual(restored.destination_account_sid, orig.destination_account_sid);
  assert.strictEqual(restored.source_data.toLowerCase(), orig.source_data.toLowerCase());  // one stand-in for LT-RVELNIK and lt-rvelnik
  assert.strictEqual(restored.r7_context.destination_user.rrn, orig.r7_context.destination_user.rrn);
});

// ===================== parsing and serialising =====================
t('parse: array, pretty array, object, ndjson, bad lines, BOM, CRLF', () => {
  let p = Core.parseInput('[{"a":1},{"a":2}]');
  assert.strictEqual(p.format, 'json-array'); assert.strictEqual(p.docs.length, 2); assert.strictEqual(p.pretty, false);
  p = Core.parseInput('[\n  {"a":1}\n]');
  assert.strictEqual(p.pretty, true);
  p = Core.parseInput('\uFEFF{"hits":{"hits":[{"_source":{"user":{"name":"x"}}}]}}');
  assert.strictEqual(p.format, 'json-object');
  assert(Core.discover(p.docs).has('hits.hits[]._source.user.name'));
  p = Core.parseInput('{"a":1}\r\n{"a":2}\r\n\r\nnot json\r\n{"a":3},\r\n');
  assert.strictEqual(p.format, 'ndjson'); assert.strictEqual(p.docs.length, 3); assert.strictEqual(p.skipped, 1);
  assert.throws(() => Core.parseInput('hello world'), /not valid JSON/);
  assert.throws(() => Core.parseInput('   '), /empty/);
  assert.throws(() => Core.parseInput('42'), /single value/);
});

t('serialise round-trips each format', () => {
  for (const src of ['[{"a":1},{"a":2},{"a":3}]', '[\n  {\n    "a": 1\n  },\n  {\n    "a": 2\n  }\n]', '{"a":{"b":[1,2]}}', '{"a":1}\n{"a":2}\n', '[{"a":1}]']) {
    const p = Core.parseInput(src);
    const out = p.docs.map((d, i) => Core.serializeDoc(p, d, i, p.docs.length)).join('');
    assert.deepStrictEqual(JSON.parse(p.format === 'ndjson' ? '[' + out.trim().split('\n').join(',') + ']' : out), p.format === 'json-object' ? p.docs[0] : p.docs, src);
  }
});

// ===================== preview, CSV, helpers =====================
t('preview marks swaps and removals and is HTML-safe', () => {
  const d = [{ user: '<img src=x onerror=alert(1)>', msg: 'hello <b>bob</b> & 9.9.9.9 password=hunter2', lat: 47.5, city: 'Lakeside', keep: '"q"' }];
  const r = run(d, { patterns: Object.assign({}, BASIC, { secrets: true }) });
  const pv = r.eng.preview(d[0]);
  const b = Core.markedHtml(pv.before), a = Core.markedHtml(pv.after);
  assert(!/<(?!\/?(mark|del)>)/.test(b), 'unescaped tag in before: ' + b);
  assert(!/<(?!\/?(mark|del)>)/.test(a), 'unescaped tag in after: ' + a);
  assert(b.includes('<mark>&lt;img src=x onerror=alert(1)&gt;</mark>'), b);
  assert(b.includes('<mark>9.9.9.9</mark>'), b);
  assert(b.includes('password=<del>hunter2</del>'), b);
  assert(a.includes('password=<mark>[REMOVED]</mark>'), a);
  assert(b.includes('"lat": <del>47.5</del>'), b);
  assert(b.includes('"city": "<del>Lakeside</del>"'), b);
  assert(a.includes('<mark>user-001</mark>') && !a.includes('lat') && !a.includes('Lakeside'), a);
  assert(!/[\uE000\uE001]/.test(a + b));
  const before = r.eng.stats.replacements, sec = r.eng.stats.secrets;
  r.eng.preview(d[0]);
  assert.strictEqual(r.eng.stats.replacements, before, 'preview must not change the counts');
  assert.strictEqual(r.eng.stats.secrets, sec);
});

t('CSV is quoted and formula-safe', () => {
  const csv = Core.toCsv([{ type: 'user', original: '=cmd|calc', replacement: 'user-001', count: 2 }, { type: 'other', original: 'a,"b"\nc', replacement: 'value-001', count: 1 }]);
  assert(csv.includes("user,'=cmd|calc,user-001,2"));
  assert(csv.includes('other,"a,""b""\nc",value-001,1'));
});

t('ip validators and key rules', () => {
  ['1.2.3.4', '255.255.255.255', '0.0.0.0'].forEach(x => assert(Core.isIPv4(x), x));
  ['256.1.1.1', '1.2.3', '01.2.3.4', '1.2.3.4.5', ''].forEach(x => assert(!Core.isIPv4(x), x));
  ['::1', '::', 'fe80::1', '2001:db8:85a3:0:0:8a2e:370:7334', '::ffff:1.2.3.4', '1::', '2001:db8::'].forEach(x => assert(Core.isIPv6(x), x));
  ['12:34:56', 'aa:bb:cc:dd:ee:ff', ':::', '1::2::3', '1:2:3:4:5:6:7:8:9', 'g::1', '1.2.3.4', '::1.2.3', '08:52:00.123'].forEach(x => assert(!Core.isIPv6(x), x));
  const k = x => { const r = Core.keyRule(x); return r ? r.action + ':' + r.kind : null; };
  assert.deepStrictEqual(['suser', 'dhost', 'TargetUserName', 'password', 'name', 'type', 'LogonType', 'src', 'dntdom', 'sAMAccountName', 'city'].map(k),
    ['swap:user', 'swap:host', 'swap:user', 'remove:other', null, null, null, 'swap:host', 'swap:domain', 'swap:user', null]);
});

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
