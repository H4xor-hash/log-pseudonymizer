/* Log Pseudonymizer: core logic. No DOM, no network. */
var Core = (function () {
  'use strict';

  var S_OPEN = '\uE000', S_CLOSE = '\uE001';
  var COLLECT = 0, APPLY = 1, MARK_AFTER = 2, MARK_BEFORE = 3, QUIET = 4;
  var REMOVED = { removed: true };
  var REMOVED_TEXT = '[REMOVED]';
  var hasOwn = Object.prototype.hasOwnProperty;

  /* Kinds a person can pick for a field. */
  var KINDS = [
    { id: 'user', label: 'User or account' },
    { id: 'host', label: 'Computer' },
    { id: 'domain', label: 'Domain' },
    { id: 'ip', label: 'IP address' },
    { id: 'mac', label: 'MAC address' },
    { id: 'id', label: 'ID' },
    { id: 'org', label: 'Organisation' },
    { id: 'other', label: 'Other' }
  ];
  var TYPE_LABEL = {
    user: 'User or account', host: 'Computer', domain: 'Domain', ip: 'IP address',
    ipgroup: 'IP range (first two numbers)', mac: 'MAC address', sid: 'Domain SID', id: 'ID',
    org: 'Organisation', ou: 'AD org unit', term: 'Extra word', other: 'Other'
  };
  var TYPE_ORDER = ['user', 'host', 'domain', 'ip', 'ipgroup', 'mac', 'sid', 'id', 'org', 'ou', 'other', 'term'];
  var PREFIX = { user: 'user', host: 'host', domain: 'domain', ip: 'ip', mac: 'mac', id: 'id', org: 'org', ou: 'ou', sid: 'sid', term: 'term', other: 'value' };

  var DEFAULT_KEEP = [
    '-', 'n/a', 'na', 'none', 'null', '(null)', 'unknown', 'undefined', 'localhost',
    'system', 'local system', 'local service', 'network service', 'anonymous logon', 'anonymous',
    'nt authority', 'nt authority\\system', 'nt authority\\local service', 'nt authority\\network service',
    'nt authority\\anonymous logon', 'nt service', 'builtin', 'workgroup', 'window manager', 'font driver host',
    'dwm-1', 'dwm-2', 'dwm-3', 'umfd-0', 'umfd-1', 'umfd-2', 'umfd-3',
    'root', 'admin', 'administrator', 'administrators', 'guest', 'krbtgt', 'nobody', 'daemon', 'www-data',
    'trustedinstaller', 'defaultaccount', 'wdagutilityaccount',
    'domain admins', 'enterprise admins', 'schema admins', 'domain users', 'domain computers',
    'domain controllers', 'domain guests', 'remote desktop users', 'backup operators', 'account operators',
    'server operators', 'print operators', 'dnsadmins', 'protected users', 'key admins',
    'group policy creator owners', 'cert publishers',
    'S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-1-0', 'S-1-0-0', 'S-1-5-7', 'S-1-5-32-544', 'S-1-5-32-545'
  ];

  /* Everyday words: a field value like this is still swapped in its field, but not hunted down inside free text. */
  var TEXT_SKIP = new Set(('test temp tmp web www mail email backup service services default public server servers ' +
    'client clients local host hosts user users data share shared print printer scan info support sales office home ' +
    'dev prod api app apps sql dns dhcp vpn proxy gateway firewall true false yes no success failure failed error ' +
    'windows linux microsoft security network internal external monitor admin guest helpdesk none null').split(' '));

  var DN_KEEP = new Set(['users', 'computers', 'builtin', 'system', 'configuration', 'schema', 'policies', 'microsoft',
    'program data', 'foreignsecurityprincipals', 'managed service accounts', 'domain controllers', 'groups', 'roles']);
  var DOMUSER_SKIP = new Set(['WINDOWS', 'SYSTEM32', 'SYSWOW64', 'PROGRAM', 'PROGRAMDATA', 'HKLM', 'HKCU', 'HKU', 'HKCR', 'HKCC',
    'SYSTEM', 'SOFTWARE', 'SAM', 'SECURITY', 'HARDWARE', 'SYSVOL', 'NETLOGON', 'USERS', 'DEVICE', 'REGISTRY', 'MACHINE',
    'CURRENTCONTROLSET', 'CONTROLSET001', 'CONTROLSET002', 'MICROSOFT', 'TEMP', 'APPDATA', 'BUILTIN', 'AUTHORITY',
    'SERVICE', 'MANAGER', 'HOST', 'DRIVER', 'PIPE', 'GLOBAL', 'LOCAL', 'SESSIONS', 'BASENAMEDOBJECTS', 'KNOWNDLLS',
    'CLASSES', 'POLICIES', 'DEFAULT', 'SETUP', 'DRIVERS', 'CONFIG', 'TASKS', 'LOGS']);
  var PROFILE_SKIP = new Set(['public', 'default', 'all users', 'default user', 'defaultapppool', 'default.migrated', 'shared']);
  var LOOKALIKE = ['administrator', 'admin', 'krbtgt', 'root', 'guest', 'defaultaccount', 'system'];
  var ENV_KIND = {
    username: 'user', user: 'user', logname: 'user', sudo_user: 'user', home_user: 'user',
    computername: 'host', hostname: 'host', logonserver: 'host', clientname: 'host',
    userdomain: 'domain', userdnsdomain: 'domain', userdomain_roamingprofile: 'domain'
  };
  var USER_IP_KEYS = ['source_ip', 'client_ip', 'remote_ip', 'src_ip', 'public_ip', 'external_ip', 'ip_address'];
  var INGRESS_MARK = ['authentication_target', 'authentication_result', 'assigned_ip'];

  /* Role tags, decided from the real name. Only the tag reaches the output, never the name. */
  var HOST_ROLES = [
    ['default', /^(desktop-[a-z0-9]{7}|win-[a-z0-9]{11}|laptop-[a-z0-9]{8})$/],
    ['kali', /^(kali|parrot)/],
    ['dc', /(^|[-_])(dc|addc|adc|pdc|rodc)\d*([-_]|$)/],
    ['sql', /sql|(^|[-_])(db|ora|pg|mysql|mongo)\d*([-_]|$)/],
    ['mail', /exch|mail|smtp|(^|[-_])mx\d*([-_]|$)/],
    ['fs', /(^|[-_])(fs|file|nas|filer)\d*([-_]|$)/],
    ['web', /web|www|iis|nginx|apache/],
    ['fw', /(^|[-_])(fw|firewall|forti\w*|asa|gw)\d*([-_]|$)/],
    ['vpn', /vpn/],
    ['backup', /backup|bkp|veeam/],
    ['hv', /esx|vcenter|hyperv|(^|[-_])hv\d/],
    ['print', /(^|[-_])(prn|print)/],
    ['srv', /(^|[-_])(srv|svr|server)|^s\d{3,}/],
    ['ws', /(^|[-_])(ws|pc|wks|client|nb|lt|ltp|laptop|desktop|clt)\d*([-_]|$)|^(ws|pc|nb|lt)\d/]
  ];
  var HOST_ENV = [
    ['prod', /(^|[-_])(prod|prd|p)\d*([-_]|$)|prod/],
    ['test', /(^|[-_])(dev|test|tst|stg|uat|qa)\d*([-_]|$)/]
  ];
  var USER_ROLES = [
    ['adm', /^(adm|admin|t0|t1|t2)[-_.]|^(a|da)[-_]|[-_.](adm|admin|da)$|^admin|admin$/],
    ['svc', /^(svc|srv|service|sql|app|task|scan|backup|veeam|gmsa)[-_.]|^sa[-_]|^msol_|[-_.](svc|service)$|^svc|^gmsa/],
    ['ext', /#ext#|^ext[-_.]|[-_.]ext$|^guest/]
  ];
  var TAG_LEGEND = {
    'host-default': 'a default Windows name such as DESKTOP-XXXXXXX: often an unmanaged computer or an attacker\'s machine',
    'host-kali': 'named like an offensive security system (Kali, Parrot)',
    'host-dc': 'domain controller', 'host-sql': 'database server', 'host-mail': 'mail server', 'host-fs': 'file server',
    'host-web': 'web server', 'host-fw': 'firewall or gateway', 'host-vpn': 'VPN gateway', 'host-backup': 'backup server',
    'host-hv': 'hypervisor or virtualization host', 'host-print': 'print server', 'host-srv': 'server',
    'host-ws': 'workstation or laptop', 'host-prod': 'production', 'host-test': 'test, development or staging',
    'user-adm': 'admin or privileged account', 'user-svc': 'service account', 'user-ext': 'external or guest account'
  };

  /* ---------- small helpers ---------- */

  var RE_UNI_WORD;
  try { RE_UNI_WORD = new RegExp('[\\p{L}\\p{N}]', 'u'); } catch (e) { RE_UNI_WORD = null; }

  function isDigit(c) { return c >= 48 && c <= 57; }
  function isAlpha(c) { return (c >= 65 && c <= 90) || (c >= 97 && c <= 122); }
  function isHex(c) { return isDigit(c) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102); }
  function isWord(c) {
    if (c < 128) return isDigit(c) || isAlpha(c);
    if (c >= 0xE000 && c <= 0xF8FF) return false;
    return RE_UNI_WORD ? RE_UNI_WORD.test(String.fromCharCode(c)) : true;
  }
  function isTokChar(c) { return isWord(c) || c === 95; }
  /* True when position i can start a whole word: \t \n \r escapes in JSON text count as a break. */
  function startsWord(low, i, wordFn) {
    if (i === 0) return true;
    var p = low.charCodeAt(i - 1);
    if (!wordFn(p)) return true;
    return (p === 110 || p === 114 || p === 116) && i >= 2 && low.charCodeAt(i - 2) === 92;
  }

  /* Lowercase that never changes the string length, so positions stay aligned. */
  function lower(s) {
    var l = s.toLowerCase();
    if (l.length === s.length) return l;
    var out = '';
    for (var i = 0; i < s.length; i++) {
      var ch = s.charAt(i), lc = ch.toLowerCase();
      out += lc.length === 1 ? lc : ch;
    }
    return out;
  }

  function pad(n) { var s = String(n); return s.length >= 3 ? s : ('000' + s).slice(-3); }
  function pad2(n) { var s = String(n); return s.length >= 2 ? s : '0' + s; }
  function hex2(n) { return (n < 16 ? '0' : '') + n.toString(16); }
  function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }
  function mark(c, x) { return S_OPEN + c + x + S_CLOSE; }

  var RE_IPV4_FULL = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
  var RE_H16 = /^[0-9a-fA-F]{1,4}$/;
  var RE_MAC_FULL = /^[0-9A-Fa-f]{2}(?:([:-])[0-9A-Fa-f]{2})(?:\1[0-9A-Fa-f]{2}){4}$/;
  var RE_EMAIL_FULL = /^([A-Za-z0-9._%+\-]+)@([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,})$/;
  var RE_FQDN = /^[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+)+$/;
  var RE_SID_FULL = /^(S-1-5-21-\d+-\d+-\d+)(?:-(\d+))?$/i;
  var RE_TS = /^(?:\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?\s?(?:Z|[+-]\d{2}:?\d{2})?)?|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{1,2}\/\d{1,2}\/\d{2,4}(?:[ ,]+\d{1,2}:\d{2}(?::\d{2})?(?:\s?[AP]M)?)?)$/;
  /* Something this page made: user-001, host-dc-001, ip-int-01.5.17 ... */
  var RE_STANDIN = /^(?:user|host|domain|ip6?|mac|id|org|ou|sid|term|value)(?:-[a-z]+)*-\d{2,}(?:\.\d{1,3}){0,2}$/i;

  function isIPv4(s) { return RE_IPV4_FULL.test(s); }

  function isIPv6(s) {
    if (s.length < 2 || s.length > 45 || s.indexOf(':') === -1) return false;
    var head = s, lastColon = s.lastIndexOf(':'), tail = s.slice(lastColon + 1);
    if (tail.indexOf('.') !== -1) {
      if (!isIPv4(tail)) return false;
      head = s.slice(0, lastColon + 1) + '0:0';
    } else if (s.indexOf('.') !== -1) {
      return false;
    }
    var dbl = head.indexOf('::');
    if (dbl !== head.lastIndexOf('::')) return false;
    if (dbl !== -1) {
      var l = head.slice(0, dbl), r = head.slice(dbl + 2);
      var parts = (l ? l.split(':') : []).concat(r ? r.split(':') : []);
      if (parts.length > 7) return false;
      for (var i = 0; i < parts.length; i++) if (!RE_H16.test(parts[i])) return false;
      return true;
    }
    var p = head.split(':');
    if (p.length !== 8) return false;
    for (var j = 0; j < 8; j++) if (!RE_H16.test(p[j])) return false;
    return true;
  }

  /* Addresses that identify nobody: loopback, unspecified, broadcast. */
  function isNeutralIp(s) {
    if (s === '0.0.0.0' || s === '255.255.255.255' || s === '::' || s === '::1') return true;
    return s.slice(0, 4) === '127.' && isIPv4(s);
  }
  function isNeutralMac(s) { return /^(?:00[:-]){5}00$|^(?:ff[:-]){5}ff$/i.test(s); }
  function macKey(s) { return lower(s).replace(/-/g, ':'); }

  function ipClass(s) {
    if (isIPv4(s)) {
      var o = s.split('.'), a = +o[0], b = +o[1];
      if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
          (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127)) return 'int';
      return 'ext';
    }
    var l = s.toLowerCase();
    if (l.slice(0, 7) === '::ffff:' && isIPv4(l.slice(7))) return ipClass(l.slice(7));
    if (/^f[cd]/.test(l) || /^fe[89ab]/.test(l)) return 'int';
    return 'ext';
  }
  function ipToInt(s) { var p = s.split('.'); return (((+p[0]) << 24) >>> 0) + ((+p[1]) << 16) + ((+p[2]) << 8) + (+p[3]); }
  function intToIp(n) { return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.'); }
  function maskOf(len) { return len === 0 ? 0 : (0xFFFFFFFF << (32 - len)) >>> 0; }

  /* How alike two short names are: 1 is identical. Used to spot "adminstrator" and friends. */
  function similar(a, b) {
    var n = a.length, m = b.length, prev = [], cur = [], i, j;
    for (j = 0; j <= m; j++) prev[j] = 0;
    for (i = 1; i <= n; i++) {
      cur[0] = 0;
      for (j = 1; j <= m; j++) cur[j] = a.charCodeAt(i - 1) === b.charCodeAt(j - 1) ? prev[j - 1] + 1 : Math.max(prev[j], cur[j - 1]);
      var t = prev; prev = cur; cur = t;
    }
    return 2 * prev[m] / (n + m);
  }

  function looksJson(s) {
    var n = s.length;
    if (n < 2) return false;
    var a = s.charCodeAt(0), b = s.charCodeAt(n - 1);
    if (a <= 32 || b <= 32) {
      s = s.trim(); n = s.length;
      if (n < 2) return false;
      a = s.charCodeAt(0); b = s.charCodeAt(n - 1);
    }
    return (a === 123 && b === 125) || (a === 91 && b === 93);
  }
  function parseJsonValue(s) {
    try { var v = JSON.parse(s); return v && typeof v === 'object' ? v : null; } catch (e) { return null; }
  }

  /* PowerShell -EncodedCommand is base64 of UTF-16LE text. */
  function decodeUtf16(b) {
    var bin;
    try { bin = atob(b); } catch (e) { return null; }
    if (bin.length < 8 || bin.length % 2) return null;
    var out = '', chunk = [];
    for (var i = 0; i < bin.length; i += 2) {
      var c = bin.charCodeAt(i) | (bin.charCodeAt(i + 1) << 8);
      if ((c < 32 && c !== 9 && c !== 10 && c !== 13) || c === 0xFFFD || (c >= 0xD800 && c <= 0xDFFF) || c === 0x7F) return null;
      chunk.push(c);
      if (chunk.length >= 4096) { out += String.fromCharCode.apply(null, chunk); chunk = []; }
    }
    return out + String.fromCharCode.apply(null, chunk);
  }

  /* ---------- reading the file ---------- */

  function parseInput(text) {
    if (text.charCodeAt(0) === 0xFEFF) text = text.slice(1);
    if (!/\S/.test(text)) throw new Error('This file is empty.');
    var whole, wholeErr = null;
    try { whole = JSON.parse(text); } catch (e) { whole = undefined; wholeErr = e; }
    if (whole !== undefined) {
      var pretty = /^\s*[\[{]\s*\n/.test(text.slice(0, 2000));
      if (Array.isArray(whole)) return { format: 'json-array', docs: whole, pretty: pretty, skipped: 0 };
      if (whole && typeof whole === 'object') return { format: 'json-object', docs: [whole], pretty: pretty, skipped: 0 };
      throw new Error('This file holds a single value, not log records.');
    }
    var docs = [], skipped = 0, start = 0, n = text.length;
    while (start < n) {
      var nl = text.indexOf('\n', start);
      if (nl === -1) nl = n;
      var line = text.slice(start, nl).trim();
      start = nl + 1;
      if (!line) continue;
      if (line.charCodeAt(line.length - 1) === 44) line = line.slice(0, -1);
      try {
        var d = JSON.parse(line);
        if (d && typeof d === 'object') docs.push(d); else skipped++;
      } catch (e2) { skipped++; }
    }
    if (!docs.length) {
      throw new Error('This file is not valid JSON' + (wholeErr && wholeErr.message ? ' (' + wholeErr.message + ')' : '') + '.');
    }
    return { format: 'ndjson', docs: docs, pretty: false, skipped: skipped };
  }

  function serializeDoc(parsed, doc, i, total) {
    if (parsed.format === 'ndjson') return JSON.stringify(doc) + '\n';
    if (parsed.format === 'json-object') return JSON.stringify(doc, null, parsed.pretty ? 2 : 0) + '\n';
    var last = i === total - 1;
    if (parsed.pretty) {
      return (i === 0 ? '[\n' : '') + '  ' + JSON.stringify(doc, null, 2).replace(/\n/g, '\n  ') + (last ? '\n]\n' : ',\n');
    }
    return (i === 0 ? '[' : '') + JSON.stringify(doc) + (last ? ']\n' : ',');
  }

  /* A single JSON document often wraps the records in a list (events, hits.hits, Records...). Find the biggest one. */
  function findRecords(root) {
    var best = null;
    (function scan(node, path, depth) {
      if (!node || typeof node !== 'object' || depth > 4) return;
      if (Array.isArray(node)) {
        var first = node[0];
        if (first && typeof first === 'object' && !Array.isArray(first) && (!best || node.length > best.items.length)) {
          best = { label: path, path: path + '[]', items: node };
        }
        return;
      }
      for (var k in node) if (hasOwn.call(node, k)) scan(node[k], path ? path + '.' + k : k, depth + 1);
    })(root, '', 0);
    return best;
  }

  /* ---------- finding the fields ---------- */

  function discover(docs) {
    var fields = new Map();
    var docIndex = 0;

    function record(path, v, isJson) {
      var f = fields.get(path);
      if (!f) {
        f = {
          path: path, count: 0, docs: 0, lastDoc: -1, json: 0,
          types: { string: 0, number: 0, boolean: 0, 'null': 0 },
          samples: [], distinct: new Set(), distinctCapped: false,
          sv: { n: 0, ip: 0, mac: 0, email: 0, ts: 0, rrn: 0, sid: 0 }
        };
        fields.set(path, f);
      }
      f.count++;
      if (f.lastDoc !== docIndex) { f.lastDoc = docIndex; f.docs++; }
      var t = v === null ? 'null' : typeof v;
      if (!(t in f.types)) return;
      f.types[t]++;
      if (isJson) f.json++;
      if (t !== 'string' && t !== 'number') return;
      var s = String(v);
      if (!f.distinctCapped) {
        f.distinct.add(s.length > 200 ? s.slice(0, 200) : s);
        if (f.distinct.size > 1000) f.distinctCapped = true;
      }
      if (f.samples.length < 3 && s !== '') {
        var short = s.length > 120 ? s.slice(0, 120) + '…' : s;
        if (f.samples.indexOf(short) === -1) f.samples.push(short);
      }
      if (t === 'string' && s && !isJson && f.sv.n < 300) {
        var x = s.trim();
        f.sv.n++;
        if (isIPv4(x) || isIPv6(x)) f.sv.ip++;
        else if (RE_MAC_FULL.test(x)) f.sv.mac++;
        else if (RE_EMAIL_FULL.test(x)) f.sv.email++;
        else if (RE_TS.test(x)) f.sv.ts++;
        else if (/^rrn:/i.test(x)) f.sv.rrn++;
        else if (/^S-1-5-21-/i.test(x)) f.sv.sid++;
      }
    }

    function walk(node, path, depth) {
      if (node === null || typeof node !== 'object') {
        if (typeof node === 'string' && depth < 3 && looksJson(node)) {
          var inner = parseJsonValue(node);
          if (inner) { record(path, node, true); walk(inner, path + '{}', depth + 1); return; }
        }
        record(path, node, false);
        return;
      }
      if (Array.isArray(node)) {
        var p = path + '[]';
        for (var i = 0; i < node.length; i++) walk(node[i], p, depth);
        return;
      }
      for (var k in node) if (hasOwn.call(node, k)) walk(node[k], path ? path + '.' + k : k, depth);
    }

    for (docIndex = 0; docIndex < docs.length; docIndex++) walk(docs[docIndex], '', 0);
    return fields;
  }

  /* ---------- a first guess for each field ---------- */

  var RE_IPNAME = /^(?:src|dst|source|dest|destination|client|remote|local|server|peer|nat|public|private|external|internal|caller|origin|host|device|agent|target|sender|forwarded|real|assigned)?ip(?:v4|v6)?(?:addr|address|s)?$|ipaddr|ipaddress|^(?:src|dst|source|dest|destination|client|remote|peer|caller)(?:addr|address)$|^x?forwardedfor$/;
  var RE_PLAIN_SUFFIX = /(type|types|status|state|flags|count|enabled|disabled|control|category|level|roles?|rights|privileges|expires|policy|method|result|outcome|version|format|osversion|platform|agent|port|protocol|reason|code|scope|path|file|filename|hash|md5|sha1|sha256|os|osname|osfamily|vendor|model|manufacturer|family|kind|size|length|duration|time|date)$/;
  var RE_SECRET_NAME = /password|passwd|passphrase|secret|apikey|privatekey|credential|authorization|cookie|sessionid|sessiontoken|bearer|accesstoken|refreshtoken|clientsecret/;
  var RE_SECRET_NOT = /(lastset|lastchanged|changed|expired|expires|expiry|age|policy|length|required|status|type|count|enabled|neverexpires|notrequired|reset|hint)$/;
  var RE_LOC_NAME = /^(lat|lon|lng|latitude|longitude|city|cityname|postalcode|postcode|zipcode|zip|street|streetaddress|coordinates)$/;
  var RE_GEO_KEEP = /country|continent|timezone|organi[sz]ation|isp|asn|^as$|asorg/;
  var RE_GEO_DETAIL = /city|lat|lon|lng|postal|zip|street|location|coordinates|region|subdivision/;
  var RE_GENERIC_CHILD = /^(name|displayname|value|val|fullname)$/;

  function R(action, kind, why) { return { action: action, kind: kind || 'other', why: why || '' }; }

  /* Rules that win over what the values look like: secrets and locations. */
  function nameFirst(n, anc) {
    if ((RE_SECRET_NAME.test(n) || /token$/.test(n)) && !RE_SECRET_NOT.test(n)) return R('remove', null, 'looks like a secret');
    var inGeo = false;
    for (var i = 0; i < anc.length; i++) if (/^geo/.test(anc[i])) inGeo = true;
    if (RE_LOC_NAME.test(n) || (inGeo && !RE_GEO_KEEP.test(n)) || (/^geo/.test(n) && RE_GEO_DETAIL.test(n))) {
      return R('remove', null, 'location detail');
    }
    return null;
  }

  /* Rules from the field name alone. */
  function nameRest(n, p, anc) {
    if (!n) return null;
    if (/useragent/.test(n) || /useragent/.test(p) || n === 'ua') return R('clean');
    if (/^(url|uri|http|dns|query|request|referr?er|sni|tls|ssl|x509|cert)/.test(n) ||
        /(topprivatedomain|publicsuffix|registereddomain|topleveldomain|tld)$/.test(n)) return R('clean');
    var plain = RE_PLAIN_SUFFIX.test(n) && !/account$/.test(n);

    if (/^(?:src|dst|source|dest|destination|client|device|host|eth|wifi|wlan)?mac(?:addr|address)?$/.test(n)) {
      return R('swap', 'mac', 'name suggests a MAC address');
    }
    if (RE_IPNAME.test(n)) return R('swap', 'ip', 'name suggests an IP address');
    if (/e?mail/.test(n) && !plain) return R('swap', 'user', 'name suggests an email address');

    var publicSide = false;
    for (var i = 0; i <= anc.length; i++) {
      var a = i < anc.length ? anc[i] : p;
      if (/^(url|dns|http|tls|x509|destination|server)$/.test(a)) publicSide = true;
    }
    if (/^(s|d)ntdom$/.test(n)) return R('swap', 'domain', 'name suggests a domain');
    if (/domain|realm|^workgroup$/.test(n) && !plain && !publicSide) return R('swap', 'domain', 'name suggests a domain');

    if (/serial|imei|imsi|assettag|assetid|hardwareid|machineguid|deviceguid|tenantid|subscriptionid|resourceid|resourcegroup|instanceid|projectid|accountid|clientid|customerid|org(?:anization|anisation)?id|accesskeyid|^arn$|(?:role|user|resource|principal|source|target|bucket|topic|function)arn$/.test(n) ||
        n === 'rrn' || /rrn$/.test(n) ||
        (/^(account|instance|project|subscription|tenant)$/.test(p) && /^(id|name)$/.test(n))) {
      return R('swap', 'id', 'name suggests an account, device or resource ID');
    }
    if (/^(organization|organisation|org|orgname|company|companyname|customer|customername|tenant|tenantname)$/.test(n) ||
        (/(organization|organisation|company|customer)$/.test(p) && /^(name|id)$/.test(n))) {
      return R('swap', 'org', 'name suggests an organisation');
    }

    var userName = /user|account|^login$|loginname|loginid|principal|upn$|owner|^uname|membername|membersid|fullname|firstname|lastname|displayname|surname|givenname|employee|^sender|recipient|^rcpt|^actor$/.test(n);
    var userParent = /^(user|account|actor|owner|principal|initiatedby|target|targetuser|subject|subjectuser|sender|recipient|employee|person|member|useridentity)$/.test(p);
    var underUser = anc.indexOf('user') !== -1 && !/^(group|os|geo|roles?|risk|agent)$/.test(p);
    if (!plain && (userName || ((userParent || underUser) && /^(name|id|sid|fullname|upn|login)$/.test(n)))) {
      return R('swap', 'user', 'name suggests a user or account');
    }

    var hostParent = /^(host|agent|manager|observer|device|endpoint|computer|machine|node|sensor|asset)$/.test(p);
    if (hostParent && /^(name|hostname|fqdn)$/.test(n)) return R('swap', 'host', 'name suggests a computer');
    if (hostParent && /^(id|guid|uuid)$/.test(n)) return R('swap', 'id', 'name suggests a device ID');
    if ((hostParent || /^(server|client|source|destination)$/.test(p)) && n === 'address') return R('swap', 'host', 'name suggests a computer');
    if (!plain && /host|computer|workstation|asset|machinename|^machine$|devicename|^device$|deviceid|nodename|^node$|endpointname|^endpoint$|servername|^server$|agentname|netbios|^dvc|^src$|^dest$|^dst$|^sensor(?:name)?$|^observer$/.test(n)) {
      return R('swap', 'host', 'name suggests a computer');
    }
    return null;
  }

  function norm(x) { return x.toLowerCase().replace(/[^a-z0-9]/g, ''); }

  function suggest(f) {
    var hasStr = f.types.string > 0, hasNum = f.types.number > 0;
    var segs = f.path.replace(/\[\]|\{\}/g, '').split('.').map(norm);
    var n = segs[segs.length - 1] || '';
    var p = segs.length > 1 ? segs[segs.length - 2] : '';
    var anc = segs.slice(0, -1);
    var sv = f.sv;
    function share(k) { return sv.n ? sv[k] / sv.n : 0; }

    if (f.json && f.json * 2 >= f.types.string) return R('clean', null, 'holds JSON: the fields inside it are listed separately');
    if (!hasStr && !hasNum) return R('keep');
    var r = nameFirst(n, anc);
    if (r) return r;
    if (!hasStr) return R('keep');

    if (share('ip') >= 0.6) return R('swap', 'ip', 'values are IP addresses');
    if (share('mac') >= 0.6) return R('swap', 'mac', 'values are MAC addresses');
    if (share('email') >= 0.6) return R('swap', 'user', 'values are email addresses');
    if (share('rrn') >= 0.6) return R('swap', 'id', 'values are resource IDs');
    if (share('sid') >= 0.6) return R('swap', 'user', 'values are Windows account SIDs');
    if (share('ts') >= 0.8 || /timestamp$|datetime$/.test(n)) return R('keep', null, 'date or time');

    if (RE_GENERIC_CHILD.test(n) && p) {
      var g = nameRest(p, segs.length > 2 ? segs[segs.length - 3] : '', anc.slice(0, -1));
      if (g && g.action === 'swap') return g;
    }
    r = nameRest(n, p, anc);
    return r || R('clean');
  }

  /* For key=value pairs and <Data Name="..."> inside text: only names that clearly mean swap or remove. */
  var keyRuleCache = new Map();
  function keyRule(key) {
    var n = norm(key);
    if (keyRuleCache.has(n)) return keyRuleCache.get(n);
    var r = nameFirst(n, []) || nameRest(n, '', []);
    if (r && r.action !== 'swap' && r.action !== 'remove') r = null;
    if (r && r.action === 'remove' && r.why === 'location detail') r = null;
    keyRuleCache.set(n, r);
    return r;
  }

  /* ---------- patterns used inside text ---------- */

  var RE_IPV4_G = /\d{1,3}(?:\.\d{1,3}){3}/g;
  var RE_MAC_G = /[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}/g;
  var RE_V6_RUN = /[0-9A-Fa-f:.]{3,}/g;
  var RE_LABEL = /(^|[\s,;|>"])(Account Name|Account Domain|Workstation Name|Source Workstation|Client Name|Computer Name|Caller Computer Name|Target Server Name|Logon Account|User Name|Network Account Name|Network Account Domain|Supplied Realm Name|Target User Name|Target Domain Name|Old Account Name|New Account Name|SAM Account Name|Display Name|User Principal Name|Workstation)[ \t]*:[ \t]*([^\r\n]*)/gi;
  var RE_LABEL_HINT = /name|domain|workstation|account/i;
  var RE_LABEL_CUT = /\t|\s{2,}|\s+[A-Z][A-Za-z]*(?: [A-Za-z]+){0,3}:(?:\s|$)/;
  var RE_XMLDATA = /<Data Name=(['"])([A-Za-z0-9_]+)\1>([^<]*)<\/Data>/g;
  var RE_XMLCOMP = /<Computer>([^<]+)<\/Computer>/g;
  var RE_KV = /(^|[^\w.$-])([A-Za-z][\w.-]{1,40})=("[^"]*"|'[^']*'|[^\s,;&"'<>()]+)/g;
  var RE_DC = /\bDC=[^,;"<>\/=\r\n\t]+(?:[ ]*,[ ]*DC=[^,;"<>\/=\r\n\t]+)*/gi;
  var RE_CNOU = /\b(CN|OU)=((?:\\,|[^,;"<>\/=\r\n\t])+)/gi;
  var RE_DOMUSER = /(^|[^\\\/\w.$-])([A-Z][A-Z0-9-]{1,14})(\\{1,2})([A-Za-z0-9._$-]{2,64})/g;
  var RE_UNC = /(^|[^\\\w])\\\\([A-Za-z0-9][A-Za-z0-9_.-]{0,253})(?=[\\@])/g;
  var RE_WINPROF = /((?:[A-Za-z]:)?\\{1,2}(?:Users|Documents and Settings)\\{1,2})([^\\\/"'\s:*?<>|,;%]+)/gi;
  var RE_NIXPROF = /(\/(?:home|Users)\/)([^\/"'\s:*?<>|,;%]+)/g;
  var RE_SID_G = /S-1-5-21-\d+-\d+-\d+(?:-\d+)?/gi;
  var RE_RRN = /\brrn:[A-Za-z0-9_-]+:[A-Za-z0-9_-]*:[A-Za-z0-9_-]+:[^\s"',;<>]+/g;
  var RE_ENC = /(^|[\s"'])([-\/](?:ec|e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?))(\s+)(["']?)([A-Za-z0-9+\/]{16,}={0,2})\4(?![A-Za-z0-9+\/=])/gi;
  var RE_SECRET_HINT = /pass|pwd|secret|token|key|sig|net|mysql|bearer|basic|eyJ|securestring|:\/\//i;
  /* In each pattern the secret is the last group and ends the match. */
  var SECRET_RES = [
    /\b(password|passwd|passphrase|pass|secret|client_secret|token|access_token|refresh_token|id_token|auth_token|apikey|api_key|api-key|x-api-key|access_key|secret_key|private_key)(["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s&;,"'<>)]+)/gi,
    /\b(sig|signature)(=)([^\s&;,"'<>]+)/gi,
    /(\s(?:--?password|\/password|-pw|\/pw|--?pass|\/pass|--?passwd))(?:[=:]|\s+)("[^"]*"|'[^']*'|[^\s"']+)/gi,
    /(\bnet1?(?:\.exe)?\s+use\b[^\n]*?\s\/u(?:ser)?:\S+\s+)(?![\/*])("[^"]*"|[^\s"]+)/gi,
    /(\bnet1?(?:\.exe)?\s+use\s+(?:[A-Za-z]:\s+|\*\s+)?\\\\\S+\s+)(?![\/*])("[^"]*"|[^\s"]+)/gi,
    /(\bnet1?(?:\.exe)?\s+user\s+(?:"[^"]+"|[^\s\/"]+)\s+)(?![\/*])("[^"]*"|[^\s"]+)/gi,
    /(\bmysql(?:dump|admin)?(?:\.exe)?\b[^\n]*?\s-p)(?=[^\s\[])(\S+)/gi,
    /(\bsshpass\s+-p\s*)(?=\S)("[^"]*"|'[^']*'|\S+)/gi,
    /(\b(?:bearer|basic)\s+)(?=[A-Za-z0-9._~+\/=-]*[0-9=])([A-Za-z0-9._~+\/=-]{16,})/gi,
    /()(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/g,
    /(ConvertTo-SecureString\s+(?:-String\s+)?)("[^"]*"|'[^']*')/gi,
    /(\b[a-z][a-z0-9+.-]{1,15}:\/\/[^\s:@\/]+:)([^\s@\/]+)(?=@)/gi
  ];

  function byPos(x, y) { return x.start - y.start || y.end - x.end; }

  /* ---------- the engine that does the swapping ---------- */

  function createEngine(cfg) {
    var rules = cfg.rules || new Map();
    var ipStyle = cfg.ipStyle || cfg.style || 'label';
    if (ipStyle !== 'part' && ipStyle !== 'valid') ipStyle = 'label';
    var pat = cfg.patterns || {};
    var keepPublic = !!cfg.keepPublicIps, roleTags = !!cfg.roleTags, lookOn = !!cfg.lookalikes;
    var keepOU = !!cfg.keepOU, markRemoved = cfg.removeStyle === 'mark', keepOther = !!cfg.keepOtherDomains;
    var contextItems = Array.isArray(cfg.context) ? cfg.context : [];

    var keepSet = new Set();
    (cfg.keep || []).forEach(function (k) { k = String(k).trim(); if (k) keepSet.add(lower(k)); });

    var orgDomains = [];
    (cfg.orgDomains || []).forEach(function (d) {
      d = lower(String(d).trim()).replace(/^\*?\.+/, '').replace(/\.+$/, '');
      if (d && orgDomains.indexOf(d) === -1) orgDomains.push(d);
    });
    orgDomains.sort(function (a, b) { return b.length - a.length; });
    var orgRe = orgDomains.length
      ? new RegExp('(^|[^A-Za-z0-9-])((?:[A-Za-z0-9-]+\\.)*?)(' + orgDomains.map(escapeRe).join('|') + ')(?![A-Za-z0-9-])', 'gi')
      : null;

    var map = new Map(), groups = new Map(), usedFakes = new Set(), counters = Object.create(null);
    var userIps = new Set(), lookalikes = new Map(), lookCache = new Map(), keptExt = new Map();
    var index = null, known = null, pair = null;
    var phase = COLLECT, nest = 0;
    var stats = { replacements: 0, removed: 0, secrets: 0, decoded: 0 };
    var leftovers = new Map();

    function isKept(t) { return keepSet.has(lower(t)); }
    function keyOf(value, kind) { return kind === 'mac' ? macKey(value) : lower(value); }

    function entryFor(value, kind, weak) {
      var key = keyOf(value, kind), e = map.get(key);
      if (!e) {
        e = { key: key, original: value, kind: kind, fake: null, count: 0, loaded: false, weak: !!weak,
          src: '', keep: false, group: null, ctx: false };
        map.set(key, e);
      } else if (e.weak && !weak && e.fake === null && !e.loaded && phase === COLLECT) {
        e.kind = kind; e.weak = false;     /* a field said what this is: that beats a guess from text */
      }
      return e;
    }

    function addGroup(cls, ab, fake, loaded) {
      var k = cls + ':' + ab, g = groups.get(k);
      if (g) return g;
      g = { cls: cls, original: ab, fake: fake || null, count: 0, loaded: !!loaded, ctx: false };
      groups.set(k, g);
      if (fake) usedFakes.add(lower(fake));
      return g;
    }

    /* A swap list from last time: the same values get the same stand-ins again. */
    (cfg.mappings || []).forEach(function (m) {
      if (!m || typeof m.original !== 'string' || typeof m.replacement !== 'string' || !m.original || !m.replacement) return;
      if (m.type === 'ipgroup') {
        var gm = /^ip-(int|ext)-/i.exec(m.replacement);
        addGroup(gm ? gm[1].toLowerCase() : ipClass(m.original + '.0.1'), m.original, m.replacement, true);
        return;
      }
      var kind = hasOwn.call(PREFIX, m.type) ? m.type : 'other';
      var key = keyOf(m.original, kind);
      if (map.has(key)) return;
      var e = { key: key, original: m.original, kind: kind, fake: m.replacement, count: 0, loaded: true, weak: false,
        src: '', keep: false, group: null, ctx: false };
      map.set(key, e);
      usedFakes.add(lower(m.replacement));
      var pm = /^(ip-(int|ext)-\d{2,})\.\d{1,3}\.\d{1,3}$/i.exec(m.replacement);
      if (pm && isIPv4(m.original)) {
        var o = m.original.split('.');
        e.group = addGroup(pm[2].toLowerCase(), o[0] + '.' + o[1], pm[1], true);
      }
    });

    function addCfg(value, kind, src, weak) {
      value = String(value).trim();
      if (value.length < 3 || keepSet.has(lower(value)) || map.has(keyOf(value, kind))) return;
      entryFor(value, kind, weak).src = src;
    }
    (cfg.words || []).forEach(function (w) { addCfg(w, 'term', 'word', false); });
    (cfg.orgNames || []).forEach(function (w) { addCfg(w, 'org', 'cfg', false); });
    orgDomains.forEach(function (d) { addCfg(d, 'domain', 'cfg', false); });
    /* Values described in the context are sensitive too: look for them in text even if no field holds them. */
    contextItems.forEach(function (c) {
      var k = String(c.key || '').trim().replace(/^(ou|cn)=/i, '');
      if (!k || k.indexOf('/') !== -1 || isIPv4(k) || isIPv6(k) || /^S-1-/i.test(k)) return;
      if (k.indexOf('\\') > 0) k = k.slice(k.lastIndexOf('\\') + 1);
      else if (k.indexOf('@') > 0) k = k.slice(0, k.indexOf('@'));
      else if (RE_FQDN.test(k)) k = k.slice(0, k.indexOf('.'));
      var l = lower(k);
      addCfg(k, roleOf('host', l) ? 'host' : roleOf('user', l) ? 'user' : 'term', 'ctx', true);
    });

    /* ----- making stand-ins ----- */

    function unique(ckey, build) {
      for (;;) {
        var n = counters[ckey] = (counters[ckey] || 0) + 1;
        var cand = build(n), k = lower(cand);
        if (!usedFakes.has(k) && !map.has(k)) { usedFakes.add(k); return cand; }
      }
    }
    function roleOf(kind, l) {
      var table = kind === 'host' ? HOST_ROLES : USER_ROLES;
      for (var i = 0; i < table.length; i++) if (table[i][1].test(l)) return table[i][0];
      return '';
    }
    function roleTag(kind, original) {
      var l = lower(original), tag = roleOf(kind, l), out = tag ? '-' + tag : '';
      if (kind === 'host') {
        for (var i = 0; i < HOST_ENV.length; i++) if (HOST_ENV[i][1].test(l)) { out += '-' + HOST_ENV[i][0]; break; }
      }
      return out;
    }
    function fakeV4(cls, n) {
      if (cls === 'int') {
        if (n > 16777214) return null;
        return '10.' + ((n >> 16) & 255) + '.' + ((n >> 8) & 255) + '.' + (n & 255);
      }
      if (n > 131070) return null;
      return '198.' + (18 + ((n >> 16) & 1)) + '.' + ((n >> 8) & 255) + '.' + (n & 255);
    }
    function fakeV6(cls, n) {
      var hi = Math.floor(n / 65536), lo = n % 65536;
      return (cls === 'int' ? 'fd00::' : '2001:db8::') + (hi ? hi.toString(16) + ':' : '') + lo.toString(16);
    }
    function fakeMac(n) {
      if (n > 16777215) return null;
      return '02:00:00:' + hex2((n >> 16) & 255) + ':' + hex2((n >> 8) & 255) + ':' + hex2(n & 255);
    }
    function genIp(e) {
      var o = e.original, v4 = isIPv4(o), cls = ipClass(o);
      if (ipStyle === 'valid') {
        return unique((v4 ? 'ip4-' : 'ip6-') + cls, function (n) {
          return (v4 ? fakeV4(cls, n) : fakeV6(cls, n)) || ('ip-' + cls + '-' + pad(n));
        });
      }
      if (!v4) return unique('ip6-' + cls, function (n) { return 'ip6-' + cls + '-' + pad(n); });
      if (ipStyle === 'part') {
        var p = o.split('.'), g = addGroup(cls, p[0] + '.' + p[1]);
        if (g.fake === null) g.fake = unique('g-' + cls, function (n) { return 'ip-' + cls + '-' + pad2(n); });
        e.group = g;
        var cand = g.fake + '.' + p[2] + '.' + p[3];
        usedFakes.add(lower(cand));
        return cand;
      }
      return unique('ip-' + cls, function (n) { return 'ip-' + cls + '-' + pad(n); });
    }
    function generate(e) {
      var o = e.original, kind = e.kind;
      if (kind === 'ip' && (isIPv4(o) || isIPv6(o))) return genIp(e);
      var prefix = PREFIX[kind] || 'value';
      if (roleTags && (kind === 'host' || kind === 'user')) prefix += roleTag(kind, o);
      if (kind === 'mac' && ipStyle === 'valid' && RE_MAC_FULL.test(o)) {
        return unique('mac-valid', function (n) { return fakeMac(n) || ('mac-' + pad(n)); });
      }
      if (kind === 'domain' && ipStyle === 'valid') {
        return unique('domain.example', function (n) { return 'domain-' + pad(n) + '.example'; });
      }
      return unique(prefix, function (n) { return prefix + '-' + pad(n); });
    }

    /* ----- values that stay readable on purpose ----- */

    function lookTarget(t) {
      var l = lower(t);
      if (lookCache.has(l)) return lookCache.get(l);
      var r = null;
      if (l.length >= 5 && !keepSet.has(l)) {
        for (var i = 0; i < LOOKALIKE.length; i++) {
          var x = LOOKALIKE[i];
          if (l !== x && Math.abs(l.length - x.length) <= 3 && similar(l, x) >= 0.85) { r = x; break; }
        }
      }
      lookCache.set(l, r);
      return r;
    }
    function noteLook(t, target) {
      var l = lower(t), x = lookalikes.get(l);
      if (!x) lookalikes.set(l, x = { value: t, target: target, count: 0 });
      if (phase === APPLY) x.count++;
    }
    function underOrg(l) {
      for (var i = 0; i < orgDomains.length; i++) {
        var d = orgDomains[i];
        if (l === d || (l.length > d.length && l.charCodeAt(l.length - d.length - 1) === 46 && l.slice(-d.length) === d)) return true;
      }
      return false;
    }
    function isExternal(t) {
      if (!keepOther || !orgDomains.length || t.indexOf('.') <= 0 || isIPv4(t) || isIPv6(t)) return false;
      return !underOrg(lower(t));
    }
    function noteExternal(t) {
      if (phase !== APPLY) return;
      var l = lower(t), x = keptExt.get(l);
      if (!x) keptExt.set(l, x = { value: t, count: 0 });
      x.count++;
    }

    /* ----- writing one value out ----- */

    function renderEntry(e, orig) {
      if (e.keep) { if (phase === APPLY) e.count++; return orig; }
      if (e.fake === null) e.fake = generate(e);
      if (phase === APPLY) { e.count++; if (e.group) e.group.count++; stats.replacements++; return e.fake; }
      if (phase === QUIET) { e.ctx = true; if (e.group) e.group.ctx = true; return e.fake; }
      if (phase === MARK_AFTER) return mark('s', e.fake);
      return mark('s', orig);
    }
    function removedText(orig) {
      if (phase === APPLY) { stats.secrets++; return REMOVED_TEXT; }
      if (phase === QUIET) return REMOVED_TEXT;
      if (phase === MARK_BEFORE) return mark('r', orig);
      if (phase === MARK_AFTER) return mark('s', REMOVED_TEXT);
      return orig;
    }

    /* One value that gets one stand-in. */
    function atom(text, kind, weak) {
      if (!text || isKept(text) || RE_STANDIN.test(text)) return text;
      if (usedFakes.has(lower(text)) && !map.has(keyOf(text, kind))) return text;
      if (kind === 'user' && lookOn) {
        var lt = lookTarget(text);
        if (lt) { noteLook(text, lt); return text; }
      }
      if (kind === 'domain' && isExternal(text)) { noteExternal(text); return text; }
      var e = entryFor(text, kind, weak);
      if (phase === COLLECT) return text;
      return renderEntry(e, text);
    }

    /* Windows machine accounts are the computer name plus "$": keep them linked to the computer. */
    function userAtom(t, weak) {
      if (t.length > 1 && t.charCodeAt(t.length - 1) === 36 && !isKept(t)) return atom(t.slice(0, -1), 'host', weak) + '$';
      return atom(t, 'user', weak);
    }
    function emailAtom(local, dom, weak) { return atom(local, 'user', weak) + '@' + atom(dom, 'domain', weak); }
    function sidAtom(prefix, rid, weak) { return atom(prefix, 'sid', weak) + (rid ? '-' + rid : ''); }

    /* A whole value. Splits the common compound forms so the parts stay linked. */
    function swapString(v, kind, weak) {
      var t = v.trim(), m;
      if (!t || isKept(t)) return v;
      if (isIPv4(t) || isIPv6(t)) return isNeutralIp(t) ? v : atom(t, 'ip', weak);
      if (RE_MAC_FULL.test(t)) return isNeutralMac(t) ? v : atom(t, 'mac', weak);
      if ((m = RE_SID_FULL.exec(t))) return sidAtom(m[1], m[2], weak);
      if ((m = RE_EMAIL_FULL.exec(t))) return emailAtom(m[1], m[2], weak);
      if ((m = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/.exec(t)) && isIPv4(m[1])) {
        return (isNeutralIp(m[1]) ? m[1] : atom(m[1], 'ip', weak)) + ':' + m[2];
      }
      if (kind === 'ip') kind = 'host';
      if (kind === 'user') {
        if ((m = /^([^\\]+)(\\{1,2})([^\\]+)$/.exec(t))) return atom(m[1], 'domain', weak) + m[2] + userAtom(m[3], weak);
        if ((m = /^([^@\s]+)@([^@\s]+)$/.exec(t))) return userAtom(m[1], weak) + '@' + atom(m[2], 'domain', weak);
        return userAtom(t, weak);
      }
      if (kind === 'host') {
        if (t.charCodeAt(0) === 92) {
          var bs = /^\\+/.exec(t)[0];
          return bs + swapString(t.slice(bs.length), 'host', weak);
        }
        if (isExternal(t)) { noteExternal(t); return v; }
        if (RE_FQDN.test(t)) {
          var i = t.indexOf('.');
          return atom(t.slice(0, i), 'host', weak) + '.' + atom(t.slice(i + 1), 'domain', weak);
        }
      }
      return atom(t, kind, weak);
    }

    /* ----- finding things inside text ----- */

    function findKnown(low, out) {
      var n = low.length, i = 0;
      while (i <= n - 3) {
        var c0 = low.charCodeAt(i);
        if (pair[((c0 & 255) << 8) | (low.charCodeAt(i + 1) & 255)] &&
            (!isWord(c0) || startsWord(low, i, isWord))) {
          var lens = index.get(low.substring(i, i + 3));
          if (lens) {
            var hit = null;
            for (var j = 0; j < lens.length; j++) {
              var end = i + lens[j];
              if (end > n) continue;
              if (end < n && isWord(low.charCodeAt(end - 1)) && isWord(low.charCodeAt(end))) continue;
              var e = known.get(low.substring(i, end));
              if (e) { hit = e; break; }
            }
            if (hit) {
              out.push({ start: i, end: i + hit.key.length, t: 'entry', e: hit });
              i += hit.key.length;
              continue;
            }
          }
        }
        i++;
      }
    }

    function findIPv4(s, out) {
      RE_IPV4_G.lastIndex = 0;
      var m;
      while ((m = RE_IPV4_G.exec(s))) {
        var t = m[0], a = m.index, b = a + t.length;
        var prev = a > 0 ? s.charCodeAt(a - 1) : 0, next = b < s.length ? s.charCodeAt(b) : 0;
        if (prev && isWord(prev)) continue;
        if (next && isWord(next)) continue;
        if (prev === 46 && a > 1 && isDigit(s.charCodeAt(a - 2))) continue;
        if (next === 46 && b + 1 < s.length && isDigit(s.charCodeAt(b + 1))) continue;
        if (prev === 47 && a > 1 && isAlpha(s.charCodeAt(a - 2))) continue;   /* Chrome/120.0.0.0 */
        if (!isIPv4(t) || isNeutralIp(t) || isKept(t)) continue;
        out.push({ start: a, end: b, t: 'atom', v: t, k: 'ip' });
      }
    }

    function groupBefore(s, sepPos) {
      if (sepPos < 2) return false;
      if (!isHex(s.charCodeAt(sepPos - 1)) || !isHex(s.charCodeAt(sepPos - 2))) return false;
      return sepPos === 2 || !isWord(s.charCodeAt(sepPos - 3));
    }
    function groupAfter(s, sepPos) {
      if (sepPos + 2 >= s.length) return false;
      if (!isHex(s.charCodeAt(sepPos + 1)) || !isHex(s.charCodeAt(sepPos + 2))) return false;
      return sepPos + 3 >= s.length || !isWord(s.charCodeAt(sepPos + 3));
    }
    function findMac(s, out) {
      if (s.length < 17) return;
      RE_MAC_G.lastIndex = 0;
      var m;
      while ((m = RE_MAC_G.exec(s))) {
        var t = m[0], a = m.index, b = a + 17, sep = t.charAt(2), ok = true;
        for (var i = 5; i < 17; i += 3) if (t.charAt(i) !== sep) { ok = false; break; }
        if (ok && a > 0) {
          var p = s.charCodeAt(a - 1);
          if (isWord(p) || ((p === 58 || p === 45) && groupBefore(s, a - 1))) ok = false;
        }
        if (ok && b < s.length) {
          var n = s.charCodeAt(b);
          if (isWord(n) || ((n === 58 || n === 45) && groupAfter(s, b))) ok = false;
        }
        if (!ok) { RE_MAC_G.lastIndex = a + 1; continue; }
        if (isNeutralMac(t) || isKept(t)) continue;
        out.push({ start: a, end: b, t: 'atom', v: t, k: 'mac' });
      }
    }

    function findIPv6(s, out) {
      RE_V6_RUN.lastIndex = 0;
      var m;
      while ((m = RE_V6_RUN.exec(s))) {
        var t = m[0], a = m.index, b = a + t.length;
        if (t.indexOf(':') === t.lastIndexOf(':')) continue;
        while (b > a && s.charCodeAt(b - 1) === 46) b--;
        if (b - a >= 2 && s.charCodeAt(b - 1) === 58 && s.charCodeAt(b - 2) !== 58) b--;
        if (s.charCodeAt(a) === 58 && s.charCodeAt(a + 1) !== 58) a++;
        if (a > 0 && s.charCodeAt(a) !== 58 && isWord(s.charCodeAt(a - 1))) {
          var c = s.indexOf(':', a);
          if (c === -1 || c >= b) continue;
          a = c + 1;
        }
        if (b < s.length && isWord(s.charCodeAt(b))) continue;
        var cand = s.slice(a, b);
        if (!/\d/.test(cand) || !isIPv6(cand) || isNeutralIp(cand) || isKept(cand)) continue;
        out.push({ start: a, end: b, t: 'atom', v: cand, k: 'ip' });
      }
    }

    function isLocalCode(c) { return isDigit(c) || isAlpha(c) || c === 46 || c === 95 || c === 37 || c === 43 || c === 45; }
    function isDomainCode(c) { return isDigit(c) || isAlpha(c) || c === 45 || c === 46; }
    function findEmails(s, out) {
      var at = s.indexOf('@');
      while (at !== -1) {
        var a = at, minA = Math.max(0, at - 64);
        while (a > minA && isLocalCode(s.charCodeAt(a - 1))) a--;
        while (a < at && s.charCodeAt(a) === 46) a++;
        var b = at + 1, maxB = Math.min(s.length, at + 254);
        while (b < maxB && isDomainCode(s.charCodeAt(b))) b++;
        while (b > at + 1 && (s.charCodeAt(b - 1) === 46 || s.charCodeAt(b - 1) === 45)) b--;
        var whole = s.slice(a, b), mm = RE_EMAIL_FULL.exec(whole);
        if (mm && whole.indexOf('..') === -1) {
          out.push({ start: a, end: b, t: 'email', a: mm[1], b: mm[2] });
          at = s.indexOf('@', b);
        } else {
          at = s.indexOf('@', at + 1);
        }
      }
    }

    /* "Account Name:  jdoe" in rendered Windows event messages. */
    function findLabels(s, out) {
      if (!RE_LABEL_HINT.test(s)) return;
      RE_LABEL.lastIndex = 0;
      var m;
      while ((m = RE_LABEL.exec(s))) {
        var v = m[3], vs = m.index + m[0].length - v.length;
        var cut = v.search(RE_LABEL_CUT);
        if (cut !== -1) v = v.slice(0, cut);
        v = v.replace(/\s+$/, '');
        RE_LABEL.lastIndex = vs + v.length;
        if (!v || v === '-' || v.indexOf('=') !== -1 || /^[<%]/.test(v) || isKept(v)) continue;
        var label = m[2].toLowerCase();
        var k = /domain|realm/.test(label) ? 'domain' : /workstation|computer|client name|server name/.test(label) ? 'host' : 'user';
        out.push({ start: vs, end: vs + v.length, t: 'swap', v: v, k: k });
      }
    }

    /* <Data Name="TargetUserName">jdoe</Data> and <Computer>WS01</Computer> in Windows event XML. */
    function findXml(s, out) {
      if (s.indexOf('<Data') === -1 && s.indexOf('<Computer>') === -1) return;
      var m;
      RE_XMLDATA.lastIndex = 0;
      while ((m = RE_XMLDATA.exec(s))) {
        var v = m[3];
        if (!v || v === '-') continue;
        var r = keyRule(m[2]);
        if (!r) continue;
        var vs = m.index + m[0].length - 7 - v.length;
        out.push(r.action === 'remove' ? { start: vs, end: vs + v.length, t: 'remove', v: v }
          : { start: vs, end: vs + v.length, t: 'swap', v: v, k: r.kind });
      }
      RE_XMLCOMP.lastIndex = 0;
      while ((m = RE_XMLCOMP.exec(s))) {
        var cs = m.index + 10;
        out.push({ start: cs, end: cs + m[1].length, t: 'swap', v: m[1], k: 'host' });
      }
    }

    /* suser=jdoe dhost=ws01 user=... in CEF, syslog and URLs. */
    function findKv(s, out) {
      RE_KV.lastIndex = 0;
      var m;
      while ((m = RE_KV.exec(s))) {
        var r = keyRule(m[2]);
        if (!r) continue;
        var v = m[3], vs = m.index + m[0].length - v.length;
        if (v.charCodeAt(0) === 34 || v.charCodeAt(0) === 39) { v = v.slice(1, -1); vs++; }
        if (!v || v === '-') continue;
        out.push(r.action === 'remove' ? { start: vs, end: vs + v.length, t: 'remove', v: v }
          : { start: vs, end: vs + v.length, t: 'swap', v: v, k: r.kind });
      }
    }

    /* CN=Rina Velnik,OU=Finance,DC=corp,DC=local */
    function findDn(s, out) {
      if (!/\bDC=/i.test(s)) return;
      var m;
      RE_DC.lastIndex = 0;
      while ((m = RE_DC.exec(s))) {
        var whole = m[0].replace(/\s+$/, '');
        var dom = whole.split(/[ ]*,[ ]*/).map(function (p) { return p.slice(3).trim(); }).filter(Boolean).join('.');
        if (dom) out.push({ start: m.index + 3, end: m.index + whole.length, t: 'atom', v: dom, k: 'domain' });
      }
      RE_CNOU.lastIndex = 0;
      while ((m = RE_CNOU.exec(s))) {
        var raw = m[2].replace(/\s+$/, ''), val = raw.replace(/\\,/g, ',').trim();
        if (!val || DN_KEEP.has(lower(val)) || isKept(val)) continue;
        var ou = m[1].toUpperCase() === 'OU';
        if (ou && keepOU) continue;
        var st = m.index + 3;
        out.push(ou ? { start: st, end: st + raw.length, t: 'atom', v: val, k: 'ou' }
          : { start: st, end: st + raw.length, t: 'swap', v: val, k: 'user' });
      }
    }

    /* CORP\jdoe */
    function findDomUser(s, out) {
      RE_DOMUSER.lastIndex = 0;
      var m;
      while ((m = RE_DOMUSER.exec(s))) {
        var usr = m[4], end = m.index + m[0].length;
        while (usr.length > 2 && usr.charCodeAt(usr.length - 1) === 46) { usr = usr.slice(0, -1); end--; }
        var nx = end < s.length ? s.charCodeAt(end) : 0;
        if (nx === 92 || nx === 47) continue;                    /* a folder path, not an account */
        if (DOMUSER_SKIP.has(m[2]) || isKept(m[2])) continue;
        out.push({ start: m.index + m[1].length, end: end, t: 'domuser', a: m[2], sep: m[3], b: usr });
      }
    }

    /* \\fs01\share */
    function findUnc(s, out) {
      RE_UNC.lastIndex = 0;
      var m;
      while ((m = RE_UNC.exec(s))) {
        var h = m[2].replace(/\.+$/, ''), st = m.index + m[1].length + 2;
        if (h) out.push({ start: st, end: st + h.length, t: 'swap', v: h, k: 'host' });
      }
    }

    /* C:\Users\jdoe\...  /home/jdoe/... */
    function findProfiles(s, out) {
      if (s.indexOf('\\') !== -1) scan(RE_WINPROF);
      if (s.indexOf('/home/') !== -1 || s.indexOf('/Users/') !== -1) scan(RE_NIXPROF);
      function scan(re) {
        re.lastIndex = 0;
        var m;
        while ((m = re.exec(s))) {
          var name = m[2], st = m.index + m[1].length;
          if (PROFILE_SKIP.has(lower(name)) || isKept(name) || RE_STANDIN.test(name)) continue;
          var sp = /^(.*[a-z].*)\.([A-Z][A-Z0-9-]{1,14}|\d{3})$/.exec(name);
          out.push(sp ? { start: st, end: st + name.length, t: 'profile', a: sp[1], b: sp[2] }
            : { start: st, end: st + name.length, t: 'user', v: name });
        }
      }
    }

    /* S-1-5-21-<domain>-<RID>: the domain part is hidden, the RID stays (500 = Administrator). */
    function findSid(s, out) {
      if (s.indexOf('-1-5-21-') === -1) return;
      RE_SID_G.lastIndex = 0;
      var m;
      while ((m = RE_SID_G.exec(s))) {
        var a = m.index, b = a + m[0].length;
        if (a > 0 && (isWord(s.charCodeAt(a - 1)) || s.charCodeAt(a - 1) === 45)) continue;
        if (b < s.length && isWord(s.charCodeAt(b))) continue;
        var mm = RE_SID_FULL.exec(m[0]);
        out.push({ start: a, end: b, t: 'sid', a: mm[1], b: mm[2] || '' });
      }
    }

    /* Rapid7 resource names hold the customer's organisation ID. */
    function findRrn(s, out) {
      RE_RRN.lastIndex = 0;
      var m;
      while ((m = RE_RRN.exec(s))) out.push({ start: m.index, end: m.index + m[0].length, t: 'atom', v: m[0], k: 'id' });
    }

    function findOrg(s, out) {
      orgRe.lastIndex = 0;
      var m;
      while ((m = orgRe.exec(s))) {
        var st = m.index + m[1].length, end = st + m[2].length + m[3].length;
        if (end + 1 < s.length && s.charCodeAt(end) === 46 && isWord(s.charCodeAt(end + 1))) {
          out.push({ start: end - m[3].length, end: end, t: 'orgdom', a: '', b: m[3] });   /* login.company.example.evil.com */
        } else {
          out.push({ start: st, end: end, t: 'orgdom', a: m[2], b: m[3] });
        }
        if (m[0].length === 0) orgRe.lastIndex++;
      }
    }

    function renderMatch(m, s) {
      switch (m.t) {
        case 'entry': return renderEntry(m.e, s.slice(m.start, m.end));
        case 'atom': return atom(m.v, m.k, true);
        case 'swap': return swapString(m.v, m.k, true);
        case 'user': return userAtom(m.v, true);
        case 'email': return emailAtom(m.a, m.b, true);
        case 'domuser': return atom(m.a, 'domain', true) + m.sep + userAtom(m.b, true);
        case 'sid': return sidAtom(m.a, m.b, true);
        case 'remove': return removedText(m.v);
        case 'profile': return userAtom(m.a, true) + '.' + (/^\d+$/.test(m.b) ? m.b : atom(m.b, 'domain', true));
        case 'orgdom': return m.a ? swapString(m.a + m.b, 'host', true) : atom(m.b, 'domain', true);
      }
      return s.slice(m.start, m.end);
    }

    function cleanText(s) {
      if (s.length < 3) return s;
      var matches = [];
      if (index && phase !== COLLECT) findKnown(lower(s), matches);
      if (pat.windows) {
        if (s.indexOf(':') !== -1) findLabels(s, matches);
        if (s.indexOf('<') !== -1) findXml(s, matches);
        if (s.indexOf('=') !== -1) { findKv(s, matches); findDn(s, matches); }
        if (s.indexOf('\\') !== -1) { findDomUser(s, matches); findUnc(s, matches); }
        findProfiles(s, matches);
        findSid(s, matches);
        if (s.indexOf('rrn:') !== -1) findRrn(s, matches);
      }
      if (orgRe) findOrg(s, matches);
      if (pat.ipv4 && s.indexOf('.') !== -1) findIPv4(s, matches);
      if (pat.mac) findMac(s, matches);
      if (pat.ipv6 && s.indexOf(':') !== -1) findIPv6(s, matches);
      if (pat.email && s.indexOf('@') !== -1) findEmails(s, matches);
      if (!matches.length) return s;
      if (matches.length > 1) matches.sort(byPos);
      var out = '', pos = 0, i, m;
      if (phase === COLLECT) {
        for (i = 0; i < matches.length; i++) { m = matches[i]; if (m.start < pos) continue; renderMatch(m, s); pos = m.end; }
        return s;
      }
      for (i = 0; i < matches.length; i++) {
        m = matches[i];
        if (m.start < pos) continue;
        out += s.slice(pos, m.start) + renderMatch(m, s);
        pos = m.end;
      }
      return out + s.slice(pos);
    }

    /* Text is cut into pieces: plain strings still get cleaned, {lit} pieces are already final. */
    function splitSegs(segs, re, fn) {
      var out = null;
      for (var i = 0; i < segs.length; i++) {
        var seg = segs[i];
        if (typeof seg !== 'string' || seg.length < 4) { if (out) out.push(seg); continue; }
        re.lastIndex = 0;
        var m, pos = 0, local = null;
        while ((m = re.exec(seg))) {
          if (m[0].length === 0) { re.lastIndex++; continue; }
          var r = fn(m, seg);
          if (!r || r.start < pos) continue;
          if (!local) local = [];
          if (r.start > pos) local.push(seg.slice(pos, r.start));
          for (var j = 0; j < r.parts.length; j++) local.push(r.parts[j]);
          pos = r.end;
        }
        if (local) {
          if (pos < seg.length) local.push(seg.slice(pos));
          if (!out) out = segs.slice(0, i);
          for (var k = 0; k < local.length; k++) out.push(local[k]);
        } else if (out) {
          out.push(seg);
        }
      }
      return out || segs;
    }
    function secretFn(m) {
      var secret = m[m.length - 1];
      if (!secret || secret === REMOVED_TEXT) return null;
      var st = m.index + m[0].length - secret.length, q = secret.charCodeAt(0);
      if ((q === 34 || q === 39) && secret.length >= 2 && secret.charCodeAt(secret.length - 1) === q) {
        secret = secret.slice(1, -1); st++;                     /* keep the quotes: "[REMOVED]" */
        if (!secret) return null;
      }
      return { start: st, end: st + secret.length, parts: [{ lit: removedText(secret) }] };
    }
    function decodeFn(m, seg) {
      var text = decodeUtf16(m[5]);
      if (text === null) return null;
      var st = m.index + m[1].length + m[2].length + m[3].length, end = m.index + m[0].length, parts;
      if (phase === APPLY) stats.decoded++;
      if (phase === COLLECT) parts = [text];
      else if (phase === MARK_BEFORE) parts = [{ lit: mark('s', seg.slice(st, end)) }];
      else if (phase === MARK_AFTER) parts = [{ lit: mark('s', '[decoded: ') }, text, { lit: mark('s', ']') }];
      else parts = [{ lit: '[decoded: ' }, text, { lit: ']' }];
      return { start: st, end: end, parts: parts };
    }

    function cleanString(s) {
      if (s.length < 3) return s;
      var segs = null;
      if (pat.decode && s.length >= 24 && /[-\/][eE]/.test(s)) segs = splitSegs([s], RE_ENC, decodeFn);
      if (pat.secrets && RE_SECRET_HINT.test(s)) {
        segs = segs || [s];
        for (var i = 0; i < SECRET_RES.length; i++) segs = splitSegs(segs, SECRET_RES[i], secretFn);
      }
      if (!segs || (segs.length === 1 && typeof segs[0] === 'string')) return cleanText(segs ? segs[0] : s);
      var out = '';
      for (var j = 0; j < segs.length; j++) out += typeof segs[j] === 'string' ? cleanText(segs[j]) : segs[j].lit;
      return phase === COLLECT ? s : out;
    }

    function checkKept(s, path) {
      if (!index || s.length < 3) return;
      var matches = [];
      findKnown(lower(s), matches);
      if (!matches.length) return;
      var l = leftovers.get(path);
      if (!l) { l = { path: path, count: 0, examples: [] }; leftovers.set(path, l); }
      l.count += matches.length;
      for (var i = 0; i < matches.length && l.examples.length < 3; i++) {
        var o = matches[i].e.original;
        if (l.examples.indexOf(o) === -1) l.examples.push(o);
      }
    }

    /* ----- walking the records ----- */

    function removeLeaf(node) {
      if (phase === COLLECT) return node;
      if (phase === APPLY) { stats.removed++; return markRemoved ? REMOVED_TEXT : REMOVED; }
      if (phase === QUIET) return REMOVED;
      if (phase === MARK_AFTER) return markRemoved ? mark('s', REMOVED_TEXT) : REMOVED;
      return typeof node === 'string' ? mark('r', node) : mark('R', JSON.stringify(node));
    }

    /* JSON written inside a text field (Rapid7 "message"): handled field by field, then written back as text. */
    function nested(inner, path, orig) {
      nest++;
      var r;
      try { r = phase === COLLECT ? collectWalk(inner, path, null) : walk(inner, path, null); } finally { nest--; }
      if (phase === COLLECT) return orig;
      if (r === REMOVED) r = Array.isArray(inner) ? [] : {};
      if (phase === MARK_BEFORE || phase === MARK_AFTER) return r;
      return JSON.stringify(r);
    }

    function leaf(node, path, hint) {
      var rule = rules.get(path), t = typeof node;
      var action = rule ? rule.action : (t === 'string' ? 'clean' : 'keep');
      if (action === 'remove') return removeLeaf(node);
      if (t === 'string' && (action === 'swap' || action === 'clean') && nest < 3 && looksJson(node)) {
        var inner = parseJsonValue(node);
        if (inner) return nested(inner, path + '{}', node);
      }
      if (action === 'swap') {
        if (t === 'string') return swapString(node, rule.kind || 'other', false);
        if (t === 'number') {
          var r = swapString(String(node), rule.kind || 'other', false);
          return phase === COLLECT ? node : r;
        }
        return node;
      }
      if (action === 'clean') {
        if (t !== 'string') return node;
        return hint ? swapString(node, hint, false) : cleanString(node);
      }
      if (phase === APPLY && t === 'string') checkKept(node, path);
      return node;
    }

    /* {"var": "USERNAME", "val": "jdoe"} environment variables of a process. */
    function envKind(node) {
      var v = node['var'];
      if (typeof v !== 'string' || !(hasOwn.call(node, 'val') || hasOwn.call(node, 'parent_val'))) return null;
      v = v.toLowerCase();
      return hasOwn.call(ENV_KIND, v) ? ENV_KIND[v] : null;
    }

    function noteUserIps(node) {
      var ingress = false;
      for (var i = 0; i < INGRESS_MARK.length; i++) if (hasOwn.call(node, INGRESS_MARK[i])) ingress = true;
      if (!ingress && hasOwn.call(node, 'event_type') && typeof node.event_type === 'string' && /^(ingress|vpn)/i.test(node.event_type)) ingress = true;
      if (!ingress) return;
      for (var j = 0; j < USER_IP_KEYS.length; j++) {
        var k = USER_IP_KEYS[j];
        if (hasOwn.call(node, k) && typeof node[k] === 'string') {
          var v = node[k].trim();
          if (isIPv4(v) || isIPv6(v)) userIps.add(lower(v));
        }
      }
    }

    function walk(node, path, hint) {
      if (node === null || typeof node !== 'object') return leaf(node, path, hint);
      if (Array.isArray(node)) {
        var p = path + '[]', arr = [];
        for (var i = 0; i < node.length; i++) {
          var r = walk(node[i], p, null);
          if (r !== REMOVED) arr.push(r);
        }
        return arr;
      }
      var out = Object.create(null), kept = 0, removedAny = false, env = envKind(node);
      for (var k in node) {
        if (!hasOwn.call(node, k)) continue;
        var v = walk(node[k], path ? path + '.' + k : k, env && (k === 'val' || k === 'parent_val') ? env : null);
        if (v === REMOVED) removedAny = true; else { out[k] = v; kept++; }
      }
      return removedAny && kept === 0 ? REMOVED : out;
    }

    function collectWalk(node, path, hint) {
      if (node === null || typeof node !== 'object') { leaf(node, path, hint); return; }
      if (Array.isArray(node)) {
        var p = path + '[]';
        for (var i = 0; i < node.length; i++) collectWalk(node[i], p, null);
        return;
      }
      if (keepPublic) noteUserIps(node);
      var env = envKind(node);
      for (var k in node) {
        if (hasOwn.call(node, k)) collectWalk(node[k], path ? path + '.' + k : k, env && (k === 'val' || k === 'parent_val') ? env : null);
      }
    }

    /* ----- reports ----- */

    function mappings() {
      var out = [];
      map.forEach(function (e) {
        if (e.fake === null || keepSet.has(e.key) || (e.keep && !e.loaded)) return;
        if (!e.count && !e.loaded && !e.ctx && e.src !== 'word') return;
        out.push({ type: e.kind, original: e.original, replacement: e.fake, count: e.keep ? 0 : e.count, loaded: e.loaded });
      });
      groups.forEach(function (g) {
        if (g.fake === null || (!g.count && !g.loaded && !g.ctx)) return;
        out.push({ type: 'ipgroup', original: g.original, replacement: g.fake, count: g.count, loaded: g.loaded });
      });
      return out;
    }

    function usedEntry(k) {
      var e = map.get(lower(k)) || map.get(macKey(k));
      return e && e.count > 0 && (e.fake !== null || e.keep) ? e : null;
    }

    function subnetToken(net, len) {
      var mask = maskOf(len), base = (ipToInt(net) & mask) >>> 0, members = [];
      map.forEach(function (e) {
        if (e.kind === 'ip' && e.count > 0 && isIPv4(e.original) && ((ipToInt(e.original) & mask) >>> 0) === base) members.push(e);
      });
      if (!members.length) return null;
      var hidden = members.filter(function (e) { return !e.keep; });
      if (!hidden.length) return intToIp(base) + '/' + len;
      if (ipStyle === 'part') {
        var o = intToIp(base).split('.');
        if (len >= 16) {
          var g = groups.get(ipClass(hidden[0].original) + ':' + o[0] + '.' + o[1]);
          if (g && g.fake) { g.ctx = true; return g.fake + '.' + o[2] + '.' + o[3] + '/' + len; }
        }
        var gs = [];
        hidden.forEach(function (e) { if (e.group && gs.indexOf(e.group.fake) === -1) { gs.push(e.group.fake); e.group.ctx = true; } });
        if (gs.length) return gs.map(function (x) { return x + '.*.*'; }).join(', ');
      }
      var fakes = hidden.map(function (e) { return e.fake; });
      return fakes.slice(0, 12).join(', ') + (fakes.length > 12 ? ' and ' + (fakes.length - 12) + ' more' : '');
    }

    function lookupContext(key) {
      var k = String(key).trim().replace(/^(ou|cn)=/i, '');
      var cidr = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(k);
      if (cidr) return isIPv4(cidr[1]) && +cidr[2] <= 32 ? subnetToken(cidr[1], +cidr[2]) : null;
      var e = usedEntry(k);
      if (!e && k.indexOf('\\') > 0) e = usedEntry(k.slice(k.lastIndexOf('\\') + 1));
      if (!e && k.indexOf('@') > 0) e = usedEntry(k.slice(0, k.indexOf('@')));
      if (!e && RE_FQDN.test(k) && !isIPv4(k)) e = usedEntry(k.slice(0, k.indexOf('.')));
      if (!e) return null;
      if (e.keep) return e.original;
      e.ctx = true;
      return e.fake;
    }

    function entities() {
      var lines = [], unmatched = [], saved = phase;
      phase = QUIET;
      try {
        contextItems.forEach(function (c) {
          var tok = lookupContext(c.key);
          if (!tok) { unmatched.push(c.key); return; }
          lines.push('- ' + tok + ': ' + cleanString(String(c.desc)));
        });
      } finally { phase = saved; }
      return { lines: lines, unmatched: unmatched };
    }

    function aiContext() {
      var ent = entities();
      var has = {}, tags = [], ip = {};
      map.forEach(function (e) {
        if (!(e.count > 0) || e.keep || !e.fake) return;
        has[e.kind] = true;
        if (e.kind === 'host' || e.kind === 'user') {
          var mm = /^(?:host|user)((?:-[a-z]+)*)-\d+$/.exec(e.fake);
          if (mm && mm[1]) mm[1].slice(1).split('-').forEach(function (t) { var k = e.kind + '-' + t; if (tags.indexOf(k) === -1) tags.push(k); });
        }
        if (e.kind === 'ip') {
          if (/^ip-(?:int|ext)-\d+\.\d+\.\d+$/.test(e.fake)) ip.part = true;
          else if (/^ip6-/.test(e.fake)) ip.v6 = true;
          else if (/^ip-(?:int|ext)-\d+$/.test(e.fake)) ip.label = true;
          else ip.valid = true;
        }
      });

      var L = [];
      L.push('How to read these logs');
      L.push('The logs below are pseudonymized: real names and addresses were replaced with stand-ins. A stand-in always means the same real value in every event, so you can follow one user, computer or address across events.');
      L.push('');
      L.push('Stand-ins:');
      if (has.user) L.push('- user-001: a user account.');
      if (has.host) L.push('- host-001: a computer.');
      if (has.domain) L.push('- domain-001: a domain name.');
      if (ip.part) L.push('- ip-int-01.5.17 and ip-ext-01.124.121: an internal and a public IPv4 address. Only the first two numbers are hidden: ip-int-01 always stands for the same first two numbers, and the last two numbers are real. So ip-int-01.5.17 and ip-int-01.5.80 are in the same /24 subnet.');
      if (ip.label) L.push('- ip-int-001 and ip-ext-001: an internal and a public IP address.');
      if (ip.v6) L.push('- ip6-int-001 and ip6-ext-001: an internal and a public IPv6 address.');
      if (ip.valid) L.push('- Addresses starting with 10. or fd00:: are made up and replace internal addresses. Addresses starting with 198.18., 198.19. or 2001:db8:: are made up and replace public addresses.');
      if (has.mac) L.push(ipStyle === 'valid' ? '- MAC addresses starting with 02:00:00 are made up.' : '- mac-001: a MAC address.');
      if (has.sid) L.push('- sid-001-1104: a Windows account SID. sid-001 hides the domain part. The last number (the RID) is real: 500 is the built-in Administrator and 512 is Domain Admins.');
      if (has.id) L.push('- id-001: an ID, for example of a device, an account or a cloud resource.');
      if (has.org) L.push('- org-001: the name of an organisation.');
      if (has.ou) L.push('- ou-001: an Active Directory organisational unit.');
      if (has.term) L.push('- term-001: another hidden word.');
      if (has.other) L.push('- value-001: another hidden value.');
      if (stats.secrets || (markRemoved && stats.removed)) L.push('- [REMOVED]: a password, token or other value was removed.');
      if (stats.decoded) L.push('- [decoded: ...]: a PowerShell -EncodedCommand, decoded so you can read it.');

      if (tags.length) {
        L.push('');
        L.push('Role tags in the stand-ins (taken from the real names):');
        tags.sort().forEach(function (t) {
          if (!hasOwn.call(TAG_LEGEND, t)) return;
          var env = t === 'host-prod' || t === 'host-test';
          L.push('- ' + (env ? '...-' + t.slice(5) + '-...' : t + '-...') + ': ' + TAG_LEGEND[t]);
        });
      }

      var looks = [];
      lookalikes.forEach(function (x) { if (x.count) looks.push('"' + x.value + '" (like "' + x.target + '")'); });
      var anyPublic = false;
      map.forEach(function (e) { if (e.keep && e.count) anyPublic = true; });
      if (looks.length || anyPublic || keptExt.size) {
        L.push('');
        L.push('Left readable on purpose:');
        if (anyPublic) L.push('- Public IP addresses are real, except the home addresses of our own users in VPN and remote-access logins.');
        if (keptExt.size) L.push('- Domain names outside our organisation are real.');
        if (looks.length) L.push('- These account names are real because they imitate built-in accounts: ' + looks.join(', ') + '.');
      }

      if (ent.lines.length) {
        L.push('');
        L.push('What we know about some of them:');
        for (var i = 0; i < ent.lines.length; i++) L.push(ent.lines[i]);
      }
      L.push('');
      L.push('When you mention a user, computer or address in your answer, write its stand-in exactly as it appears in the logs.');
      return { text: L.join('\n') + '\n', entities: ent.lines.length, unmatched: ent.unmatched };
    }

    return {
      collect: function (doc) { phase = COLLECT; collectWalk(doc, '', null); },
      finalize: function () {
        if (keepPublic) {
          map.forEach(function (e) {
            if (e.kind === 'ip' && (isIPv4(e.original) || isIPv6(e.original)) && ipClass(e.original) === 'ext' && !userIps.has(e.key)) e.keep = true;
          });
        }
        map.forEach(function (e) { if (!e.keep && e.fake === null) e.fake = generate(e); });
        index = new Map(); known = new Map(); pair = new Uint8Array(65536);
        var sets = new Map();
        map.forEach(function (e) {
          var k = e.key;
          if (e.keep || k.length < 3 || /^\d+$/.test(k) || keepSet.has(k)) return;
          if (!e.src && TEXT_SKIP.has(k)) return;
          known.set(k, e);
          var b = k.substring(0, 3), set = sets.get(b);
          if (!set) { set = new Set(); sets.set(b, set); }
          set.add(k.length);
          pair[((k.charCodeAt(0) & 255) << 8) | (k.charCodeAt(1) & 255)] = 1;
        });
        sets.forEach(function (set, b) { index.set(b, Array.from(set).sort(function (x, y) { return y - x; })); });
        phase = APPLY;
      },
      apply: function (doc) {
        phase = APPLY;
        var r = walk(doc, '', null);
        return r === REMOVED ? {} : r;
      },
      preview: function (doc, basePath) {
        phase = MARK_BEFORE;
        var b = walk(doc, basePath || '', null);
        phase = MARK_AFTER;
        var a = walk(doc, basePath || '', null);
        phase = APPLY;
        return { before: b === REMOVED ? {} : b, after: a === REMOVED ? {} : a };
      },
      aiContext: aiContext,
      mappings: mappings,
      stats: stats,
      leftovers: leftovers,
      lookalikes: function () {
        var out = [];
        lookalikes.forEach(function (x) { if (x.count) out.push(x); });
        return out;
      },
      keptExternal: function () {
        var out = [];
        keptExt.forEach(function (x) { out.push(x); });
        return out.sort(function (a, b) { return b.count - a.count; });
      },
      keptPublic: function () {
        var n = 0, uses = 0;
        map.forEach(function (e) { if (e.keep && e.count) { n++; uses += e.count; } });
        var swappedUsers = 0;
        userIps.forEach(function (k) { var e = map.get(k); if (e && e.count) swappedUsers++; });
        return { distinct: n, uses: uses, userIps: swappedUsers };
      }
    };
  }

  /* ---------- putting real names back ---------- */

  var RE_TOKEN_G = /(^|[^A-Za-z0-9_])((?:user|host|domain|ip6?|mac|id|org|ou|sid|term|value)(?:-[a-z]+)*-\d{2,}(?:\.\d{1,3}){0,2})(?![A-Za-z0-9_])/gi;

  function reverse(text, list) {
    var known = new Map(), index = new Map(), pair = new Uint8Array(65536);
    (list || []).forEach(function (m) {
      if (!m || typeof m.original !== 'string' || typeof m.replacement !== 'string' || !m.original) return;
      var k = lower(m.replacement);
      if (k.length < 3 || known.has(k)) return;
      known.set(k, m);
      var b = k.substring(0, 3), arr = index.get(b);
      if (!arr) index.set(b, arr = []);
      if (arr.indexOf(k.length) === -1) arr.push(k.length);
      pair[((k.charCodeAt(0) & 255) << 8) | (k.charCodeAt(1) & 255)] = 1;
    });
    index.forEach(function (arr) { arr.sort(function (x, y) { return y - x; }); });

    var low = lower(text), n = low.length, segs = [], pos = 0, i = 0, restored = 0, distinct = new Set();
    while (i <= n - 3) {
      if (pair[((low.charCodeAt(i) & 255) << 8) | (low.charCodeAt(i + 1) & 255)] && startsWord(low, i, isTokChar)) {
        var lens = index.get(low.substring(i, i + 3)), hit = null, hitEnd = 0;
        if (lens) {
          for (var j = 0; j < lens.length; j++) {
            var end = i + lens[j];
            if (end > n || (end < n && isTokChar(low.charCodeAt(end)))) continue;
            var m = known.get(low.substring(i, end));
            if (m) { hit = m; hitEnd = end; break; }
          }
        }
        if (hit) {
          if (i > pos) segs.push({ t: text.slice(pos, i) });
          segs.push({ t: hit.original, was: text.slice(i, hitEnd) });
          restored++;
          distinct.add(hit.original);
          pos = i = hitEnd;
          continue;
        }
      }
      i++;
    }
    if (pos < text.length) segs.push({ t: text.slice(pos) });

    var unknown = [];
    segs.forEach(function (s) {
      if (s.was) return;
      RE_TOKEN_G.lastIndex = 0;
      var mm;
      while ((mm = RE_TOKEN_G.exec(s.t)) && unknown.length < 20) {
        if (unknown.indexOf(mm[2]) === -1) unknown.push(mm[2]);
      }
    });
    return {
      text: segs.map(function (s) { return s.t; }).join(''),
      segments: segs, restored: restored, distinct: distinct.size, unknown: unknown
    };
  }

  /* "dc01 = Primary domain controller" lines; # starts a comment. */
  function parseContext(text) {
    var out = [];
    String(text || '').split(/\r?\n/).forEach(function (line) {
      line = line.trim();
      if (!line || line.charAt(0) === '#') return;
      var i = line.indexOf(' = '), k, d;
      if (i !== -1) { k = line.slice(0, i); d = line.slice(i + 3); }
      else { i = line.indexOf('='); if (i <= 0) return; k = line.slice(0, i); d = line.slice(i + 1); }
      k = k.trim(); d = d.trim();
      if (k && d) out.push({ key: k, desc: d });
    });
    return out;
  }

  /* ---------- output helpers ---------- */

  function escapeHtml(s) { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }

  /* Pretty JSON as safe HTML, with swapped values in <mark> and removed ones in <del>. */
  function markedHtml(doc) {
    var txt = escapeHtml(JSON.stringify(doc, null, 2));
    txt = txt.replace(/"\uE000R([^\uE001]*)\uE001"/g, function (_, x) { return '<del>' + x + '</del>'; });
    txt = txt.replace(/\uE000([sRr])([^\uE001]*)\uE001/g, function (_, c, x) {
      return c === 's' ? '<mark>' + x + '</mark>' : '<del>' + x + '</del>';
    });
    return txt.replace(/[\uE000\uE001]/g, '');
  }

  function csvCell(v) {
    var s = String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;      /* stop spreadsheets from running log text as a formula */
    if (/[",\r\n]/.test(s)) s = '"' + s.replace(/"/g, '""') + '"';
    return s;
  }
  function toCsv(mappings) {
    var lines = ['type,original,stand_in,times_used'];
    for (var i = 0; i < mappings.length; i++) {
      var m = mappings[i];
      lines.push([csvCell(m.type), csvCell(m.original), csvCell(m.replacement), m.count || 0].join(','));
    }
    return '\uFEFF' + lines.join('\r\n') + '\r\n';
  }

  return {
    KINDS: KINDS, TYPE_LABEL: TYPE_LABEL, TYPE_ORDER: TYPE_ORDER, DEFAULT_KEEP: DEFAULT_KEEP,
    parseInput: parseInput, serializeDoc: serializeDoc, findRecords: findRecords,
    discover: discover, suggest: suggest, keyRule: keyRule,
    createEngine: createEngine, reverse: reverse, parseContext: parseContext,
    markedHtml: markedHtml, escapeHtml: escapeHtml, toCsv: toCsv,
    isIPv4: isIPv4, isIPv6: isIPv6, decodeUtf16: decodeUtf16
  };
})();

if (typeof module !== 'undefined' && module.exports) module.exports = Core;
