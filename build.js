#!/usr/bin/env node
// Builds index.html, one self-contained page, from the files in src/,
// and writes its SHA-256 checksum to SHA256SUMS.txt.
// No dependencies: only Node.js itself.
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const root = __dirname;
const read = (name) => fs.readFileSync(path.join(root, 'src', name), 'utf8');
const version = require('./package.json').version;

let html = read('template.html');
const parts = {
  '/*__CSS__*/': read('style.css'),
  '/*__CORE__*/': read('core.js'),
  '/*__UI__*/': read('ui.js'),
};
for (const [placeholder, text] of Object.entries(parts)) {
  if (/<\/(script|style)/i.test(text)) throw new Error(placeholder + ': contains a closing tag that would break the page');
  if (html.split(placeholder).length !== 2) throw new Error(placeholder + ': must appear exactly once in template.html');
  html = html.replace(placeholder, () => text.trimEnd() + '\n');   // a function, so "$&" in the code stays as it is
}
html = html.replace(/__VERSION__/g, () => version);

fs.writeFileSync(path.join(root, 'index.html'), html);
const hash = crypto.createHash('sha256').update(html, 'utf8').digest('hex');
fs.writeFileSync(path.join(root, 'SHA256SUMS.txt'), hash + '  index.html\n');
console.log('Built index.html (' + Math.round(Buffer.byteLength(html) / 1024) + ' KB), version ' + version);
console.log('SHA-256 ' + hash);
