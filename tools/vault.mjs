#!/usr/bin/env node
// Encrypts the private part of a page so the public site only serves ciphertext.
//
//   node tools/vault.mjs lock   <source.html> <out.html>   (asks for the password)
//   node tools/vault.mjs unlock <page.html>   <source.html>
//
// A source page marks its private parts like this:
//   <!--vault:html--> ...private markup... <!--/vault:html-->
//   <script data-vault> ...private JavaScript... </script>
// and has a gate with #gate, #pw-input, #gate-error and #app, wired to checkPw().
// Lock removes both parts, encrypts them (PBKDF2-SHA256 + AES-256-GCM, the same
// scheme as winter-break.html) and puts a loader in place of the private script.
// Unlock restores the source. Keep source files OUT of this public repo.
//
// The password is read from the VAULT_PASSWORD environment variable, or asked for.
// It is lowercased and trimmed, as the gate does.

import { readFileSync, writeFileSync } from 'node:fs';
import { webcrypto as crypto } from 'node:crypto';
import { createInterface } from 'node:readline';

const ITER = 310000;
const b64 = (u8) => Buffer.from(u8).toString('base64');
const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));

async function deriveKey(pw, salt) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function askPassword() {
  if (process.env.VAULT_PASSWORD) return process.env.VAULT_PASSWORD;
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  const pw = await new Promise((r) => rl.question('Password: ', r));
  rl.close();
  return pw;
}

const HTML_RE = /<!--vault:html-->([\s\S]*?)<!--\/vault:html-->/;
const JS_RE = /<script data-vault>([\s\S]*?)<\/script>/;
const LOADER_RE = /<script data-vault-loader>[\s\S]*?<\/script>/;
const VAULT_RE = /const VAULT = (\{.*?\});/;

const loader = (vault) => `<script data-vault-loader>
const VAULT = ${JSON.stringify(vault)};
async function checkPw() {
  const input = document.getElementById('pw-input');
  const err = document.getElementById('gate-error');
  const pw = input.value.toLowerCase().trim();
  if (!pw) return;
  const u = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  let p;
  try {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: u(VAULT.salt), iterations: VAULT.iter, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    p = JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: u(VAULT.iv) }, key, u(VAULT.ct))));
  } catch (e) {
    err.style.display = 'block';
    input.value = '';
    input.focus();
    return;
  }
  const app = document.getElementById('app');
  app.innerHTML = p.html;
  const s = document.createElement('script');
  s.textContent = p.js;
  document.body.appendChild(s);
  document.getElementById('gate').style.display = 'none';
  app.style.display = 'block';
  if (typeof init === 'function') init();
}
</script>`;

async function lock(src, out) {
  const page = readFileSync(src, 'utf8');
  const html = page.match(HTML_RE), js = page.match(JS_RE);
  if (!html || !js) throw new Error('Source needs <!--vault:html--> markers and a <script data-vault> block.');
  const pw = (await askPassword()).toLowerCase().trim();
  if (!pw) throw new Error('Empty password.');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(pw, salt);
  const plain = new TextEncoder().encode(JSON.stringify({ html: html[1], js: js[1] }));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain));
  const vault = { iter: ITER, salt: b64(salt), iv: b64(iv), ct: b64(ct) };
  const result = page
    .replace(HTML_RE, () => '<!--vault:html--><!--/vault:html-->')
    .replace(JS_RE, () => loader(vault));
  writeFileSync(out, result);
  console.error(`Locked ${src} -> ${out}`);
}

async function unlock(pagePath, out) {
  const page = readFileSync(pagePath, 'utf8');
  const m = page.match(VAULT_RE);
  if (!m) throw new Error('No VAULT found in page.');
  const vault = JSON.parse(m[1]);
  const pw = (await askPassword()).toLowerCase().trim();
  const key = await deriveKey(pw, unb64(vault.salt));
  let p;
  try {
    p = JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(vault.iv) }, key, unb64(vault.ct))));
  } catch {
    throw new Error('Wrong password.');
  }
  const result = page
    .replace(HTML_RE, () => `<!--vault:html-->${p.html}<!--/vault:html-->`)
    .replace(LOADER_RE, () => `<script data-vault>${p.js}</script>`);
  writeFileSync(out, result);
  console.error(`Unlocked ${pagePath} -> ${out}`);
}

const [cmd, a, b] = process.argv.slice(2);
const run = cmd === 'lock' ? lock : cmd === 'unlock' ? unlock : null;
if (!run || !a || !b) {
  console.error('Usage: node tools/vault.mjs lock <source.html> <out.html> | unlock <page.html> <source.html>');
  process.exit(1);
}
run(a, b).catch((e) => { console.error(e.message); process.exit(1); });
