#!/usr/bin/env node
// An "attacker" page to try clickjacking in a real browser.
// Usage:  node tools/attacker-page.mjs <app URL> [<another URL> ...]  [--port 4000]
// Then open http://127.0.0.1:4000 in a browser and press F12, Console tab.
// A SAFE application: the frames stay empty and the Console says "frame-ancestors" or "X-Frame-Options" blocked them.
// A VULNERABLE application: its sign-in page shows up inside the red frame.

import http from 'node:http';

const args = process.argv.slice(2);
const i = args.indexOf('--port');
const port = i >= 0 ? Number(args[i + 1]) : 4000;
const targets = args.filter((a, k) => !a.startsWith('--') && args[k - 1] !== '--port');
if (!targets.length) {
  console.error('Usage: node tools/attacker-page.mjs <app URL> [...] [--port 4000]');
  process.exit(2);
}
const esc = (s) => s.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
const page = `<!doctype html><meta charset="utf-8"><title>Attacker page</title>
<style>body{font:14px sans-serif;margin:16px}iframe,object,embed{border:2px solid red;display:block;margin:6px 0 16px}</style>
<h3>An attacker page (port ${port}) is trying to embed the application</h3>
${targets
  .map(
    (t) => `<h4>${esc(t)}</h4>
<p>iframe:</p><iframe src="${esc(t)}" width="460" height="180"></iframe>
<p>object / embed:</p><object data="${esc(t)}" width="220" height="80"></object><embed src="${esc(t)}" width="220" height="80">`,
  )
  .join('\n')}
<p>Open the Console (F12) to see whether the browser reports that it blocked the framing.</p>`;

http
  .createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(page);
  })
  .listen(port, '127.0.0.1', () => console.log(`Attacker page: http://127.0.0.1:${port}  (Ctrl+C to stop)`));
