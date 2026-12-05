#!/usr/bin/env node
// Self-test of src/discover.mjs: the site scan used by the web UI's "Scan and suggest settings" button.
// Run: node test/self-test-discover.mjs
// Starts its own small HTML server on 127.0.0.1; sends nothing to any other host.

import http from 'node:http';
import { discoverSite, suggestConfig } from '../src/discover.mjs';

let failed = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${!ok && detail ? `\n     ${detail}` : ''}`);
  if (!ok) failed++;
};

// A small site with a login form, a form that posts a comment, a page reachable only through a link, and two
// URLs with a query parameter (one of them reachable only from a second page, to check that linked pages are
// followed, not only the home page).
const PAGES = {
  '/': `<html><body>
    <a href="/login">Sign in</a>
    <a href="/search?q=term">Search</a>
    <a href="/api/me">My account</a>
    <a href="/other">Other page</a>
    <form method="post" action="/comments">
      <input type="hidden" name="csrf" value="abc">
      <input type="text" name="text">
      <input type="submit" value="Post">
    </form>
  </body></html>`,
  '/login': `<html><body><form method="POST" action="/login">
    <input type="text" name="username">
    <input type="password" name="password">
  </form></body></html>`,
  '/search': `<html><body>Results</body></html>`,
  '/other': `<html><body><a href="/items?id=5">An item</a></body></html>`,
  '/items': `<html><body>An item</body></html>`,
};

const server = http.createServer((req, res) => {
  const path = req.url.split('?')[0];
  const page = PAGES[path];
  if (!page) {
    res.writeHead(404, { 'content-type': 'text/html' });
    return res.end('<html><body>not found</body></html>');
  }
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
  res.end(page);
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const port = server.address().port;
const baseUrl = `http://127.0.0.1:${port}`;

try {
  const discovery = await discoverSite(baseUrl);
  check('finds the home page and the linked pages', discovery.pages.includes('/') && discovery.pages.includes('/login') && discovery.pages.includes('/search'));
  check('follows a link found on a second page (not just the home page)', discovery.queryPages.some((p) => p.startsWith('/items?')));
  check('keeps query-string URLs separate from plain pages', discovery.queryPages.some((p) => p.startsWith('/search?')) && !discovery.pages.includes('/search?q=term'));
  check('finds the login form and the comment form', discovery.forms.length === 2);
  const login = discovery.forms.find((f) => f.fields.some((x) => x.type === 'password'));
  check('the login form has a username and a password field', login?.fields.some((f) => f.name === 'username') && login?.fields.some((f) => f.name === 'password' && f.type === 'password'));
  const comment = discovery.forms.find((f) => f !== login);
  check('the comment form keeps the hidden CSRF field and the text field', comment?.fields.some((f) => f.name === 'csrf' && f.type === 'hidden') && comment?.fields.some((f) => f.name === 'text'));
  check('no request reached another host', discovery.errors.length === 0, JSON.stringify(discovery.errors));

  const { config, notes } = suggestConfig(discovery, baseUrl);
  check('suggested config: has the base URL and a page list including a made-up 404 page', config.baseUrl === baseUrl && config.pages.includes('/') && config.pages.some((p) => p.includes('no-such-page')));
  check('suggested config: sign-in posts to /login with placeholders, not a real password', config.login?.url === '/login' && config.login.body.password === '${WSP_PASS}' && config.login.body.username === '${WSP_USER}');
  check(
    'suggested config: stored XSS targets the comment form and keeps the hidden CSRF field out of the guessed body',
    config.storedXss?.[0]?.url === '/comments' && config.storedXss[0].body.text === '{{PAYLOAD}}' && !('csrf' in config.storedXss[0].body),
  );
  check('suggested config: CSRF reuses the same form', config.csrf?.[0]?.url === '/comments');
  check('suggested config: reflected XSS and SQL injection use {{PAYLOAD}} in the query string, left unencoded', config.reflectedXss?.some((x) => x.url.includes('q={{PAYLOAD}}')) && config.sql?.some((x) => x.url.includes('{{PAYLOAD}}')));
  check('suggested config: an API path becomes a CORS target', Array.isArray(config.cors) && config.cors.includes('/api/me'));
  check('suggested config: open ports is suggested but left to the form to confirm on a public host', JSON.stringify(config.ports) === '{}');
  check('notes: mention that a password or username must be supplied', notes.some((n) => /password/i.test(n)));
  check('notes: mention that access control (IDOR) and upload are not covered', notes.some((n) => /IDOR/.test(n)));

  // ---- a site with nothing to find: the suggestion still works and says so
  const emptyServer = http.createServer((_, res) => {
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<html><body>Nothing here</body></html>');
  });
  await new Promise((resolve) => emptyServer.listen(0, '127.0.0.1', resolve));
  const emptyPort = emptyServer.address().port;
  try {
    const empty = await discoverSite(`http://127.0.0.1:${emptyPort}`);
    const { config: emptyConfig, notes: emptyNotes } = suggestConfig(empty, `http://127.0.0.1:${emptyPort}`);
    check('an empty site still gets a usable config (at least "/")', emptyConfig.pages.includes('/'));
    check('an empty site gets a note saying very little was found', emptyNotes.some((n) => /very little/i.test(n)));
  } finally {
    emptyServer.close();
  }

  // ---- a foreign link on the page must never be followed or counted
  const foreignServer = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end(req.url === '/' ? '<html><body><a href="https://evil.example/steal">x</a><a href="/local?x=1">y</a></body></html>' : '<html><body>local</body></html>');
  });
  await new Promise((resolve) => foreignServer.listen(0, '127.0.0.1', resolve));
  const foreignPort = foreignServer.address().port;
  try {
    const d = await discoverSite(`http://127.0.0.1:${foreignPort}`);
    check('a link to a foreign host is not added to the result', !d.pages.some((p) => p.includes('evil.example')) && !d.queryPages.some((p) => p.includes('evil.example')));
    check('a same-origin link is still followed', d.queryPages.some((p) => p.startsWith('/local?')));
  } finally {
    foreignServer.close();
  }
} finally {
  server.close();
}

console.log(failed ? `\n${failed} checks failed` : '\nDiscovery self-test: all checks passed');
process.exit(failed ? 1 : 0);
