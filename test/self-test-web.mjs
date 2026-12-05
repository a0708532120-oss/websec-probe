#!/usr/bin/env node
// Self-test of the web UI: protection of the local server, saving profiles without leaking secrets, running tests
// through the API.
// Run: node test/self-test-web.mjs
// Only calls servers on 127.0.0.1 that this script starts itself.

import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWebServer } from '../web/server.mjs';
import { startSample } from './sample-server.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tmp = mkdtempSync(path.join(os.tmpdir(), 'wsp-web-'));
const profileDir = path.join(tmp, 'profiles');
const reportDir = path.join(tmp, 'reports');
const TOKEN = 'test-access-token-' + Date.now();
const SECRET = 'Very-Private-Secret-' + Date.now();

let failed = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${!ok && detail ? `\n     ${detail}` : ''}`);
  if (!ok) failed++;
};

const web = await createWebServer({ port: 0, token: TOKEN, profileDir, reportDir });
const PORT = web.port;
const ORIGIN = `http://127.0.0.1:${PORT}`;
const COOKIE = `wsp_session=${TOKEN}`;
const vulnerable = await startSample('vulnerable', 4111);
const safe = await startSample('safe', 4112);

/** Call the web server with node:http so that the Host header can be set too. */
function call(urlPath, { method = 'GET', headers = {}, body, cookie = true, origin = method === 'GET' ? undefined : ORIGIN } = {}) {
  return new Promise((resolve, reject) => {
    const h = { host: `127.0.0.1:${PORT}`, ...(cookie ? { cookie: COOKIE } : {}), ...(origin ? { origin } : {}), ...headers };
    const buf = body === undefined ? undefined : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
    if (buf) Object.assign(h, { 'content-type': 'application/json', 'content-length': buf.length });
    const req = http.request({ host: '127.0.0.1', port: PORT, path: urlPath, method, headers: h }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (d) => (text += d));
      res.on('end', () => {
        let json = null;
        try {
          json = JSON.parse(text);
        } catch {
          // not JSON
        }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    req.end(buf);
  });
}

/** POST /api/run and collect the NDJSON events. stopAfter(event) returns true to cut the connection half-way. */
function run(body, { stopAfter } = {}) {
  return new Promise((resolve, reject) => {
    const buf = Buffer.from(JSON.stringify(body));
    const req = http.request(
      {
        host: '127.0.0.1',
        port: PORT,
        path: '/api/run',
        method: 'POST',
        headers: { host: `127.0.0.1:${PORT}`, cookie: COOKIE, origin: ORIGIN, 'content-type': 'application/json', 'content-length': buf.length },
      },
      (res) => {
        const events = [];
        let buffer = '';
        res.setEncoding('utf8');
        res.on('data', (d) => {
          buffer += d;
          let i;
          while ((i = buffer.indexOf('\n')) >= 0) {
            const line = buffer.slice(0, i);
            buffer = buffer.slice(i + 1);
            if (!line.trim()) continue;
            const event = JSON.parse(line);
            events.push(event);
            if (stopAfter?.(event)) {
              req.destroy();
              resolve({ status: res.statusCode, events, cut: true });
            }
          }
        });
        res.on('end', () => resolve({ status: res.statusCode, events }));
        res.on('error', () => {});
      },
    );
    req.on('error', (e) => (e.code === 'ECONNRESET' ? null : reject(e)));
    req.end(buf);
  });
}

const sampleConfig = (port) => ({
  name: `web-${port}`,
  baseUrl: `http://127.0.0.1:${port}`,
  pages: ['/', '/missing'],
  login: { url: '/login', method: 'POST', body: { user: 'a', password: '${WSP_PASS}' } },
  loginB: { url: '/login', method: 'POST', body: { user: 'b' } },
  reflectedXss: [{ url: '/search?q={{PAYLOAD}}' }],
  sql: [{ name: 'search', url: '/search-sql?q={{PAYLOAD}}' }],
  idor: [{ name: 'view record', url: '/records/{{ID}}', create: { url: '/records', method: 'POST', body: { text: 'secret' }, idPath: 'id' } }],
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

try {
  // ---- protection of the web server itself
  const home = await call('/', { cookie: false });
  check('home page returns 200', home.status === 200);
  check("home page has a strict CSP (script-src 'self', frame-ancestors 'none')", /script-src 'self'/.test(home.headers['content-security-policy'] ?? '') && /frame-ancestors 'none'/.test(home.headers['content-security-policy'] ?? ''));
  check('home page has X-Frame-Options: DENY and nosniff', home.headers['x-frame-options'] === 'DENY' && home.headers['x-content-type-options'] === 'nosniff');

  const opened = await call(`/?token=${TOKEN}`, { cookie: false });
  const setCookie = String(opened.headers['set-cookie'] ?? '');
  check('right token: redirects to / with an HttpOnly, SameSite=Strict cookie', opened.status === 303 && opened.headers.location === '/' && /HttpOnly/.test(setCookie) && /SameSite=Strict/.test(setCookie));
  check('wrong token: 403', (await call('/?token=wrong', { cookie: false })).status === 403);
  check('API without cookie: 401', (await call('/api/profiles', { cookie: false })).status === 401);
  check('API with a wrong cookie: 401', (await call('/api/profiles', { cookie: false, headers: { cookie: 'wsp_session=wrong' } })).status === 401);
  check('foreign Host header (DNS rebinding): 403', (await call('/api/profiles', { headers: { host: `evil.example:${PORT}` } })).status === 403);
  check('PUT with a foreign Origin: 403', (await call('/api/profiles/x', { method: 'PUT', origin: 'https://evil.example', body: { config: {} } })).status === 403);
  check('POST without Origin: 403', (await call('/api/run', { method: 'POST', origin: null, body: {} })).status === 403);
  check('reading outside the report folder (..%2F): 404', (await call('/reports/..%2Fpackage.json')).status === 404);
  check('static files outside the fixed list: 404', (await call('/../package.json')).status === 404 && (await call('/web/server.mjs')).status === 404);
  check('profile name with odd characters: 400', (await call('/api/profiles/..%2Fx', { method: 'PUT', body: { config: {} } })).status === 400);

  // ---- profiles: no secret written to disk
  const profile = {
    name: 'test-profile',
    baseUrl: 'http://127.0.0.1:4111',
    login: { url: '/login', body: { user: 'a', password: SECRET }, headers: { 'X-Api-Key': SECRET } },
    loginB: { token: SECRET },
    unknownKey: { keep: 'as-is' },
  };
  const saved = await call('/api/profiles/test-profile', { method: 'PUT', body: { config: profile } });
  const profileFile = path.join(profileDir, 'test-profile.json');
  const onDisk = existsSync(profileFile) ? readFileSync(profileFile, 'utf8') : '';
  check('saving a profile: 200 and lists the replaced fields', saved.status === 200 && saved.json?.removed?.length === 3, JSON.stringify(saved.json));
  check('saving a profile: the file on disk holds no secret value', onDisk !== '' && !onDisk.includes(SECRET));
  const reread = (await call('/api/profiles/test-profile')).json?.config;
  check(
    'saving a profile: secrets become ${WSP_PASS}, ${WSP_TOKEN_B}, ${WSP_HEADER_X_API_KEY}',
    reread?.login?.body?.password === '${WSP_PASS}' && reread?.loginB?.token === '${WSP_TOKEN_B}' && reread?.login?.headers?.['X-Api-Key'] === '${WSP_HEADER_X_API_KEY}',
    JSON.stringify(reread),
  );
  check('saving a profile: keys the UI does not manage are kept', reread?.unknownKey?.keep === 'as-is');
  check('the profile list has the saved profile', (await call('/api/profiles')).json?.profiles?.includes('test-profile'));
  check('deleting a profile', (await call('/api/profiles/test-profile', { method: 'DELETE' })).status === 200 && !existsSync(profileFile));
  check('reading a missing profile: 404', (await call('/api/profiles/missing')).status === 404);

  // ---- rules for running
  check('run without confirming authorization: 400', (await call('/api/run', { method: 'POST', body: { config: sampleConfig(4111) } })).status === 400);
  check('run with a bad base URL: 400', (await call('/api/run', { method: 'POST', body: { config: { baseUrl: 'ftp://x' }, confirmAuthorized: true } })).status === 400);

  // ---- run against the vulnerable sample server, with a second run at the same time
  const first = run({ config: sampleConfig(4111), secrets: { WSP_PASS: SECRET }, confirmAuthorized: true, profileName: 'web-vulnerable' });
  await sleep(30);
  const second = await call('/api/run', { method: 'POST', body: { config: sampleConfig(4111), confirmAuthorized: true } });
  check('two runs at once: the second gets 409', second.status === 409);
  const result = await first;
  const groups = result.events.filter((e) => e.type === 'group').map((e) => e.group);
  const done = result.events.find((e) => e.type === 'done');
  const hasFail = (id) => groups.some((g) => g.id === id && g.items.some((i) => i.level === 'FAIL'));
  check('run: first event is "start", several groups arrive, last is "done"', result.events[0]?.type === 'start' && groups.length >= 5 && result.events.at(-1)?.type === 'done', JSON.stringify(result.events.at(-1)));
  check('run: finds reflected XSS, SQL injection and IDOR', hasFail('reflected-xss') && hasFail('sql-injection') && hasFail('idor'), groups.map((g) => g.id).join(','));
  const reportFiles = done ? ['html', 'md', 'sarif'].map((k) => path.join(reportDir, done.reports[k])) : [];
  check('run: writes the three report files', reportFiles.length === 3 && reportFiles.every((p) => existsSync(p)));
  check('reports hold no secret value', readdirSync(reportDir).every((f) => !readFileSync(path.join(reportDir, f), 'utf8').includes(SECRET)));

  const htmlUrl = `/reports/${encodeURIComponent(done?.reports.html ?? 'x')}`;
  const html = await call(htmlUrl);
  check('HTML report served by the server: 200 with a sandbox CSP', html.status === 200 && /^sandbox/.test(html.headers['content-security-policy'] ?? ''));
  const md = await call(`/reports/${encodeURIComponent(done?.reports.md ?? 'x')}`);
  check('Markdown report is served as text/plain', md.status === 200 && /^text\/plain/.test(md.headers['content-type']));
  check('report without cookie: 401', (await call(htmlUrl, { cookie: false })).status === 401);
  const list = (await call('/api/reports')).json?.reports ?? [];
  check('the report list has the latest run', list.some((r) => r.html === done?.reports.html && r.name === 'web-4111'));

  // ---- run against the safe sample server
  const safeRun = await run({ config: sampleConfig(4112), secrets: { WSP_PASS: SECRET }, confirmAuthorized: true });
  const safeDone = safeRun.events.find((e) => e.type === 'done');
  check('safe server: no FAIL', safeDone && safeDone.counts.FAIL === 0, JSON.stringify(safeRun.events.filter((e) => e.type === 'group' && e.group.items.some((i) => i.level === 'FAIL'))));

  // ---- connection closed half-way: the run stops and does not stay locked
  const before = readdirSync(reportDir).length;
  const cut = await run({ config: { ...sampleConfig(4111), delayMs: 150 }, secrets: { WSP_PASS: SECRET }, confirmAuthorized: true }, { stopAfter: (e) => e.type === 'group' });
  check('closing the connection half-way: cut after the first group', cut.cut === true);
  let after = null;
  for (let i = 0; i < 40; i++) {
    await sleep(250);
    after = await call('/api/run', { method: 'POST', body: { config: { baseUrl: 'http://127.0.0.1:4112', pages: ['/'] }, confirmAuthorized: true, headersOnly: true } });
    if (after.status !== 409) break;
  }
  check('after closing the connection: a new run is accepted (no stuck 409)', after?.status === 200 && after.text.includes('"type":"done"'), `${after?.status} ${after?.text.slice(0, 200)}`);
  const added = readdirSync(reportDir).length - before;
  check('a stopped run writes no report (only the light run writes 4 files)', added === 4, `new files: ${added}`);

  // ---- the toolkit checks the headers of its own web server
  const cfgFile = path.join(tmp, 'self.json');
  writeFileSync(cfgFile, JSON.stringify({ name: 'web-ui', baseUrl: ORIGIN, pages: ['/', '/app.js'] }));
  const self = await new Promise((resolve) => {
    const p = spawn(process.execPath, [path.join(ROOT, 'probe.mjs'), cfgFile, '--headers-only', '--report-dir', tmp]);
    let out = '';
    p.stdout.on('data', (d) => (out += d));
    p.stderr.on('data', (d) => (out += d));
    p.on('close', (code) => resolve({ code, out: out.replace(/\x1b\[[0-9;]*m/g, '') }));
  });
  check('light mode against the web server itself: no failure', self.code === 0 && /\b0 failed/.test(self.out), self.out.split('\n').filter((l) => /^FAIL/.test(l)).join('\n     '));
} finally {
  web.server.close();
  vulnerable.close();
  safe.close();
}

console.log(failed ? `\n${failed} checks failed` : '\nWeb UI self-test: all checks passed');
process.exit(failed ? 1 : 0);
