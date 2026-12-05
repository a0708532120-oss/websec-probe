#!/usr/bin/env node
// Self-test of the toolkit: runs against two sample servers. Every planted flaw of the "vulnerable" server must be
// found, and the "safe" server must pass.
// Run: node test/self-test.mjs

import { spawn } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { probeCsrf, assessRedirect } from '../src/attacks.mjs';
import { probePorts } from '../src/check-ports.mjs';
import { Session } from '../src/http.mjs';
import { login } from '../src/login.mjs';
import { compareRuns } from '../src/report.mjs';
import { startSample } from './sample-server.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tmp = mkdtempSync(path.join(os.tmpdir(), 'wsp-'));

function config(name, port) {
  return {
    name,
    baseUrl: `http://127.0.0.1:${port}`,
    pages: ['/', '/missing'],
    login: { url: '/login', method: 'POST', body: { user: 'a' } },
    loginB: { url: '/login', method: 'POST', body: { user: 'b' } },
    storedXss: [{ name: 'comment', method: 'POST', url: '/comments', body: { text: '{{PAYLOAD}}' }, readBack: [{ url: '/comments' }] }],
    reflectedXss: [{ url: '/search?q={{PAYLOAD}}' }],
    upload: { url: '/upload', fileField: 'file', idPath: 'file.id', downloadUrl: '/files/{{ID}}' },
    openRedirect: [{ url: '/logout?next={{URL}}' }],
    csrf: [{ url: '/comments', method: 'POST', body: { text: 'x' } }],
    sql: [{ name: 'product search', url: '/search-sql?q={{PAYLOAD}}' }],
    idor: [{ name: 'view record', url: '/records/{{ID}}', create: { url: '/records', method: 'POST', body: { text: 'secret' }, idPath: 'id' } }],
    // "ports" is not set here: it would probe the machine running this self-test (baseUrl is 127.0.0.1), so the
    // result depends on that machine (Windows may have port 445 open) and is not stable across machines.
    // src/check-ports.mjs is tested separately, under control, at the end of this file.
  };
}

// Asynchronous: the sample servers run in this process, so the event loop must not be blocked.
function runCli(name, port) {
  const file = path.join(tmp, `${name}.json`);
  writeFileSync(file, JSON.stringify(config(name, port)));
  return new Promise((resolve) => {
    const p = spawn(process.execPath, [path.join(root, 'probe.mjs'), file, '--report-dir', tmp]);
    let out = '';
    p.stdout.on('data', (d) => (out += d));
    p.stderr.on('data', (d) => (out += d));
    p.on('close', (code) => resolve({ code, out: out.replace(/\x1b\[[0-9;]*m/g, '') }));
  });
}

const vulnerable = await startSample('vulnerable', 4101);
const safe = await startSample('safe', 4102);
let failed = 0;
const check = (name, ok) => {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}`);
  if (!ok) failed++;
};
try {
  const a = await runCli('vulnerable', 4101);
  check('vulnerable server: exits with code 1 (has failures)', a.code === 1);
  for (const [label, pattern] of [
    ['finds the page can be framed', /FAIL\s+\/ .*No X-Frame-Options/],
    ['finds the missing CSP', /FAIL\s+\/ .*No Content-Security-Policy/],
    ['finds reflected XSS', /FAIL\s+\/search.*reflected UNESCAPED into an HTML page/],
    ['finds stored XSS in HTML', /FAIL\s+comment .*UNESCAPED in an HTML page/],
    ['finds missing cookie flags', /FAIL\s+Cookie "sid" is missing HttpOnly/],
    ['finds the open redirect', /FAIL\s+\/logout.*redirects to/],
    ['finds CSRF', /FAIL\s+POST \/comments with Origin https:\/\/evil\.example is still accepted/],
    ['finds an HTML upload served inline', /FAIL\s+upload "page\.html".*opened inline by the browser/],
    ['finds the //foreign-host redirect', /FAIL\s+\/logout\S* \/ \/\/evil\.example: redirects to/],
    ['finds the /\\foreign-host redirect', /FAIL\s+\/logout\S* \/ \/\\evil\.example: redirects to/],
    ['finds a foreign host hidden after @', /FAIL\s+\/logout\S* \/ https:\/\/127\.0\.0\.1:4101@evil\.example: redirects to/],
    ['finds open CORS', /FAIL\s+\/: accepts foreign origin/],
    ['finds a readable .env', /FAIL\s+\/\.env: the environment file is readable/],
    ['finds a readable .git', /FAIL\s+\/\.git\/config: the git repository config is readable/],
    ['finds the leaking server version', /WARN\s+headers reveal the server software/],
    ['finds a stack trace', /FAIL\s+\/%E0%A4%A: the response prints an internal stack trace/],
    ['finds the source map', /WARN\s+source maps are downloadable/],
    ['finds SQL injection (syntax error)', /FAIL\s+\/search-sql\S*.*a sign that input is concatenated straight into SQL/],
    ['finds SQL injection (true/false)', /FAIL\s+\/search-sql\S*: condition.*appears to be concatenated/],
    ['finds account B reading account A records (IDOR)', /FAIL\s+view record: account B can GET/],
    ['finds anonymous access to records (IDOR)', /FAIL\s+view record: a visitor who is not signed in can GET/],
  ]) check(`vulnerable server: ${label}`, pattern.test(a.out));

  const b = await runCli('safe', 4102);
  check('safe server: exits with code 0 (no failures)', b.code === 0);
  check('safe server: no FAIL line', !/^FAIL/m.test(b.out));
  check('safe server: framing is forbidden', /PASS\s+\/ .*frame-ancestors 'none'/.test(b.out));
  check('safe server: CORS passes', /PASS\s+\/: foreign origins cannot read responses/.test(b.out));
  check(
    'safe server: a home page returned for every path is not reported as an exposed file',
    /PASS\s+no sensitive file readable/.test(b.out) && !/source maps|reveal the server software|internal stack trace \(/.test(b.out),
  );
  check(
    'safe server: SQL injection passes (no syntax error, no true/false difference)',
    /PASS\s+\/search-sql\S*: no SQL syntax error/.test(b.out) && /PASS\s+\/search-sql\S*: the response does not change between true and false/.test(b.out),
  );
  check(
    'safe server: IDOR refuses account B and anonymous visitors',
    /PASS\s+view record: account B is refused/.test(b.out) && /PASS\s+view record: a visitor who is not signed in is refused/.test(b.out),
  );

  // ---- redirects that must not be reported
  const u = 'http://127.0.0.1:4101/x';
  for (const loc of ['/inside', 'https://evil.example@127.0.0.1:4101/', 'https://sso.example.com/login']) {
    check(`redirect "${loc}" is not reported`, assessRedirect(302, loc, u).level === 'PASS');
  }

  // ---- reports
  const filesOf = (name, ext) => readdirSync(tmp).filter((f) => f.startsWith(`report-${name}-2`) && f.endsWith(ext)).sort().map((f) => readFileSync(path.join(tmp, f), 'utf8'));
  const [html] = filesOf('vulnerable', '.html');
  check('HTML report: payloads escaped, no runnable tags', Boolean(html) && !/<(script|img|iframe|svg)\b/i.test(html));
  const sarif = JSON.parse(filesOf('vulnerable', '.sarif')[0]);
  const rules = new Set(sarif.runs[0].tool.driver.rules.map((r) => r.id));
  const results = sarif.runs[0].results;
  check('SARIF report: right version, every result has a rule and a location', sarif.version === '2.1.0' && results.length > 0 && results.every((r) => rules.has(r.ruleId) && r.locations[0].physicalLocation.artifactLocation.uri));
  check('reports: secret file content is never copied', !readdirSync(tmp).some((f) => readFileSync(path.join(tmp, f), 'utf8').includes('fake-test-secret')));
  const a2 = await runCli('vulnerable', 4101);
  check('comparison: an unchanged rerun has nothing new and nothing resolved', /: 0 new issues, 0 no longer seen/.test(a2.out));
  const oldGroups = [{ title: 'g', items: [{ level: 'FAIL', message: 'x' }] }];
  const newGroups = [{ title: 'g', items: [{ level: 'PASS', message: 'x' }] }];
  check('comparison: a fixed issue is listed as no longer seen', compareRuns(oldGroups, newGroups).resolved.length === 1 && compareRuns(newGroups, oldGroups).added.length === 1);

  // ---- flexible sign-in (on the safe server)
  process.env.WSP_TEST_TOKEN = 'sample-token';
  const tryLogin = async (cfg) => {
    const session = new Session('http://127.0.0.1:4102');
    return { session, ...(await login(session, cfg, false)) };
  };
  for (const [label, cfg, expected] of [
    ['token read from JSON', { url: '/login-token', tokenFromJson: 'data.token', verify: '/private' }, true],
    ['existing token from an environment variable', { token: '${WSP_TEST_TOKEN}', verify: '/private' }, true],
    ['existing cookie', { cookie: 'sid=abc', verify: '/private' }, true],
    ['wrong cookie is detected', { cookie: 'sid=wrong', verify: '/private' }, false],
    ['form with CSRF token', { url: '/login-form', format: 'form', body: { user: 'a' }, csrf: { url: '/csrf', fromJson: 'token', header: 'X-CSRF-Token' }, verify: '/private' }, true],
    ['form without CSRF token is refused', { url: '/login-form', format: 'form', body: { user: 'a' } }, false],
  ]) {
    const r = await tryLogin(cfg);
    check(`sign-in: ${label}`, r.signedIn === expected && !JSON.stringify(r.items).includes('sample-token'));
  }
  const withToken = await tryLogin({ token: 'sample-token' });
  check('token-only session: CSRF test is skipped', (await probeCsrf(withToken.session, { url: '/comments' }, true))[0].level === 'SKIP');
  check('token is not sent to another origin', (await withToken.session.request('http://127.0.0.1:4101/private')).status === 401);

  // ---- port probe: only on loopback (127.0.0.1) and the documentation-only address, never another host
  const strayPort = await new Promise((r) => {
    const s = net.createServer().listen(6380, '127.0.0.1', () => r(s));
  });
  try {
    const list = await probePorts('http://127.0.0.1:1', { timeoutMs: 300 });
    check('ports: an unlisted open port (6380) is not reported', !list.some((d) => d.message.includes(':6380')));
  } finally {
    strayPort.close();
  }
  const mysqlPort = await new Promise((r) => {
    const s = net.createServer().listen(3306, '127.0.0.1', () => r(s));
  });
  try {
    const list = await probePorts('http://127.0.0.1:1', { timeoutMs: 300 });
    check('ports: finds port 3306 (MySQL) open', list.some((d) => d.level === 'FAIL' && d.message.includes(':3306')));
  } finally {
    mysqlPort.close();
  }
  check('ports: skips the documentation-only public address (192.0.2.1) without confirmation', (await probePorts('http://192.0.2.1', {}))[0].level === 'SKIP');
} finally {
  vulnerable.close();
  safe.close();
}
console.log(failed ? `\n${failed} checks failed` : '\nSelf-test: all checks passed');
process.exit(failed ? 1 : 0);
