#!/usr/bin/env node
// Local web UI for websec-probe.
// Usage:  node web/server.mjs [--port 8686] [--open]
// The server listens on 127.0.0.1 only and requires the access token printed at start-up, because it can send
// attack payloads and probe ports on other systems. Test only systems you own or are allowed to test.

import { spawn } from 'node:child_process';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { discoverSite, suggestConfig } from '../src/discover.mjs';
import { resolveVars } from '../src/http.mjs';
import { writeReport } from '../src/report.mjs';
import { getBaseUrl, runProbe } from '../src/run.mjs';
import { NAME_PATTERN, profileStore, RequestError } from './profiles.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const UI_DIR = path.join(ROOT, 'web', 'ui');

// Static files from a fixed list: no path is built from the URL, so no other file can be read.
const STATIC = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/index.html': ['index.html', 'text/html; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
};

const SECURITY_HEADERS = {
  'content-security-policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
  'cache-control': 'no-store',
};

const REPORT_NAME = /^report-[A-Za-z0-9_-]+-\d{4}-\d{2}-\d{2}T[\d-]+\.(html|md|sarif|json)$/;
const BODY_LIMIT = 1024 * 1024;
const COOKIE_NAME = 'wsp_session';

function send(res, status, type, body, extra = {}) {
  res.writeHead(status, { ...SECURITY_HEADERS, 'content-type': type, ...extra });
  res.end(body);
}
const sendJson = (res, status, obj) => send(res, status, 'application/json; charset=utf-8', JSON.stringify(obj));

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (d) => {
      size += d.length;
      if (size > BODY_LIMIT) {
        reject(new RequestError(413, 'Request too large'));
        req.destroy();
        return;
      }
      chunks.push(d);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function readJson(req) {
  const text = await readBody(req);
  try {
    return JSON.parse(text || '{}');
  } catch {
    throw new RequestError(400, 'The request body is not valid JSON');
  }
}

function getCookie(req, name) {
  for (const pair of String(req.headers.cookie ?? '').split(';')) {
    const i = pair.indexOf('=');
    if (i > 0 && pair.slice(0, i).trim() === name) return pair.slice(i + 1).trim();
  }
  return undefined;
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a ?? ''));
  const y = Buffer.from(String(b ?? ''));
  return x.length === y.length && timingSafeEqual(x, y);
}

function listReports(dir) {
  if (!existsSync(dir)) return [];
  const files = readdirSync(dir).filter((f) => REPORT_NAME.test(f));
  const present = new Set(files);
  return files
    .filter((f) => f.endsWith('.html'))
    .sort()
    .reverse()
    .slice(0, 30)
    .map((f) => {
      const stem = f.slice(0, -5);
      const m = stem.match(/^report-(.+)-(\d{4}-\d{2}-\d{2})T(\d{2})-(\d{2})-(\d{2})/);
      return {
        html: f,
        md: present.has(`${stem}.md`) ? `${stem}.md` : null,
        sarif: present.has(`${stem}.sarif`) ? `${stem}.sarif` : null,
        name: m?.[1] ?? stem,
        // File names use UTC time (toISOString).
        time: m ? `${m[2]}T${m[3]}:${m[4]}:${m[5]}Z` : null,
      };
    });
}

/**
 * Create the UI server. Returns { server, port, token, url }.
 * token: access token (random by default). port: 0 lets the OS pick a free port.
 */
export async function createWebServer({
  port = 8686,
  token = randomBytes(32).toString('base64url'),
  profileDir = path.join(ROOT, 'profiles'),
  reportDir = path.join(ROOT, 'reports'),
} = {}) {
  const profiles = profileStore(profileDir);
  let actualPort = port;
  let running = false;

  async function handle(req, res) {
    // Block DNS rebinding: a foreign site pointing its own name at 127.0.0.1 sends its own name as Host.
    const host = String(req.headers.host ?? '');
    if (host !== `127.0.0.1:${actualPort}` && host !== `localhost:${actualPort}`) return send(res, 403, 'text/plain; charset=utf-8', 'Wrong Host header');
    const ownOrigin = `http://${host}`;
    const u = new URL(req.url, ownOrigin);
    const method = req.method ?? 'GET';

    // State-changing requests must come from this page itself (blocks foreign pages sending them).
    if (method !== 'GET' && method !== 'HEAD' && req.headers.origin !== ownOrigin) {
      return sendJson(res, 403, { error: 'The request did not come from the tool page' });
    }

    // Opening the link with the token: set the session cookie, then drop the token from the address bar.
    if (u.pathname === '/' && u.searchParams.has('token')) {
      if (!safeEqual(u.searchParams.get('token'), token)) return send(res, 403, 'text/plain; charset=utf-8', 'Wrong access token. Open the link printed when the tool started.');
      return send(res, 303, 'text/plain; charset=utf-8', '', {
        location: '/',
        'set-cookie': `${COOKIE_NAME}=${token}; HttpOnly; SameSite=Strict; Path=/`,
      });
    }

    if (method === 'GET' && STATIC[u.pathname]) {
      const [file, type] = STATIC[u.pathname];
      return send(res, 200, type, readFileSync(path.join(UI_DIR, file)));
    }

    const isApi = u.pathname.startsWith('/api/');
    const isReport = u.pathname.startsWith('/reports/');
    if (!isApi && !isReport) return send(res, 404, 'text/plain; charset=utf-8', 'Not found');
    if (!safeEqual(getCookie(req, COOKIE_NAME), token)) return sendJson(res, 401, { error: 'Not authorized. Open the link with the token printed when the tool started.' });

    // ---- reports
    if (isReport) {
      if (method !== 'GET') return sendJson(res, 405, { error: 'Method not allowed' });
      let name;
      try {
        name = decodeURIComponent(u.pathname.slice('/reports/'.length));
      } catch {
        name = '';
      }
      const p = path.join(reportDir, name);
      if (!REPORT_NAME.test(name) || !existsSync(p)) return send(res, 404, 'text/plain; charset=utf-8', 'No such report');
      if (name.endsWith('.html')) {
        // The report holds escaped attack payloads; the sandbox adds another layer.
        return send(res, 200, 'text/html; charset=utf-8', readFileSync(p), {
          'content-security-policy': "sandbox; default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        });
      }
      return send(res, 200, 'text/plain; charset=utf-8', readFileSync(p));
    }

    // ---- API
    if (u.pathname === '/api/reports' && method === 'GET') return sendJson(res, 200, { reports: listReports(reportDir) });
    if (u.pathname === '/api/profiles' && method === 'GET') return sendJson(res, 200, { profiles: profiles.list() });

    const mProfile = u.pathname.match(/^\/api\/profiles\/([^/]+)$/);
    if (mProfile) {
      let name;
      try {
        name = decodeURIComponent(mProfile[1]);
      } catch {
        throw new RequestError(400, 'Invalid profile name');
      }
      if (method === 'GET') return sendJson(res, 200, { name, config: profiles.read(name) });
      if (method === 'PUT') {
        const body = await readJson(req);
        const { removed } = profiles.save(name, body.config);
        return sendJson(res, 200, { name, removed });
      }
      if (method === 'DELETE') {
        profiles.remove(name);
        return sendJson(res, 200, { name });
      }
      return sendJson(res, 405, { error: 'Method not allowed' });
    }

    if (u.pathname === '/api/run' && method === 'POST') return run(req, res);
    if (u.pathname === '/api/discover' && method === 'POST') return discover(req, res);

    return sendJson(res, 404, { error: 'No such API' });
  }

  async function discover(req, res) {
    if (running) return sendJson(res, 409, { error: 'A test run is already in progress. Wait for it to finish or stop it, then try again.' });
    const body = await readJson(req);
    if (body.confirmAuthorized !== true) return sendJson(res, 400, { error: 'Confirm that you own the target system or are allowed to test it' });
    const baseUrl = typeof body.baseUrl === 'string' ? body.baseUrl.trim() : '';
    if (!/^https?:\/\/[^/\s]+/i.test(baseUrl)) return sendJson(res, 400, { error: 'The base URL must start with http:// or https://' });
    running = true;
    try {
      const discovery = await discoverSite(baseUrl);
      const { config, notes } = suggestConfig(discovery, baseUrl);
      return sendJson(res, 200, { config, notes, found: { pages: discovery.pages.length, forms: discovery.forms.length, queryUrls: discovery.queryPages.length } });
    } catch (e) {
      return sendJson(res, 502, { error: `Could not reach ${baseUrl}: ${e.message}` });
    } finally {
      running = false;
    }
  }

  async function run(req, res) {
    if (running) return sendJson(res, 409, { error: 'A test run is already in progress. Wait for it to finish or stop it, then try again.' });
    const body = await readJson(req);
    if (body.confirmAuthorized !== true) return sendJson(res, 400, { error: 'Confirm that you own the target system or are allowed to test it' });
    if (!body.config || typeof body.config !== 'object' || Array.isArray(body.config)) return sendJson(res, 400, { error: 'Missing config' });
    // Secret values live only in the memory of this run: never written to disk, never printed.
    const secrets = {};
    if (body.secrets && typeof body.secrets === 'object') {
      for (const [k, v] of Object.entries(body.secrets)) if (/^[A-Z0-9_]+$/.test(k) && typeof v === 'string') secrets[k] = v;
    }
    const cfg = resolveVars(body.config, secrets);
    try {
      getBaseUrl(cfg);
    } catch (e) {
      return sendJson(res, 400, { error: e.message });
    }
    const profileName = typeof body.profileName === 'string' && NAME_PATTERN.test(body.profileName) ? body.profileName : null;
    const headersOnly = body.headersOnly === true;

    running = true;
    let closed = false;
    res.on('close', () => {
      if (!res.writableFinished) closed = true;
    });
    res.writeHead(200, { ...SECURITY_HEADERS, 'content-type': 'application/x-ndjson; charset=utf-8' });
    const emit = (o) => {
      if (!closed) res.write(JSON.stringify(o) + '\n');
    };
    try {
      const r = await runProbe(cfg, {
        headersOnly,
        onStart: (x) => emit({ type: 'start', ...x }),
        onGroup: (group) => emit({ type: 'group', group }),
        shouldStop: () => closed,
      });
      if (r.stopped) {
        // A run stopped half-way writes no report, so the next comparison is not skewed.
        emit({ type: 'stopped', counts: r.counts });
      } else {
        const { files, diff } = writeReport({
          dir: reportDir,
          name: cfg.name || 'app',
          baseUrl: r.baseUrl,
          groups: r.groups,
          counts: r.counts,
          mode: headersOnly ? 'headers-only' : 'full',
          configFile: path.join(profileDir, `${profileName ?? 'web-ui'}.json`),
        });
        emit({
          type: 'done',
          counts: r.counts,
          reports: { html: path.basename(files.html), md: path.basename(files.md), sarif: path.basename(files.sarif) },
          diff: diff ? { previous: diff.previous, added: diff.added, resolved: diff.resolved } : null,
        });
      }
    } catch (e) {
      emit({ type: 'error', message: e.message });
    } finally {
      running = false;
      res.end();
    }
  }

  const server = http.createServer(async (req, res) => {
    try {
      await handle(req, res);
    } catch (e) {
      const known = e instanceof RequestError;
      if (!known) console.error(e);
      if (!res.headersSent) sendJson(res, known ? e.status : 500, { error: known ? e.message : 'Server error' });
      else res.end();
    }
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });
  actualPort = server.address().port;
  return { server, port: actualPort, token, url: `http://127.0.0.1:${actualPort}/?token=${token}` };
}

function openBrowser(url) {
  const [cmd, args] =
    process.platform === 'win32' ? ['cmd', ['/c', 'start', '""', url]] : process.platform === 'darwin' ? ['open', [url]] : ['xdg-open', [url]];
  try {
    spawn(cmd, args, { stdio: 'ignore', detached: true, windowsVerbatimArguments: process.platform === 'win32' }).unref();
  } catch {
    // could not open it: the user opens the printed link
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const i = args.indexOf('--port');
  const port = i >= 0 ? Number(args[i + 1]) : 8686;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    console.error('The port must be a number from 1 to 65535, for example: node web/server.mjs --port 8686');
    process.exit(2);
  }
  try {
    const { url } = await createWebServer({ port });
    console.log('websec-probe: the web UI is running.');
    console.log(`Open this link in your browser (it carries the access token, do not share it):\n\n  ${url}\n`);
    console.log('Test only systems you own or are allowed to test. Press Ctrl+C to stop.');
    if (args.includes('--open')) openBrowser(url);
  } catch (e) {
    if (e.code === 'EADDRINUSE') console.error(`Port ${port} is busy. Use another one: node web/server.mjs --port 8687`);
    else console.error(e.message);
    process.exit(1);
  }
}
