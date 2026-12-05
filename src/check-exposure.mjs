// Information exposure: sensitive files left on the web root, server version, stack traces, source maps.
// Sends only GET, without the signed-in session. The content of a readable file is NEVER written to the report.

import { FAIL, PASS, SKIP, WARN } from './levels.mjs';

const READ_LIMIT = 256 * 1024;

const looksHtml = (res) => /html/i.test(res.contentType) || /^\s*<(!doctype|html)/i.test(res.text);

function parseJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

// Each file has its own content signature. Many applications answer any path with the home page (200),
// so looking at the status code alone gives false reports.
const SENSITIVE_FILES = [
  { path: '/.env', name: 'the environment file', level: FAIL, match: (res) => !looksHtml(res) && /^\s*(export\s+)?[A-Z][A-Z0-9_]*\s*=/m.test(res.text) },
  { path: '/.git/config', name: 'the git repository config', level: FAIL, match: (res) => !looksHtml(res) && /^\s*\[core\]/m.test(res.text) },
  { path: '/.git/HEAD', name: 'the git repository', level: FAIL, match: (res) => /^(ref: refs\/|[0-9a-f]{40}\s*$)/.test(res.text) },
  { path: '/.svn/wc.db', name: 'the svn repository', level: FAIL, match: (res) => res.text.startsWith('SQLite format 3') },
  { path: '/.DS_Store', name: 'a .DS_Store file (lists file names in the folder)', level: WARN, match: (res) => res.buf.subarray(4, 8).toString('latin1') === 'Bud1' },
  { path: '/backup.zip', name: 'a zipped backup', level: FAIL, match: (res) => res.buf.subarray(0, 4).toString('latin1') === 'PK\u0003\u0004' },
  { path: '/backup.sql', name: 'a database dump', level: FAIL, match: (res) => !looksHtml(res) && /\b(CREATE TABLE|INSERT INTO)\b/i.test(res.text) },
  { path: '/dump.sql', name: 'a database dump', level: FAIL, match: (res) => !looksHtml(res) && /\b(CREATE TABLE|INSERT INTO)\b/i.test(res.text) },
  { path: '/web.config', name: 'the IIS config', level: FAIL, match: (res) => !looksHtml(res) && /<configuration[\s>]/.test(res.text) },
  { path: '/phpinfo.php', name: 'a phpinfo page', level: FAIL, match: (res) => /<title>(PHP [\d.]+ - )?phpinfo\(\)<\/title>/i.test(res.text) },
  { path: '/server-status', name: 'the Apache status page', level: FAIL, match: (res) => /Apache Server Status/.test(res.text) },
  { path: '/actuator/env', name: 'Spring actuator', level: FAIL, match: (res) => Boolean(parseJson(res.text)?.propertySources) },
  {
    path: '/package.json',
    name: 'the dependency list (package.json)',
    level: WARN,
    match: (res) => {
      const j = parseJson(res.text);
      return Boolean(j && (j.dependencies || j.devDependencies || j.scripts));
    },
  },
];

const STACK_TRACES = [
  /\bat [^\n]{0,200}\.(?:js|mjs|cjs|ts):\d+:\d+/,
  /\bat [\w$.]+\([\w$]+\.java:\d+\)/,
  /Traceback \(most recent call last\)/,
  /(Fatal error|Warning)(<\/b>)?:[^\n]{0,300} on line (<b>)?\d+/i,
  /SQLSTATE\[\w+\]/,
  /\bSystem\.[\w.]*Exception:/,
];

/** Does an error page print a stack trace or internal error? */
export function hasStackTrace(text) {
  const flat = text.replace(/<br\s*\/?>/gi, '\n').replace(/&nbsp;/g, ' ');
  return STACK_TRACES.some((m) => m.test(flat));
}

export async function probeExposure(session, { pages = ['/'], runId }) {
  const results = [];
  const get = (path) => session.request(path, { noCookies: true, noStoreCookies: true, limit: READ_LIMIT });

  // ---- sensitive files
  let calls = 0;
  let exposed = 0;
  for (const f of SENSITIVE_FILES) {
    try {
      const res = await get(f.path);
      calls++;
      if (res.status === 200 && f.match(res)) {
        exposed++;
        results.push({ level: f.level, message: `${f.path}: ${f.name} is readable without signing in` });
      }
    } catch {
      // one path failed: counted below
    }
  }
  if (!calls) return [{ level: SKIP, message: 'could not reach the server to look for sensitive files' }];
  if (!exposed) results.push({ level: PASS, message: `no sensitive file readable among ${calls} paths tried` });

  // ---- server version and stack traces
  const leakingHeaders = new Set();
  const tracePages = new Set();
  let home = null;
  for (const path of [...new Set(['/', ...pages, `/does-not-exist-${runId}`, '/%E0%A4%A'])]) {
    let res;
    try {
      res = await get(path);
    } catch {
      continue;
    }
    if (path === '/') home = res;
    const server = String(res.headers.server ?? '');
    if (/\d+\.\d+/.test(server)) leakingHeaders.add(`Server: ${server}`);
    for (const name of ['x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version']) {
      if (res.headers[name]) leakingHeaders.add(`${name}: ${res.headers[name]}`);
    }
    if (hasStackTrace(res.text)) tracePages.add(path);
  }
  results.push(
    leakingHeaders.size
      ? { level: WARN, message: `headers reveal the server software (${[...leakingHeaders].join('; ')}). Turn them off` }
      : { level: PASS, message: 'headers do not reveal the server version' },
  );
  if (tracePages.size) for (const p of tracePages) results.push({ level: FAIL, message: `${p}: the response prints an internal stack trace (source paths, call stack)` });
  else results.push({ level: PASS, message: 'no internal stack trace on the pages tried' });

  // ---- source maps of same-origin scripts
  const maps = new Set();
  if (home && looksHtml(home)) {
    const base = new URL(session.base + '/');
    const scripts = [...home.text.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi)].map((m) => m[1]);
    for (const src of scripts.slice(0, 10)) {
      let url;
      try {
        url = new URL(src, base);
      } catch {
        continue;
      }
      if (url.origin !== base.origin) continue;
      const mapUrl = new URL(url);
      mapUrl.pathname += '.map';
      mapUrl.search = '';
      try {
        const res = await get(mapUrl.href);
        // Large source maps are truncated, so only the beginning is checked instead of parsing JSON.
        if (res.status === 200 && !looksHtml(res) && /^\s*\{[\s\S]*"(version|sources)"\s*:/.test(res.text)) maps.add(mapUrl.pathname);
      } catch {
        // ignore
      }
    }
  }
  if (maps.size) results.push({ level: WARN, message: `source maps are downloadable (${[...maps].join(', ')}): outsiders can read the front-end source` });

  return results;
}
