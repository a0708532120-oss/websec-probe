// Runs one test pass from a config. Shared by the command line (probe.mjs) and the web UI (web/server.mjs).

import { probeCors } from './check-cors.mjs';
import { probeExposure } from './check-exposure.mjs';
import { checkCsp, checkFraming, checkOtherHeaders } from './check-headers.mjs';
import { probeIdor } from './check-idor.mjs';
import { probePorts } from './check-ports.mjs';
import { probeSqlInjection } from './check-sql.mjs';
import { fill, Session } from './http.mjs';
import { FAIL, PASS, SKIP, WARN } from './levels.mjs';
import { login } from './login.mjs';
import { probeCsrf, probeOpenRedirect, probeReflectedXss, probeStoredXss, probeUpload } from './attacks.mjs';

const DEFAULT_HEADERS = { 'user-agent': 'websec-probe/1.2' };

class Stopped extends Error {}

/** Check "baseUrl" and return it with variables resolved. Throws when it is not an http(s) URL. */
export function getBaseUrl(cfg) {
  const base = fill(cfg?.baseUrl ?? '', {});
  if (!/^https?:\/\/[^/]/i.test(base)) throw new Error(`"baseUrl" must be an http:// or https:// URL, got "${base}"`);
  return base;
}

export function countLevels(groups) {
  const counts = { [PASS]: 0, [WARN]: 0, [FAIL]: 0, [SKIP]: 0 };
  for (const g of groups) for (const it of g.items) counts[it.level] = (counts[it.level] ?? 0) + 1;
  return counts;
}

/**
 * Run the steps declared in the config.
 * - onStart({ name, baseUrl, runId }): called once before the first step.
 * - onGroup(group): called each time a result group { id, title, items } is complete.
 * - shouldStop(): return true to stop after the current step (the user pressed Stop or closed the page).
 * Returns { baseUrl, runId, groups, counts, stopped }.
 */
export async function runProbe(cfg, { headersOnly = false, onStart = () => {}, onGroup = () => {}, shouldStop = () => false } = {}) {
  const baseUrl = getBaseUrl(cfg);
  const isHttps = baseUrl.startsWith('https://');
  const runId = 'wsp' + Date.now().toString(36);
  const session = new Session(baseUrl, { delayMs: cfg.delayMs ?? 0, defaultHeaders: DEFAULT_HEADERS });
  const groups = [];
  // id: the rule group used in the SARIF report (see RULES in src/report.mjs).
  const add = (id, title, items) => {
    if (!items.length) return;
    const g = { id, title, items };
    groups.push(g);
    onGroup(g);
  };
  const checkStop = () => {
    if (shouldStop()) throw new Stopped();
  };

  onStart({ name: cfg.name ?? baseUrl, baseUrl, runId });
  let stopped = false;
  try {
    // ---- sign-in (optional)
    let signedIn = false;
    if (cfg.login && !headersOnly) {
      const r = await login(session, cfg.login, isHttps);
      signedIn = r.signedIn;
      add('session', 'Sign-in', r.items);
    }
    checkStop();

    // ---- 1. framing protection and protective headers, page by page
    const pages = cfg.pages?.length ? cfg.pages : ['/'];
    const framing = [];
    const csp = [];
    const other = [];
    for (const page of pages) {
      try {
        const res = await session.request(page, { followRedirects: true, noStoreCookies: true });
        const isHtml = /html/i.test(res.contentType);
        const tag = (x) => ({ ...x, message: `${page} (${res.status}, ${res.contentType.split(';')[0] || 'unknown'}): ${x.message}` });
        framing.push(tag(checkFraming(res.headers)));
        if (isHtml || page === pages[0]) for (const x of checkCsp(res.headers, isHtml)) csp.push(tag(x));
        if (isHtml || page === pages[0]) for (const x of checkOtherHeaders(res.headers, isHttps)) other.push(tag(x));
      } catch (e) {
        framing.push({ level: SKIP, message: `${page}: request failed (${e.message})` });
      }
    }
    add('clickjacking', 'Clickjacking protection (can other sites frame the app?)', framing);
    add('csp', 'Content Security Policy (blocks scripts injected through user content)', csp);
    add('headers', 'Other protective headers', other);
    checkStop();

    // ---- 2. CORS: reads headers only, so it also runs in headers-only mode
    const cors = [];
    for (const url of cfg.cors?.length ? cfg.cors : pages) cors.push(await probeCors(session, fill(url, {})));
    add('cors', 'CORS configuration (can foreign pages read data?)', cors);
    checkStop();

    // ---- 2b. open network ports on the target host: only when the config has a "ports" key (even empty {}),
    // because this opens TCP connections to the host, unlike the other steps that only speak HTTP. Only the host
    // of "baseUrl" is probed, never other hosts. Runs in headers-only mode too, since it sends no payloads.
    if (cfg.ports) add('open-ports', 'Open network ports (SSH, Remote Desktop, databases...)', await probePorts(baseUrl, cfg.ports));
    checkStop();

    if (!headersOnly) {
      // ---- 3. information exposure (set "exposure": false to turn off)
      if (cfg.exposure !== false) add('exposure', 'Information exposure', await probeExposure(session, { pages, runId }));
      checkStop();
      // ---- 4. stored XSS
      for (const input of cfg.storedXss ?? []) {
        add('stored-xss', `Stored XSS: ${input.name}`, await probeStoredXss(session, { ...input, url: fill(input.url, {}) }, runId));
        checkStop();
      }
      // ---- 5. reflected XSS
      for (const item of cfg.reflectedXss ?? []) {
        add('reflected-xss', `Reflected XSS: ${item.url}`, await probeReflectedXss(session, item, runId));
        checkStop();
      }
      // ---- 6. malicious upload
      if (cfg.upload) add('upload', 'Malicious file upload', await probeUpload(session, cfg.upload, runId));
      checkStop();
      // ---- 7. open redirect
      for (const item of cfg.openRedirect ?? []) {
        add('open-redirect', `Open redirect: ${item.url}`, await probeOpenRedirect(session, item));
        checkStop();
      }
      // ---- 8. request forgery
      for (const item of cfg.csrf ?? []) {
        add('csrf', `Cross-site request forgery (CSRF): ${item.url}`, await probeCsrf(session, item, signedIn));
        checkStop();
      }
      // ---- 9. SQL injection (error strings and true/false comparison, no data extraction)
      for (const item of cfg.sql ?? []) {
        add('sql-injection', `SQL injection: ${item.name ?? item.url ?? JSON.stringify(item.body)}`, await probeSqlInjection(session, item));
        checkStop();
      }
      // ---- 10. access control (IDOR): needs a second account signed in through "loginB"
      let sessionB = null;
      if (cfg.loginB) {
        sessionB = new Session(baseUrl, { delayMs: cfg.delayMs ?? 0, defaultHeaders: DEFAULT_HEADERS });
        const rB = await login(sessionB, cfg.loginB, isHttps);
        add('session', 'Sign-in of account B', rB.items);
        if (!rB.signedIn) sessionB = null;
        checkStop();
      }
      for (const item of cfg.idor ?? []) {
        add('idor', `Access control: ${item.name}`, await probeIdor(session, sessionB, item));
        checkStop();
      }
    }
  } catch (e) {
    if (!(e instanceof Stopped)) throw e;
    stopped = true;
  }
  return { baseUrl, runId, groups, counts: countLevels(groups), stopped };
}
