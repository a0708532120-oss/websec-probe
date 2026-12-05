// Site discovery: look at a small, same-origin slice of a site to suggest a starting config, so a first-time
// user only has to give a base URL. Every request here is a plain GET, with no session cookie, no form submitted
// and no payload sent: discovery only reads what is already public. The suggestions it produces still need the
// user's review before a run, because a guessed field name can be wrong and no scan can know a real password.

import { Session } from './http.mjs';

const COMMON_PATHS = ['/', '/login', '/signin', '/sign-in', '/search'];
const MAX_PAGES = 12;
const MAX_QUEUE = MAX_PAGES * 3;
const READ_LIMIT = 256 * 1024;
const TIME_BUDGET_MS = 45_000;
const TEXT_TYPES = new Set(['text', 'textarea', 'email', 'search', 'tel', 'url']);

function extractLinks(html, pageUrl, origin) {
  const links = new Set();
  for (const m of html.matchAll(/<a\b[^>]*\bhref\s*=\s*["']([^"'#][^"']*)["']/gi)) {
    let u;
    try {
      u = new URL(m[1], pageUrl);
    } catch {
      continue;
    }
    if (u.origin === origin) links.add(u.pathname + u.search);
  }
  return links;
}

function extractForms(html, pageUrl, origin) {
  const forms = [];
  for (const m of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const action = /\baction\s*=\s*["']([^"']*)["']/i.exec(m[1])?.[1] ?? '';
    const method = (/\bmethod\s*=\s*["']([^"']*)["']/i.exec(m[1])?.[1] ?? 'GET').toUpperCase();
    let actionUrl;
    try {
      actionUrl = new URL(action || pageUrl, pageUrl);
    } catch {
      continue;
    }
    if (actionUrl.origin !== origin) continue;
    const fields = [];
    for (const im of m[2].matchAll(/<input\b([^>]*)>/gi)) {
      const name = /\bname\s*=\s*["']([^"']+)["']/i.exec(im[1])?.[1];
      if (!name) continue;
      fields.push({ name, type: (/\btype\s*=\s*["']([^"']+)["']/i.exec(im[1])?.[1] ?? 'text').toLowerCase() });
    }
    for (const tm of m[2].matchAll(/<textarea\b([^>]*)>/gi)) {
      const name = /\bname\s*=\s*["']([^"']+)["']/i.exec(tm[1])?.[1];
      if (name) fields.push({ name, type: 'textarea' });
    }
    if (fields.length) forms.push({ action: actionUrl.pathname + actionUrl.search, method, fields, foundOn: new URL(pageUrl).pathname });
  }
  return forms;
}

/**
 * Crawl a handful of same-origin pages starting from baseUrl. GET only, no cookie is sent or kept, nothing is
 * submitted. Stops at maxPages requests or after a time budget, whichever comes first.
 * Returns { pages, queryPages, forms, errors }.
 */
export async function discoverSite(baseUrl, { maxPages = MAX_PAGES } = {}) {
  const origin = new URL(baseUrl).origin;
  const session = new Session(baseUrl);
  const seen = new Set();
  const queue = [...COMMON_PATHS];
  const pages = new Set();
  const queryPages = new Set();
  const forms = [];
  const errors = [];
  const deadline = Date.now() + TIME_BUDGET_MS;
  let fetched = 0;
  while (queue.length && fetched < maxPages && Date.now() < deadline) {
    const reqPath = queue.shift();
    if (seen.has(reqPath)) continue;
    seen.add(reqPath);
    let res;
    try {
      res = await session.request(reqPath, { followRedirects: true, noCookies: true, noStoreCookies: true, limit: READ_LIMIT });
    } catch (e) {
      errors.push({ path: reqPath, message: e.message });
      continue;
    }
    fetched++;
    if (res.status >= 400 || !/html/i.test(res.contentType)) continue;
    pages.add(new URL(res.url).pathname || '/');
    for (const link of extractLinks(res.text, res.url, origin)) {
      if (link.includes('?')) {
        queryPages.add(link);
        continue;
      }
      pages.add(link || '/');
      if (!seen.has(link) && queue.length < MAX_QUEUE) queue.push(link);
    }
    for (const f of extractForms(res.text, res.url, origin)) forms.push(f);
  }
  return { pages: [...pages].sort(), queryPages: [...queryPages].sort(), forms, errors };
}

const isLoginForm = (form) => form.fields.some((f) => f.type === 'password');
const editableFields = (form) => form.fields.filter((f) => TEXT_TYPES.has(f.type));

/** Build a URL with "{{PAYLOAD}}" in place of the first query parameter's value, without re-encoding it. */
function toPayloadUrl(queryPage) {
  const i = queryPage.indexOf('?');
  if (i < 0) return null;
  const path = queryPage.slice(0, i);
  const pairs = queryPage.slice(i + 1).split('&').filter(Boolean);
  if (!pairs.length) return null;
  const eq = pairs[0].indexOf('=');
  const key = eq < 0 ? pairs[0] : pairs[0].slice(0, eq);
  pairs[0] = `${key}={{PAYLOAD}}`;
  return `${path}?${pairs.join('&')}`;
}

/**
 * Turn a discoverSite() result into a starting config, plus a list of notes for the user. Every part of the
 * config is a guess: review it before running, especially the sign-in fields and any field name in a form body.
 */
export function suggestConfig(discovery, baseUrl) {
  const config = { name: new URL(baseUrl).hostname, baseUrl };
  const notes = [];

  const pages = discovery.pages.length ? discovery.pages.slice(0, 10) : [];
  if (!pages.includes('/')) pages.unshift('/');
  pages.push('/__wsp-no-such-page__');
  config.pages = [...new Set(pages)];

  const apiPaths = [...discovery.pages, ...discovery.queryPages].filter((p) => p.includes('/api/')).map((p) => p.split('?')[0]);
  if (apiPaths.length) config.cors = [...new Set(apiPaths)].slice(0, 5);

  const loginForm = discovery.forms.find(isLoginForm);
  if (loginForm) {
    const passField = loginForm.fields.find((f) => f.type === 'password');
    const userField = editableFields(loginForm).find((f) => f !== passField);
    const body = { [passField.name]: '${WSP_PASS}' };
    if (userField) body[userField.name] = '${WSP_USER}';
    config.login = { url: loginForm.action, method: loginForm.method === 'GET' ? 'POST' : loginForm.method, format: 'form', body };
    notes.push(`Found a sign-in form at ${loginForm.action}. Add a test username and password (set them when you run, or save them in environment variables) before running.`);
  } else {
    notes.push('No sign-in form was found. CSRF, access control and pages behind a login will not be tested unless you add a sign-in by hand.');
  }

  const otherForms = discovery.forms.filter((f) => !isLoginForm(f) && f.method === 'POST' && editableFields(f).length > 0).slice(0, 5);
  if (otherForms.length) {
    config.storedXss = otherForms.map((f, i) => {
      const fields = editableFields(f);
      const body = Object.fromEntries(fields.map((field, j) => [field.name, j === 0 ? '{{PAYLOAD}}' : 'test']));
      return { name: `form at ${f.action}${i ? ` (${i + 1})` : ''}`, method: f.method, url: f.action, body, readBack: [{ url: f.foundOn || '/' }] };
    });
    config.csrf = otherForms.map((f) => ({ url: f.action, method: f.method, body: Object.fromEntries(editableFields(f).map((field) => [field.name, 'test'])) }));
    notes.push(`Found ${otherForms.length} form(s) that submit data, used for stored XSS and CSRF. Check the field names guessed for each: a wrong name turns the check into SKIP instead of a real test.`);
  }

  const payloadUrls = [...new Set(discovery.queryPages.map(toPayloadUrl).filter(Boolean))].slice(0, 5);
  if (payloadUrls.length) {
    config.reflectedXss = payloadUrls.map((url) => ({ url }));
    config.sql = payloadUrls.map((url, i) => ({ name: `query parameter${i ? ` (${i + 1})` : ''}`, url }));
    notes.push(`Found ${payloadUrls.length} URL(s) with a query parameter, used for reflected XSS and SQL injection.`);
  } else {
    notes.push('No URL with a query parameter was found. Reflected XSS and SQL injection need one to test; add one by hand if the application has it.');
  }

  config.ports = {};
  notes.push('Open ports are added to the check list. On a public address the form below asks for a separate confirmation before that check runs.');

  if (!discovery.forms.length && !discovery.queryPages.length) {
    notes.push('Very little was found to test automatically. An application that builds its screens with JavaScript often looks empty to this scan: add input points and query URLs by hand, or use the browser check described in the README.');
  }
  notes.push("Access control (IDOR) and malicious upload need a second test account or an upload address, which a scan cannot guess. Add them by hand if the application has them, in the matching check's fields.");

  return { config, notes };
}
