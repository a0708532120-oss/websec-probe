// Flexible sign-in: call an API (JSON or form), reuse an existing cookie or token, fetch a CSRF token.
// Cookie, token and password values are never printed.

import { checkCookies } from './check-headers.mjs';
import { fill, getPath } from './http.mjs';
import { PASS, WARN } from './levels.mjs';

/** Read a CSRF token from a cookie, JSON or HTML of a page. */
async function fetchCsrfToken(session, c) {
  const res = await session.request(fill(c.url, {}), { followRedirects: true });
  if (c.fromCookie) {
    const v = session.cookies.get(c.fromCookie);
    if (!v) return undefined;
    try {
      return decodeURIComponent(v);
    } catch {
      return v;
    }
  }
  if (c.fromJson) return getPath(res.json, c.fromJson);
  if (c.fromHtml) return res.text.match(new RegExp(c.fromHtml))?.[1];
  return undefined;
}

const setToken = (session, token) => session.setSessionHeader('authorization', /^(bearer|basic|token)\s/i.test(token) ? token : `Bearer ${token}`);

/** Returns { signedIn, items } following the "login" key of the config. */
export async function login(session, cfg, isHttps) {
  const items = [];
  const warn = (message) => items.push({ level: WARN, message });
  let hasToken = false;
  let call = null; // null: no sign-in request in the config

  for (const [name, value] of Object.entries(fill(cfg.headers ?? {}, {}))) {
    session.setSessionHeader(name, value);
    hasToken = true;
  }

  if (cfg.cookie !== undefined) {
    const raw = fill(cfg.cookie, {});
    let count = 0;
    for (const pair of raw.split(';')) {
      const i = pair.indexOf('=');
      if (i < 1) continue;
      session.cookies.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
      count++;
    }
    if (!count) warn('"cookie" is empty or not in "name=value" form (is the environment variable set?)');
  }

  if (cfg.token !== undefined) {
    const token = fill(cfg.token, {}).trim();
    if (token) {
      setToken(session, token);
      hasToken = true;
    } else warn('"token" is empty (is the environment variable set?)');
  }

  try {
    if (cfg.url) {
      const url = fill(cfg.url, {});
      if (/^https?:\/\//i.test(url)) session.trustedOrigins.add(new URL(url).origin);
      const body = fill(cfg.body ?? {}, {});
      const headers = {};
      if (cfg.csrf) {
        const token = await fetchCsrfToken(session, cfg.csrf);
        if (!token) warn('could not get a CSRF token before signing in');
        else {
          if (cfg.csrf.header) headers[cfg.csrf.header] = token;
          if (cfg.csrf.field) body[cfg.csrf.field] = token;
        }
      }
      const asForm = cfg.format === 'form';
      const res = await session.request(url, { method: cfg.method ?? 'POST', body: asForm ? undefined : body, form: asForm ? body : undefined, headers });
      items.push(...checkCookies(res.setCookie, isHttps));
      if (cfg.tokenFromJson) {
        const token = getPath(res.json, cfg.tokenFromJson);
        if (typeof token === 'string' && token) {
          setToken(session, token);
          hasToken = true;
        } else warn(`the sign-in response has no token at "${cfg.tokenFromJson}"`);
      }
      call = { status: res.status, ok: res.status < 400 && (session.cookies.size > 0 || hasToken) };
      // CSRF tokens often change after sign-in: fetch it again and send it with later requests.
      if (call.ok && cfg.csrf?.header) {
        const token = await fetchCsrfToken(session, cfg.csrf);
        if (token) session.setSessionHeader(cfg.csrf.header, token);
        else warn('could not get a CSRF token after signing in; later write requests may be refused');
      }
    }

    const hasCredentials = session.cookies.size > 0 || hasToken;
    let signedIn;
    let message;
    if (cfg.verify) {
      const path = fill(cfg.verify, {});
      const res = await session.request(path, {});
      signedIn = hasCredentials && res.status >= 200 && res.status < 300;
      message = signedIn ? `session is valid: ${path} returned ${res.status}` : `session is not usable: ${path} returned ${res.status}`;
    } else if (call) {
      signedIn = call.ok;
      message = signedIn ? `signed in (${call.status})` : `sign-in failed (${call.status})`;
    } else {
      signedIn = hasCredentials;
      message = signedIn ? 'using the given cookie or token, not verified (add "verify" to check it)' : 'no cookie or token to use';
    }
    items.unshift({ level: signedIn ? PASS : WARN, message: signedIn ? message : `${message}; steps that need a session will be skipped` });
    return { signedIn, items };
  } catch (e) {
    warn(`request failed: ${e.message}`);
    return { signedIn: false, items };
  }
}
