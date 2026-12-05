// HTTP calls with Node's built-in fetch. Keeps session cookies and headers, no external libraries.

const lowerKeys = (o = {}) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k.toLowerCase(), v]));

async function readBody(res, limit) {
  if (!limit || !res.body) return Buffer.from(await res.arrayBuffer());
  const chunks = [];
  let size = 0;
  const reader = res.body.getReader();
  while (size < limit) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(Buffer.from(value));
    size += value.length;
  }
  await reader.cancel().catch(() => {});
  return Buffer.concat(chunks).subarray(0, limit);
}

export class Session {
  constructor(base, { delayMs = 0, defaultHeaders = {} } = {}) {
    this.base = base.replace(/\/+$/, '');
    this.cookies = new Map();
    this.delayMs = delayMs;
    this.defaultHeaders = lowerKeys(defaultHeaders);
    // Headers that carry credentials (Authorization, CSRF token...).
    this.sessionHeaders = {};
    // Session cookies and headers are only sent to origins in this set.
    this.trustedOrigins = new Set([new URL(this.base).origin]);
  }

  cookieHeader() {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ');
  }

  setSessionHeader(name, value) {
    this.sessionHeaders[name.toLowerCase()] = value;
  }

  /**
   * Request a path or URL. options: { method, body (JSON), form, rawBody, headers, origin, followRedirects,
   * noCookies (act as a visitor who is not signed in), noToken (send cookies but no session headers),
   * noStoreCookies, limit (maximum bytes to read) }
   */
  async request(path, options = {}) {
    const url = /^https?:\/\//i.test(path) ? path : this.base + path;
    const trusted = this.trustedOrigins.has(new URL(url).origin);
    const sendSession = trusted && !options.noCookies;
    const headers = { ...this.defaultHeaders, ...(sendSession && !options.noToken ? this.sessionHeaders : {}), ...lowerKeys(options.headers) };
    if (sendSession && this.cookies.size) headers.cookie = this.cookieHeader();
    if (options.origin !== undefined) headers.origin = options.origin;
    else if (options.method && options.method !== 'GET' && !headers.origin) headers.origin = new URL(this.base).origin;
    let body = options.rawBody;
    if (body === undefined && options.form !== undefined) {
      body = new URLSearchParams(options.form).toString();
      headers['content-type'] ??= 'application/x-www-form-urlencoded';
    }
    if (body === undefined && options.body !== undefined) {
      body = JSON.stringify(options.body);
      headers['content-type'] ??= 'application/json';
    }
    if (this.delayMs) await new Promise((r) => setTimeout(r, this.delayMs));
    const res = await fetch(url, {
      method: options.method ?? 'GET',
      headers,
      body,
      redirect: options.followRedirects ? 'follow' : 'manual',
      signal: AbortSignal.timeout(20_000),
    });
    const setCookie = res.headers.getSetCookie?.() ?? [];
    if (trusted && !options.noStoreCookies) {
      for (const c of setCookie) {
        const [kv] = c.split(';');
        const i = kv.indexOf('=');
        const name = kv.slice(0, i).trim();
        const value = kv.slice(i + 1).trim();
        if (!value || /max-age=0/i.test(c)) this.cookies.delete(name);
        else this.cookies.set(name, value);
      }
    }
    const buf = await readBody(res, options.limit);
    const resHeaders = Object.fromEntries(res.headers.entries());
    const contentType = String(resHeaders['content-type'] ?? '');
    let json = null;
    if (/json/i.test(contentType)) {
      try {
        json = JSON.parse(buf.toString('utf8'));
      } catch {
        json = null;
      }
    }
    return { url, status: res.status, headers: resHeaders, setCookie, contentType, buf, text: buf.toString('utf8'), json };
  }
}

/** Replace every {{NAME}} (and ${ENV_VAR}) in a nested value. */
export function fill(value, table, { env = true } = {}) {
  if (typeof value === 'string') {
    let s = value;
    for (const [k, v] of Object.entries(table)) s = s.split(`{{${k}}}`).join(v);
    if (env) s = s.replace(/\$\{([A-Z0-9_]+)\}/g, (_, name) => process.env[name] ?? '');
    return s;
  }
  if (Array.isArray(value)) return value.map((x) => fill(x, table, { env }));
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, fill(v, table, { env })]));
  return value;
}

/**
 * Replace every ${NAME} in a nested value with table[NAME], falling back to the environment variable.
 * Used when secrets (passwords, tokens) are supplied at run time instead of through environment variables;
 * process.env is never modified.
 */
export function resolveVars(value, table = {}) {
  if (typeof value === 'string') {
    return value.replace(/\$\{([A-Z0-9_]+)\}/g, (_, name) => (Object.hasOwn(table, name) && table[name] !== '' ? String(table[name]) : (process.env[name] ?? '')));
  }
  if (Array.isArray(value)) return value.map((x) => resolveVars(x, table));
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, resolveVars(v, table)]));
  return value;
}

/** Read a value by a dotted path such as "a.b.0.c". */
export function getPath(obj, path) {
  return String(path)
    .split('.')
    .reduce((o, k) => (o == null ? undefined : o[k]), obj);
}
