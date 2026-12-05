// CORS check: can a page on a foreign origin read the application's responses? Sends only GET and OPTIONS.

import { FAIL, PASS, SKIP, WARN } from './levels.mjs';

/** Judge the CORS headers of one response to a request carrying Origin = origin. Returns null when there is no issue. */
export function assessCors(headers, origin) {
  const allowed = String(headers['access-control-allow-origin'] ?? '').trim();
  const withCredentials = String(headers['access-control-allow-credentials'] ?? '').trim().toLowerCase() === 'true';
  if (!allowed) return null;
  if (allowed === origin || (allowed === 'null' && withCredentials)) {
    return withCredentials
      ? { level: FAIL, message: `accepts foreign origin "${allowed}" with Allow-Credentials: a foreign page can read the signed-in user's data` }
      : { level: WARN, message: `accepts foreign origin "${allowed}" (without cookies): a foreign page can read public responses` };
  }
  if (allowed === '*') {
    return withCredentials
      ? { level: WARN, message: 'Allow-Origin * with Allow-Credentials: browsers reject this combination, the configuration is wrong' }
      : { level: WARN, message: 'Allow-Origin *: any page can read responses sent without cookies. Use it only for public data' };
  }
  return null; // only one fixed origin chosen by the server is allowed
}

export async function probeCors(session, url) {
  const host = new URL(session.base).hostname;
  // A foreign origin, the "null" origin, and two look-alike names that catch prefix or suffix matching bugs.
  const origins = ['https://evil.example', 'null', `https://${host}.evil.example`, `https://evil-${host}`];
  const found = [];
  let calls = 0;
  let lastError = '';
  for (const origin of origins) {
    for (const method of ['GET', 'OPTIONS']) {
      try {
        const res = await session.request(url, {
          method,
          origin,
          noStoreCookies: true,
          headers: method === 'OPTIONS' ? { 'access-control-request-method': 'PUT' } : {},
        });
        calls++;
        const verdict = assessCors(res.headers, origin);
        if (verdict) found.push({ ...verdict, origin });
      } catch (e) {
        lastError = e.message;
      }
    }
  }
  if (!calls) return { level: SKIP, message: `${url}: request failed (${lastError})` };
  if (!found.length) return { level: PASS, message: `${url}: foreign origins cannot read responses` };
  const worst = found.find((x) => x.level === FAIL) ?? found[0];
  const hit = [...new Set(found.filter((x) => x.level === worst.level).map((x) => x.origin))];
  return { level: worst.level, message: `${url}: ${worst.message}. Origins tried and accepted: ${hit.join(', ')}` };
}
