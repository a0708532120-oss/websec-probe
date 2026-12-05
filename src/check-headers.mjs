// Response header checks: framing protection (clickjacking), CSP, and other protective headers.

import { FAIL, PASS, WARN } from './levels.mjs';

function parseCsp(csp) {
  const directives = {};
  for (const part of String(csp ?? '').split(';')) {
    const t = part.trim();
    if (!t) continue;
    const [name, ...values] = t.split(/\s+/);
    directives[name.toLowerCase()] = values;
  }
  return directives;
}

/** Clickjacking: can another site embed this page in a frame? */
export function checkFraming(headers) {
  const xfo = String(headers['x-frame-options'] ?? '').trim().toUpperCase();
  const csp = parseCsp(headers['content-security-policy']);
  const fa = csp['frame-ancestors'];
  if (fa) {
    const list = fa.map((x) => x.replace(/['"]/g, '').toLowerCase());
    if (list.length === 1 && list[0] === 'none') return { level: PASS, message: "frame-ancestors 'none': no site may embed the page" };
    if (list.includes('*') || list.some((x) => x === 'https:' || x === 'http:')) return { level: FAIL, message: `frame-ancestors is too broad: ${fa.join(' ')}` };
    if (list.length === 1 && list[0] === 'self') return { level: WARN, message: "frame-ancestors 'self': only the same site can embed the page. Use 'none' if no embedding is needed" };
    return { level: WARN, message: `frame-ancestors allows: ${fa.join(' ')}. Make sure only trusted sites are listed` };
  }
  if (xfo === 'DENY') return { level: PASS, message: 'X-Frame-Options: DENY' };
  if (xfo === 'SAMEORIGIN') return { level: WARN, message: 'X-Frame-Options: SAMEORIGIN: only the same origin can embed the page' };
  if (xfo) return { level: FAIL, message: `X-Frame-Options "${xfo}" has no effect in modern browsers, and there is no frame-ancestors` };
  return { level: FAIL, message: 'No X-Frame-Options and no frame-ancestors: any site can embed the page in a frame' };
}

/** CSP: does it stop scripts injected through user content from running? */
export function checkCsp(headers, isHtml) {
  const raw = headers['content-security-policy'];
  if (!raw) return [{ level: isHtml ? FAIL : WARN, message: 'No Content-Security-Policy: if code can be injected, scripts run freely' }];
  const csp = parseCsp(raw);
  const results = [];
  const script = csp['script-src'] ?? csp['default-src'];
  if (!script) {
    results.push({ level: FAIL, message: 'CSP has neither script-src nor default-src: scripts are not restricted' });
  } else {
    const list = script.map((x) => x.toLowerCase());
    const hasNonce = list.some((x) => x.startsWith("'nonce-") || x.startsWith("'sha"));
    if (list.includes("'unsafe-inline'") && !hasNonce) results.push({ level: FAIL, message: "script-src has 'unsafe-inline': inline scripts run, so CSP barely helps against XSS" });
    if (list.includes("'unsafe-eval'")) results.push({ level: WARN, message: "script-src has 'unsafe-eval': eval() is allowed" });
    if (list.includes('*') || list.includes('https:') || list.includes('http:') || list.includes('data:')) results.push({ level: FAIL, message: `script-src is too broad (${script.join(' ')}): scripts load from any source` });
    if (!results.length) results.push({ level: PASS, message: `script-src: ${script.join(' ')}` });
  }
  if (!csp['object-src'] && !csp['default-src']) results.push({ level: WARN, message: "Missing object-src 'none'" });
  else if (csp['object-src'] && !csp['object-src'].includes("'none'")) results.push({ level: WARN, message: `object-src ${csp['object-src'].join(' ')}: should be 'none'` });
  if (!csp['base-uri']) results.push({ level: WARN, message: "Missing base-uri 'self' or 'none': an attacker can change the base URL" });
  return results;
}

/** Remaining protective headers. */
export function checkOtherHeaders(headers, isHttps) {
  const results = [];
  const nosniff = String(headers['x-content-type-options'] ?? '').toLowerCase();
  results.push(nosniff === 'nosniff' ? { level: PASS, message: 'X-Content-Type-Options: nosniff' } : { level: WARN, message: 'Missing X-Content-Type-Options: nosniff: browsers may guess the type and run a file as script' });
  results.push(headers['referrer-policy'] ? { level: PASS, message: `Referrer-Policy: ${headers['referrer-policy']}` } : { level: WARN, message: 'Missing Referrer-Policy' });
  if (isHttps) results.push(headers['strict-transport-security'] ? { level: PASS, message: 'Strict-Transport-Security present' } : { level: WARN, message: 'Missing Strict-Transport-Security (HSTS)' });
  return results;
}

/** Session cookie flags. */
export function checkCookies(setCookie, isHttps) {
  const results = [];
  for (const c of setCookie) {
    // A cookie being cleared (empty value, expires now) carries no data and needs no protective flags.
    const [kv0] = c.split(';');
    if (!kv0.split('=').slice(1).join('=').trim() || /max-age=0/i.test(c) || /expires=[^;]*1970/i.test(c)) continue;
    const name = c.split('=')[0];
    const lower = c.toLowerCase();
    const missing = [];
    if (!lower.includes('httponly')) missing.push('HttpOnly (scripts can steal the cookie)');
    if (isHttps && !/;\s*secure/.test(lower)) missing.push('Secure (cookie travels over unencrypted connections)');
    if (!/samesite=(lax|strict)/.test(lower)) missing.push('SameSite=Lax or Strict (open to cross-site request forgery)');
    results.push(missing.length ? { level: FAIL, message: `Cookie "${name}" is missing ${missing.join('; ')}` } : { level: PASS, message: `Cookie "${name}": HttpOnly${isHttps ? ', Secure' : ''}, SameSite` });
  }
  return results;
}
