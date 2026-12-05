// Attack probes: XSS (stored and reflected), open redirect, cross-site request forgery (CSRF), malicious upload.

import { fill, getPath } from './http.mjs';
import { FAIL, PASS, SKIP, WARN } from './levels.mjs';

/** XSS payloads. {{ID}} is replaced by the run's own marker so it can be found again in responses. */
export const PAYLOADS = [
  { name: 'script tag', value: '<script>window.__wsp="{{ID}}"</script>' },
  { name: 'broken image + onerror', value: '<img src=x onerror="window.__wsp=\'{{ID}}\'">' },
  { name: 'svg onload', value: '"><svg/onload=window.__wsp="{{ID}}">' },
  { name: 'javascript: link', value: '<a href="javascript:window.__wsp=\'{{ID}}\'">{{ID}}</a>' },
  { name: 'iframe srcdoc', value: '<iframe srcdoc="<script>parent.__wsp=\'{{ID}}\'</script>"></iframe>' },
  { name: 'attribute quote break-out', value: '" onmouseover="window.__wsp=\'{{ID}}\'" x="' },
  { name: 'script string break-out', value: "';window.__wsp='{{ID}}';//" },
  { name: 'client-side template', value: '{{constructor.constructor("window.__wsp=1")()}}' },
];

const appearsRaw = (text, payload) => text.includes(payload);
const appearsEscaped = (text, payload) => text.includes(payload.replace(/&/g, '&amp;').replace(/</g, '&lt;')) || text.includes(encodeURIComponent(payload));

/** Classify a response that contains a payload. Returns { level, message }, or null when it does not contain it. */
function assessResponse(res, payload, label) {
  const raw = appearsRaw(res.text, payload);
  // Valid JSON escapes strings with \" so compare against the decoded value.
  let inJson = false;
  if (res.json !== null) inJson = JSON.stringify(res.json).includes(JSON.stringify(payload).slice(1, -1));
  if (!raw && !inJson) return null;
  const isHtml = /html|xml/i.test(res.contentType);
  const nosniff = String(res.headers['x-content-type-options'] ?? '').toLowerCase() === 'nosniff';
  if (isHtml && raw) return { level: FAIL, message: `${label}: the payload appears UNESCAPED in an HTML page (${res.contentType}). The browser will run it` };
  if (/json/i.test(res.contentType)) {
    return nosniff
      ? { level: PASS, message: `${label}: stored and returned verbatim in JSON (${res.contentType}, nosniff). Safe as long as the UI renders it with textContent or an auto-escaping framework` }
      : { level: WARN, message: `${label}: JSON without X-Content-Type-Options: nosniff, older browsers may sniff it as HTML` };
  }
  if (!res.contentType || /text\/plain|octet/i.test(res.contentType)) return { level: nosniff ? PASS : WARN, message: `${label}: response type ${res.contentType || 'unknown'}${nosniff ? '' : ', missing nosniff'}` };
  return { level: WARN, message: `${label}: the payload is in a ${res.contentType} response, check how it is displayed` };
}

/** Stored XSS: send payloads into a user input, then read them back. */
export async function probeStoredXss(session, input, runId) {
  const results = [];
  for (const p of PAYLOADS) {
    const payload = p.value.split('{{ID}}').join(runId);
    const table = { PAYLOAD: payload, ID: runId };
    let sent;
    try {
      sent = await session.request(fill(input.url, table, {}), {
        method: input.method ?? 'POST',
        body: input.body === undefined ? undefined : fill(input.body, table),
        headers: input.headers ? fill(input.headers, table) : undefined,
      });
    } catch (e) {
      results.push({ level: SKIP, message: `${input.name} / ${p.name}: could not send (${e.message})` });
      continue;
    }
    if (sent.status >= 500) {
      results.push({ level: WARN, message: `${input.name} / ${p.name}: server error ${sent.status} on the payload (input handling should be more robust)` });
      continue;
    }
    const responses = [{ label: `response of ${input.name}`, res: sent }];
    for (const rb of input.readBack ?? []) {
      try {
        responses.push({ label: `read back ${rb.url}`, res: await session.request(fill(rb.url, table, {}), { method: rb.method ?? 'GET' }) });
      } catch {
        // read-back failed: ignore
      }
    }
    let seen = false;
    for (const { label, res } of responses) {
      const verdict = assessResponse(res, payload, `${input.name} / ${p.name} / ${label}`);
      if (verdict) {
        results.push(verdict);
        seen = true;
      }
    }
    if (!seen) {
      const refused = sent.status >= 400;
      results.push({ level: PASS, message: `${input.name} / ${p.name}: ${refused ? `refused (${sent.status})` : 'payload not found in responses (removed or not stored)'}` });
    }
  }
  return results;
}

/** Reflected XSS: is a payload in the URL printed back verbatim into the page? */
export async function probeReflectedXss(session, item, runId) {
  const results = [];
  for (const p of PAYLOADS) {
    const payload = p.value.split('{{ID}}').join(runId);
    const url = fill(item.url, { PAYLOAD: encodeURIComponent(payload), ID: runId }, {});
    let res;
    try {
      res = await session.request(url, { followRedirects: true });
    } catch (e) {
      results.push({ level: SKIP, message: `${item.url} / ${p.name}: request failed (${e.message})` });
      continue;
    }
    if (/html|xml/i.test(res.contentType) && appearsRaw(res.text, payload)) results.push({ level: FAIL, message: `${item.url} / ${p.name}: the payload is reflected UNESCAPED into an HTML page (reflected XSS)` });
    else if (appearsEscaped(res.text, payload)) results.push({ level: PASS, message: `${item.url} / ${p.name}: correctly escaped when printed back` });
    else results.push({ level: PASS, message: `${item.url} / ${p.name}: not printed back into the page` });
  }
  return results;
}

const FOREIGN_HOST = 'evil.example';

/**
 * Judge a redirect response. Resolves Location the way a browser does (`//host` and `/\host` go to another host,
 * the part before @ is only a user name) and then compares host names, never string prefixes.
 */
export function assessRedirect(status, location, requestUrl) {
  const loc = String(location ?? '');
  if (!(status >= 300 && status < 400) || !loc) return { level: PASS, message: `no redirect (${status})` };
  let target;
  try {
    target = new URL(loc, requestUrl);
  } catch {
    return { level: WARN, message: `Location could not be resolved: ${loc}` };
  }
  if (target.protocol !== 'http:' && target.protocol !== 'https:') return { level: FAIL, message: `redirects to ${loc} (scheme ${target.protocol})` };
  const host = target.hostname.replace(/\.$/, '');
  if (host === FOREIGN_HOST || host.endsWith('.' + FOREIGN_HOST)) return { level: FAIL, message: `redirects to ${loc} (sends the user to foreign host ${target.host})` };
  if (target.host !== new URL(requestUrl).host) return { level: PASS, message: `goes to host ${target.host}, not the test target` };
  return { level: PASS, message: `goes to ${loc} (stays on the same host)` };
}

/** Open redirect: does the target parameter send users to a foreign site? */
export async function probeOpenRedirect(session, item) {
  const results = [];
  const host = new URL(session.base).host;
  const targets = [`https://${FOREIGN_HOST}`, `//${FOREIGN_HOST}`, `/\\${FOREIGN_HOST}`, 'javascript:alert(1)', `https://${host}@${FOREIGN_HOST}`];
  for (const t of targets) {
    let res;
    try {
      res = await session.request(fill(item.url, { URL: encodeURIComponent(t) }, {}), {});
    } catch (e) {
      results.push({ level: SKIP, message: `${item.url} / ${t}: ${e.message}` });
      continue;
    }
    const verdict = assessRedirect(res.status, res.headers.location, res.url);
    results.push({ level: verdict.level, message: `${item.url} / ${t}: ${verdict.message}` });
  }
  return results;
}

/** CSRF: a state-changing request from a foreign origin must be refused. Needs a signed-in session. */
export async function probeCsrf(session, item, signedIn) {
  if (!signedIn) return [{ level: SKIP, message: `${item.url}: configure "login" to test request forgery with a session cookie` }];
  if (!session.cookies.size) return [{ level: SKIP, message: `${item.url}: the session uses a token header, which browsers do not send automatically from a foreign page, so CSRF does not apply` }];
  const results = [];
  for (const origin of ['https://evil.example', 'null']) {
    let res;
    try {
      res = await session.request(item.url, { method: item.method ?? 'POST', body: item.body ?? {}, origin, noToken: true });
    } catch (e) {
      results.push({ level: SKIP, message: `${item.url} / Origin ${origin}: ${e.message}` });
      continue;
    }
    const accepted = res.status >= 200 && res.status < 300;
    results.push(
      accepted
        ? { level: FAIL, message: `${item.method ?? 'POST'} ${item.url} with Origin ${origin} is still accepted (${res.status}): a foreign page can forge the request` }
        : { level: PASS, message: `${item.url} with Origin ${origin}: refused (${res.status})` },
    );
  }
  return results;
}

/** Malicious upload: upload files, then download them again. They must not be served as runnable pages. */
export async function probeUpload(session, cfg, runId) {
  const results = [];
  const SAMPLES = [
    { name: 'page.html', type: 'text/html', content: '<html><script>window.__wsp="' + runId + '"</script></html>' },
    { name: 'image.svg', type: 'image/svg+xml', content: '<svg xmlns="http://www.w3.org/2000/svg" onload="window.__wsp=1"><script>window.__wsp=1</script></svg>' },
    { name: '<img src=x onerror=alert(1)>.txt', type: 'text/plain', content: 'hello' },
    { name: 'x.html.png', type: 'image/png', content: '<html><script>1</script></html>' },
  ];
  for (const s of SAMPLES) {
    const boundary = '----wsp' + Math.random().toString(16).slice(2);
    const parts = [];
    for (const [k, v] of Object.entries(fill(cfg.extraFields ?? {}, { ID: runId }))) parts.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`));
    parts.push(
      Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${cfg.fileField ?? 'file'}"; filename="${s.name.replace(/"/g, '')}"\r\nContent-Type: ${s.type}\r\n\r\n`),
      Buffer.from(s.content),
      Buffer.from(`\r\n--${boundary}--\r\n`),
    );
    let sent;
    try {
      sent = await session.request(fill(cfg.url, { ID: runId }), { method: 'POST', rawBody: Buffer.concat(parts), headers: { 'content-type': `multipart/form-data; boundary=${boundary}` } });
    } catch (e) {
      results.push({ level: SKIP, message: `upload ${s.name}: ${e.message}` });
      continue;
    }
    if (sent.status >= 400) {
      results.push({ level: PASS, message: `upload ${s.name}: refused (${sent.status})` });
      continue;
    }
    const fileId = getPath(sent.json, cfg.idPath ?? 'id');
    if (!fileId) {
      results.push({ level: SKIP, message: `upload ${s.name}: accepted but no file id found at "${cfg.idPath ?? 'id'}"` });
      continue;
    }
    const dl = await session.request(fill(cfg.downloadUrl, { ID: String(fileId) }, {}), {});
    const type = dl.contentType;
    const nosniff = String(dl.headers['x-content-type-options'] ?? '').toLowerCase() === 'nosniff';
    const disposition = String(dl.headers['content-disposition'] ?? '');
    const dangerous = /html|xml|javascript|svg/i.test(type);
    if (dangerous && !/^attachment/i.test(disposition)) results.push({ level: FAIL, message: `upload ${JSON.stringify(s.name)}: downloaded as ${type} and opened inline by the browser: scripts run in the application's origin` });
    else if (/[\r\n]/.test(Object.values(dl.headers).join('')) || dl.headers['x-evil']) results.push({ level: FAIL, message: `upload ${JSON.stringify(s.name)}: the file name injects a response header` });
    else results.push({ level: nosniff ? PASS : WARN, message: `upload ${JSON.stringify(s.name)}: served as ${type || 'unknown'}${/^attachment/i.test(disposition) ? ', forced download' : ''}${nosniff ? ', nosniff' : ', missing nosniff'}` });
  }
  return results;
}
