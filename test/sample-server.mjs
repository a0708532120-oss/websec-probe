// Two sample servers for the self-test:
//   - "vulnerable": has every flaw on purpose (reflected and stored XSS, frameable, no CSP, open redirect, no origin
//     check, HTML uploads served inline, open CORS, readable .env and .git, stack traces, source map, SQL built by
//     string concatenation, no ownership check on records).
//   - "safe": escapes output, sends protective headers, checks origin, forces downloads, uses bound parameters,
//     checks record ownership.
// There is no real SQL database here: "/search-sql" only imitates how a vulnerable or a safe application would
// answer, so the self-test gets a stable signal. Do NOT use this code in a real application.

import http from 'node:http';

const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (d) => chunks.push(d));
    req.on('end', () => resolve(Buffer.concat(chunks)));
  });
}

export function startSample(kind, port) {
  const safe = kind === 'safe';
  const comments = [];
  const files = new Map();
  const records = new Map();
  let recordCount = 0;
  const PRODUCTS = ['pen', 'notebook', 'ruler'];
  const currentUser = (req) => /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1];
  const safeHeaders = safe
    ? {
        'x-frame-options': 'DENY',
        'content-security-policy': "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'same-origin',
      }
    : {};
  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://x');
    // Vulnerable server: CORS accepts any origin with cookies, and the software version leaks.
    const badHeaders = safe
      ? {}
      : {
          server: 'SampleServer/2.4.1',
          'x-powered-by': 'Sample',
          ...(req.headers.origin ? { 'access-control-allow-origin': req.headers.origin, 'access-control-allow-credentials': 'true' } : {}),
        };
    const send = (code, type, body, extra = {}) => {
      res.writeHead(code, { 'content-type': type, ...safeHeaders, ...badHeaders, ...extra });
      res.end(body);
    };
    // Exposed files (fake values, used to check that reports never copy their content).
    if (!safe && u.pathname === '/.env') return send(200, 'text/plain', 'DB_PASSWORD=fake-test-secret\n');
    if (!safe && u.pathname === '/.git/config') return send(200, 'text/plain', '[core]\n\trepositoryformatversion = 0\n');
    if (u.pathname === '/app.js') return send(200, 'text/javascript', '// sample front-end code\n');
    if (u.pathname === '/app.js.map') return safe ? send(404, 'text/plain', 'not found') : send(200, 'application/json', '{"version":3,"sources":["src/app.ts"],"mappings":""}');
    if (u.pathname === '/%E0%A4%A') {
      return safe ? send(400, 'text/plain', 'bad request') : send(500, 'text/html', '<pre>URIError: Failed to decode param<br> &nbsp; &nbsp;at handle (/srv/app/src/server.js:42:11)</pre>');
    }
    // Routes used to test the different sign-in modes.
    if (u.pathname === '/login-token' && req.method === 'POST') return send(200, 'application/json', '{"data":{"token":"sample-token"}}');
    if (u.pathname === '/csrf') return send(200, 'application/json', '{"token":"sample-csrf"}');
    if (u.pathname === '/login-form' && req.method === 'POST') {
      const form = new URLSearchParams((await readBody(req)).toString());
      if (req.headers['x-csrf-token'] !== 'sample-csrf' || form.get('user') !== 'a') return send(403, 'application/json', '{"error":"refused"}');
      return send(200, 'application/json', '{"ok":true}', { 'set-cookie': 'sid=abc; HttpOnly; SameSite=Lax; Path=/' });
    }
    if (u.pathname === '/private') {
      const allowed = req.headers.authorization === 'Bearer sample-token' || /(^|;\s*)sid=abc(;|$)/.test(req.headers.cookie ?? '');
      return send(allowed ? 200 : 401, 'application/json', JSON.stringify({ allowed }));
    }
    if (u.pathname === '/login' && req.method === 'POST') {
      let user = 'a';
      try {
        const b = JSON.parse((await readBody(req)).toString() || '{}');
        if (b.user) user = String(b.user);
      } catch {
        // empty or non-JSON body: use the default account
      }
      const v = encodeURIComponent(user);
      return send(200, 'application/json', '{"ok":true}', { 'set-cookie': safe ? `sid=${v}; HttpOnly; SameSite=Lax; Path=/` : `sid=${v}; Path=/` });
    }
    if (u.pathname === '/search') {
      const q = u.searchParams.get('q') ?? '';
      return send(200, 'text/html; charset=utf-8', `<h1>Results for ${safe ? esc(q) : q}</h1>`);
    }
    // Imitates a search that concatenates into SQL ("vulnerable") or uses bound parameters ("safe").
    if (u.pathname === '/search-sql') {
      const q = u.searchParams.get('q') ?? '';
      if (safe) return send(200, 'application/json', JSON.stringify({ results: PRODUCTS.filter((s) => s.includes(q)) }));
      if (/1=1|'1'='1|"1"="1/.test(q)) return send(200, 'application/json', JSON.stringify({ results: PRODUCTS }));
      if (/1=2|'1'='2|"1"="2/.test(q)) return send(200, 'application/json', JSON.stringify({ results: [] }));
      if (/['"\\]/.test(q)) {
        return send(500, 'text/plain', `You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '${q}'`);
      }
      return send(200, 'application/json', JSON.stringify({ results: PRODUCTS.filter((s) => s.includes(q)) }));
    }
    // Records: "vulnerable" returns them to anyone; "safe" only to their owner.
    if (u.pathname === '/records' && req.method === 'POST') {
      const user = currentUser(req);
      if (!user) return send(401, 'application/json', '{"error":"not signed in"}');
      const b = JSON.parse((await readBody(req)).toString() || '{}');
      const id = String(++recordCount);
      records.set(id, { owner: user, text: String(b.text ?? '') });
      return send(201, 'application/json', JSON.stringify({ id }));
    }
    if (u.pathname.startsWith('/records/') && req.method === 'GET') {
      const r = records.get(u.pathname.split('/').pop());
      if (!r) return send(404, 'application/json', '{"error":"not found"}');
      if (safe && currentUser(req) !== r.owner) return send(403, 'application/json', '{"error":"not yours"}');
      return send(200, 'application/json', JSON.stringify(r));
    }
    if (u.pathname === '/comments' && req.method === 'POST') {
      if (safe && req.headers.origin && req.headers.origin !== `http://127.0.0.1:${port}`) return send(403, 'application/json', '{"error":"origin"}');
      const b = JSON.parse((await readBody(req)).toString() || '{}');
      comments.push(String(b.text ?? ''));
      return send(201, 'application/json', JSON.stringify({ ok: true, text: b.text }));
    }
    if (u.pathname === '/comments' && req.method === 'GET') {
      if (safe) return send(200, 'application/json', JSON.stringify({ comments }));
      return send(200, 'text/html; charset=utf-8', `<ul>${comments.map((x) => `<li>${x}</li>`).join('')}</ul>`);
    }
    if (u.pathname === '/logout') {
      const next = u.searchParams.get('next') ?? '/';
      if (safe && !(next.startsWith('/') && !next.startsWith('//') && !next.startsWith('/\\'))) return send(302, 'text/plain', '', { location: '/' });
      return send(302, 'text/plain', '', { location: next });
    }
    if (u.pathname === '/upload' && req.method === 'POST') {
      const buf = await readBody(req);
      const m = buf.toString('latin1').match(/filename="([^"]*)"\r\nContent-Type: ([^\r\n]*)\r\n\r\n([\s\S]*)\r\n--/);
      const id = String(files.size + 1);
      files.set(id, { name: m?.[1] ?? 'file', type: m?.[2] ?? 'application/octet-stream', content: Buffer.from(m?.[3] ?? '', 'latin1') });
      return send(201, 'application/json', JSON.stringify({ file: { id } }));
    }
    if (u.pathname.startsWith('/files/')) {
      const f = files.get(u.pathname.split('/').pop());
      if (!f) return send(404, 'text/plain', 'not found');
      if (safe) return send(200, 'application/octet-stream', f.content, { 'content-disposition': 'attachment; filename="file"', 'x-content-type-options': 'nosniff' });
      return send(200, f.type, f.content);
    }
    return send(200, 'text/html; charset=utf-8', '<h1>Sample home page</h1><script src="/app.js"></script>');
  });
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(server)));
}

if (process.argv[1] && process.argv[1].endsWith('sample-server.mjs')) {
  const kind = process.argv[2] === 'safe' ? 'safe' : 'vulnerable';
  const port = Number(process.argv[3] ?? (kind === 'vulnerable' ? 4101 : 4102));
  await startSample(kind, port);
  console.log(`Sample server "${kind}" running at http://127.0.0.1:${port}`);
}
