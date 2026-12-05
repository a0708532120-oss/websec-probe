// Web UI of websec-probe. Plain JavaScript, no libraries.
// All text coming from test results is attached with textContent: results contain raw attack payloads.

const $ = (s) => document.querySelector(s);

function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'value' || k === 'checked') e[k] = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) if (c !== undefined && c !== null && c !== false) e.append(c instanceof Node ? c : String(c));
  return e;
}

async function api(url, { method = 'GET', body } = {}) {
  const r = await fetch(url, {
    method,
    headers: body === undefined ? {} : { 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error ?? `The server answered ${r.status}`);
  return j;
}

// ---------------------------------------------------------------- inputs and validation

const VARIABLE = /^\$\{([A-Z0-9_]+)\}$/;
const PRIVATE_IP = /^(127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/;
const isInternalHost = (host) => host === 'localhost' || host === '::1' || host === '[::1]' || PRIVATE_IP.test(host) || /\.(local|localhost|test)$/.test(host);

/** An input with a label and a place for its error. type: text | password | number | textarea | select | checkbox */
function field(label, { type = 'text', placeholder = '', options, wide = false, rows = 3, note } = {}) {
  let input;
  // autocomplete="off": the browser must not restore old values on reload, which the form would not know about.
  if (type === 'textarea') input = el('textarea', { rows, placeholder, spellcheck: 'false', autocomplete: 'off' });
  else if (type === 'select') input = el('select', { autocomplete: 'off' }, options.map(([value, text]) => el('option', { value, text })));
  else input = el('input', { type, placeholder, autocomplete: 'off', spellcheck: 'false' });
  const error = el('span', { class: 'field-error' });
  const node =
    type === 'checkbox'
      ? el('label', { class: 'tick' }, input, ` ${label}`, error)
      : el('label', { class: `field${wide ? ' wide' : ''}` }, el('span', { class: 'label', text: label }), input, note ? el('span', { class: 'field-note', text: note }) : null, error);
  input.addEventListener(type === 'checkbox' || type === 'select' ? 'change' : 'input', () => refresh());
  return {
    node,
    input,
    get: () => (type === 'checkbox' ? input.checked : input.value.trim()),
    set: (v) => (type === 'checkbox' ? (input.checked = Boolean(v)) : (input.value = v ?? '')),
    setError: (m) => {
      error.textContent = m || '';
      if (m) input.setAttribute('aria-invalid', 'true');
      else input.removeAttribute('aria-invalid');
    },
  };
}

/** Context of one pass over the form: collects problems and secret values. */
const newContext = () => ({ problems: [], secrets: {} });

/** Read one input through a check function (returns an error text or ""), and show the error next to it. */
function read(ctx, input, label, check = () => '') {
  const v = input.get();
  const m = check(v);
  input.setError(m);
  if (m) ctx.problems.push(`${label}: ${m}`);
  return v;
}

const checkPath = ({ required = false, must = [] } = {}) => (v) => {
  if (!v) return required ? 'Required' : '';
  if (!/^\//.test(v) && !/^https?:\/\/[^/]/i.test(v)) return 'Must start with "/" or http:// https://';
  for (const c of must) if (!v.includes(c)) return `Missing ${c}`;
  return '';
};

function readJson(ctx, input, label, { required = false } = {}) {
  let result;
  read(ctx, input, label, (v) => {
    if (!v) return required ? 'Required' : '';
    try {
      result = JSON.parse(v);
    } catch (e) {
      return `Invalid JSON (${e.message})`;
    }
    if (!result || typeof result !== 'object') return 'Must be an object {...} or an array [...]';
    return '';
  });
  return result;
}

const prettyJson = (v) => (v === undefined ? '' : JSON.stringify(v, null, 2));
const toLines = (v) => v.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
const checkPathLines = (v) => toLines(v).map(checkPath()).find(Boolean) ?? '';

function setDeep(obj, key, v) {
  const parts = key.split('.');
  let o = obj;
  for (const p of parts.slice(0, -1)) o = o[p] && typeof o[p] === 'object' ? o[p] : (o[p] = {});
  if (v === undefined || v === '') delete o[parts.at(-1)];
  else o[parts.at(-1)] = v;
}
const getDeep = (obj, key) => key.split('.').reduce((o, k) => (o == null ? undefined : o[k]), obj);

// ---------------------------------------------------------------- lists of entries

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((x) => [x, x]);

/**
 * A list of entries of the same shape (stored XSS, CSRF, SQL, IDOR...).
 * columns: [{ key, label, type, options, placeholder, wide, check, json, fallback, show, parse }]
 * A key may be nested ("create.url"). Keys of an entry that the form does not manage are kept when saving.
 */
function entryList({ columns, addLabel, template = {}, checkEntry }) {
  const area = el('div', { class: 'entries' });
  const entries = [];
  function add(source = structuredClone(template)) {
    const inputs = Object.fromEntries(columns.map((c) => [c.key, field(c.label, c)]));
    for (const c of columns) {
      const v = getDeep(source, c.key) ?? c.fallback;
      inputs[c.key].set(c.json ? prettyJson(v) : c.show ? c.show(v) : v);
    }
    const error = el('p', { class: 'field-error' });
    const node = el(
      'div',
      { class: 'entry' },
      el('div', { class: 'grid' }, columns.map((c) => inputs[c.key].node)),
      error,
      el('button', {
        type: 'button',
        class: 'secondary small',
        text: 'Remove this entry',
        onclick: () => {
          entries.splice(entries.indexOf(entry), 1);
          node.remove();
          refresh();
        },
      }),
    );
    const entry = { source, inputs, node, error };
    entries.push(entry);
    area.append(node);
  }
  const addButton = el('button', { type: 'button', class: 'secondary', text: addLabel, onclick: () => (add(), refresh()) });
  return {
    node: el('div', {}, area, addButton),
    set(list) {
      for (const e of entries.splice(0)) e.node.remove();
      for (const x of Array.isArray(list) ? list : []) add(structuredClone(x));
    },
    addDefault: () => add(),
    size: () => entries.length,
    get(ctx, listLabel) {
      return entries.map((e, i) => {
        const item = structuredClone(e.source);
        for (const c of columns) {
          const label = `${listLabel} #${i + 1} / ${c.label}`;
          let v;
          if (c.json) v = readJson(ctx, e.inputs[c.key], label, c);
          else {
            v = read(ctx, e.inputs[c.key], label, c.check);
            if (c.parse) v = c.parse(v);
            else if (c.type === 'number') v = v === '' ? undefined : Number(v);
          }
          setDeep(item, c.key, v);
        }
        const m = checkEntry ? checkEntry(item) : '';
        e.error.textContent = m || '';
        if (m) ctx.problems.push(`${listLabel} #${i + 1}: ${m}`);
        return item;
      });
    },
  };
}

// ---------------------------------------------------------------- sign-in block

const LOGIN_MODES = [
  ['none', 'No sign-in'],
  ['api', 'Call the sign-in page or API with a username and password'],
  ['token', 'Use an existing token (Authorization: Bearer)'],
  ['cookie', 'Use an existing session cookie'],
];
const LOGIN_KEYS = ['url', 'method', 'format', 'body', 'tokenFromJson', 'token', 'cookie', 'verify'];

function loginBlock(suffix) {
  const mode = field('How to sign in', { type: 'select', options: LOGIN_MODES, wide: true });
  const url = field('Sign-in address', { placeholder: '/api/auth/login' });
  const method = field('Method', { type: 'select', options: METHODS });
  const format = field('Send the body as', { type: 'select', options: [['json', 'JSON'], ['form', 'Form']] });
  const userField = field('Username field name', { placeholder: 'username' });
  const user = field('Username', { placeholder: 'a test account, or ${WSP_USER}' });
  const passField = field('Password field name', { placeholder: 'password' });
  const pass = field('Password', { type: 'password', placeholder: 'Empty: asked when you run' });
  const tokenFromJson = field('Read token from the JSON response (path)', { placeholder: 'e.g. data.accessToken (empty if cookies are used)' });
  const token = field('Token', { type: 'password', placeholder: 'Empty: asked when you run' });
  const cookie = field('Cookie', { type: 'password', placeholder: 'sid=...; empty: asked when you run' });
  const verify = field('Page that proves you are signed in', { placeholder: '/api/me', note: 'Returns 200 when signed in, 401 or 403 when not' });
  const advanced = field('Advanced options (JSON)', {
    type: 'textarea',
    wide: true,
    placeholder: '{ "csrf": { "url": "/login", "fromHtml": "csrf_token" }, "headers": { "X-Api-Key": "${WSP_API_KEY}" } }',
    note: 'Other "login" keys described in the README: csrf, headers, extra body fields...',
  });
  // Variable names for secrets: WSP_PASS, WSP_TOKEN, WSP_COOKIE by default (account B adds _B).
  const defaults = () => ({ pass: `WSP_PASS${suffix}`, token: `WSP_TOKEN${suffix}`, cookie: `WSP_COOKIE${suffix}` });
  let variables = defaults();

  const byMode = {
    api: [url, method, format, userField, user, passField, pass, tokenFromJson, verify, advanced],
    token: [token, verify, advanced],
    cookie: [cookie, verify, advanced],
    none: [],
  };
  const all = [...new Set(Object.values(byMode).flat())];
  const area = el('div', { class: 'grid' }, all.map((f) => f.node));
  const show = () => {
    for (const f of all) f.node.hidden = !byMode[mode.get()].includes(f);
  };
  mode.input.addEventListener('change', show);

  // Secret input: when the profile holds ${NAME}, remember the name and leave the input empty. When it holds plain
  // text (a hand-written command-line config), put the text in the input.
  const setSecret = (input, key, v) => {
    const m = typeof v === 'string' ? v.match(VARIABLE) : null;
    if (m) {
      variables[key] = m[1];
      input.set('');
    } else input.set(v ?? '');
  };
  const getSecret = (ctx, input, key) => {
    const v = input.get();
    if (v) ctx.secrets[variables[key]] = v;
    return '${' + variables[key] + '}';
  };

  function set(cfg) {
    variables = defaults();
    for (const f of all) f.set('');
    method.set('POST');
    format.set('json');
    userField.set('username');
    passField.set('password');
    if (!cfg || typeof cfg !== 'object') {
      mode.set('none');
      return show();
    }
    const extra = {};
    for (const [k, v] of Object.entries(cfg)) if (!LOGIN_KEYS.includes(k)) extra[k] = v;
    if (cfg.cookie !== undefined && !cfg.url) {
      mode.set('cookie');
      setSecret(cookie, 'cookie', cfg.cookie);
    } else if (cfg.token !== undefined && !cfg.url) {
      mode.set('token');
      setSecret(token, 'token', cfg.token);
    } else {
      mode.set('api');
      url.set(cfg.url);
      method.set(cfg.method ?? 'POST');
      format.set(cfg.format === 'form' ? 'form' : 'json');
      tokenFromJson.set(cfg.tokenFromJson);
      const body = cfg.body && typeof cfg.body === 'object' ? { ...cfg.body } : {};
      const passKey = Object.keys(body).find((k) => /pass|mat.?khau/i.test(k));
      const userKey = Object.keys(body).find((k) => k !== passKey);
      passField.set(passKey ?? '');
      if (passKey) setSecret(pass, 'pass', body[passKey]);
      userField.set(userKey ?? '');
      if (userKey) user.set(String(body[userKey]));
      delete body[passKey];
      delete body[userKey];
      if (Object.keys(body).length) extra.body = body;
      // A token or cookie mixed into an API sign-in goes to the advanced box so it is not lost.
      if (cfg.token !== undefined) extra.token = cfg.token;
      if (cfg.cookie !== undefined) extra.cookie = cfg.cookie;
    }
    verify.set(cfg.verify);
    advanced.set(Object.keys(extra).length ? prettyJson(extra) : '');
    show();
  }

  function get(ctx, label) {
    const m = mode.get();
    for (const f of all) f.setError('');
    if (m === 'none') return undefined;
    const extra = readJson(ctx, advanced, `${label} / advanced`) ?? {};
    const cfg = Array.isArray(extra) ? {} : { ...extra };
    if (Array.isArray(extra)) {
      advanced.setError('Must be an object {...}');
      ctx.problems.push(`${label} / advanced: must be an object {...}`);
    }
    if (m === 'api') {
      cfg.url = read(ctx, url, `${label} / address`, checkPath({ required: true }));
      cfg.method = method.get();
      if (format.get() === 'form') cfg.format = 'form';
      const body = { ...(cfg.body && typeof cfg.body === 'object' ? cfg.body : {}) };
      const userName = read(ctx, userField, `${label} / username field`);
      const passName = read(ctx, passField, `${label} / password field`);
      if (userName) body[userName] = user.get();
      if (passName) body[passName] = getSecret(ctx, pass, 'pass');
      cfg.body = body;
      const t = tokenFromJson.get();
      if (t) cfg.tokenFromJson = t;
    } else if (m === 'token') cfg.token = getSecret(ctx, token, 'token');
    else if (m === 'cookie') cfg.cookie = getSecret(ctx, cookie, 'cookie');
    const v = read(ctx, verify, `${label} / verify page`, checkPath());
    if (v) cfg.verify = v;
    return cfg;
  }

  set(undefined);
  return { node: el('div', {}, mode.node, area), set, get };
}

// ---------------------------------------------------------------- building the form

const MANAGED_KEYS = ['name', 'baseUrl', 'pages', 'delayMs', 'cors', 'login', 'loginB', 'exposure', 'storedXss', 'reflectedXss', 'upload', 'openRedirect', 'csrf', 'sql', 'idor', 'ports'];
let loadedConfig = {}; // keeps the keys the form does not manage, so they are saved unchanged
const pageSecrets = {}; // secret values typed during this page session, in memory only

const target = {
  name: field('Project name', { placeholder: 'my-app' }),
  baseUrl: field('Base URL', { placeholder: 'http://127.0.0.1:3000 or https://staging.example.com', wide: true }),
  pages: field('Pages whose headers are checked (one per line)', { type: 'textarea', placeholder: '/\n/login\n/api/health', wide: true }),
  delayMs: field('Pause between two requests (ms)', { type: 'number', placeholder: '0', note: 'Raise it if the target limits request rates' }),
};
$('#target-area').append(el('div', { class: 'grid' }, Object.values(target).map((f) => f.node)));

const loginA = loginBlock('');
$('#login-area').append(loginA.node);

const inputs = {
  cors: field('Paths to test for CORS (one per line)', { type: 'textarea', placeholder: '/api/me\n/api/health', wide: true, note: 'Empty: the page list above is used' }),
  reflectedXss: field('URLs containing {{PAYLOAD}} (one per line)', { type: 'textarea', placeholder: '/search?q={{PAYLOAD}}', wide: true }),
  openRedirect: field('URLs containing {{URL}} (one per line)', { type: 'textarea', placeholder: '/login?returnTo={{URL}}', wide: true }),
  uploadUrl: field('Upload address', { placeholder: '/api/upload' }),
  uploadFileField: field('File field name', { placeholder: 'file' }),
  uploadExtra: field('Other fields (JSON)', { type: 'textarea', placeholder: '{ "folder": "test{{ID}}" }', rows: 2 }),
  uploadIdPath: field('Path of the file id in the JSON response', { placeholder: 'file.id' }),
  uploadDownload: field('Download address of the file (with {{ID}})', { placeholder: '/api/files/{{ID}}' }),
  portTimeout: field('Longest wait per port (ms)', { type: 'number', placeholder: '800' }),
  portPublic: field('I am allowed to probe the ports of this public host', { type: 'checkbox' }),
};

const hasPayload = (item) => (JSON.stringify(item.body ?? '').includes('{{PAYLOAD}}') || String(item.url).includes('{{PAYLOAD}}') ? '' : 'The address or the body must contain {{PAYLOAD}}');
const required = (v) => (v ? '' : 'Required');

const storedXssList = entryList({
  addLabel: '+ Add an input point',
  template: { method: 'POST', body: { text: '{{PAYLOAD}}' } },
  columns: [
    { key: 'name', label: 'Name', placeholder: 'post a comment', check: required },
    { key: 'method', label: 'Method', type: 'select', options: METHODS, fallback: 'POST' },
    { key: 'url', label: 'Address to send to', placeholder: '/api/comments', check: checkPath({ required: true }) },
    { key: 'body', label: 'Body (JSON, with {{PAYLOAD}})', type: 'textarea', json: true, wide: true, rows: 2 },
    {
      key: 'readBack',
      label: 'Pages that show it again (one per line)',
      type: 'textarea',
      rows: 2,
      wide: true,
      placeholder: '/api/comments',
      show: (v) => (Array.isArray(v) ? v.map((x) => x.url).join('\n') : ''),
      parse: (v) => {
        const list = toLines(v);
        return list.length ? list.map((url) => ({ url })) : undefined;
      },
      check: checkPathLines,
    },
  ],
  checkEntry: hasPayload,
});

const csrfList = entryList({
  addLabel: '+ Add an action',
  template: { method: 'POST', body: { text: 'csrf-test' } },
  columns: [
    { key: 'method', label: 'Method', type: 'select', options: METHODS, fallback: 'POST' },
    { key: 'url', label: 'Address of an action that changes data', placeholder: '/api/comments', check: checkPath({ required: true }) },
    { key: 'body', label: 'Body (JSON)', type: 'textarea', json: true, wide: true, rows: 2 },
  ],
});

const sqlList = entryList({
  addLabel: '+ Add a test point',
  template: { method: 'GET' },
  columns: [
    { key: 'name', label: 'Name', placeholder: 'search' },
    { key: 'method', label: 'Method', type: 'select', options: METHODS, fallback: 'GET' },
    { key: 'url', label: 'Address', placeholder: '/api/search?q={{PAYLOAD}}', check: checkPath({ required: true }) },
    { key: 'body', label: 'Body (JSON, empty for GET)', type: 'textarea', json: true, wide: true, rows: 2 },
  ],
  checkEntry: hasPayload,
});

const idorList = entryList({
  addLabel: '+ Add a resource',
  template: { method: 'GET', create: { method: 'POST', idPath: 'id' } },
  columns: [
    { key: 'name', label: 'Name', placeholder: 'view an order', check: required },
    { key: 'method', label: 'Method', type: 'select', options: METHODS, fallback: 'GET' },
    { key: 'url', label: 'Resource address (with {{ID}})', placeholder: '/api/orders/{{ID}}', check: checkPath({ required: true, must: ['{{ID}}'] }) },
    { key: 'sampleId', label: 'Existing id owned by account A', placeholder: 'empty if created below' },
    { key: 'create.url', label: 'Create test data: address', placeholder: '/api/orders', check: checkPath() },
    { key: 'create.method', label: 'Create: method', type: 'select', options: METHODS, fallback: 'POST' },
    { key: 'create.body', label: 'Create: body (JSON)', type: 'textarea', json: true, rows: 2 },
    { key: 'create.idPath', label: 'Create: path of the id in the JSON response', placeholder: 'id' },
  ],
  checkEntry: (item) => {
    if (item.create && !item.create.url) delete item.create; // only the default method and id path: nothing to create
    return item.sampleId || item.create?.url ? '' : 'Give an existing id or a "create test data" address';
  },
});

const loginB = loginBlock('_B');

/** Check groups: one card each; ticking a card opens its details. */
const CHECKS = [
  {
    key: 'headers',
    title: 'Protective headers, clickjacking (framing), CSP',
    description: 'Always runs. Reads the response headers of the pages listed under Target.',
    always: true,
  },
  { key: 'cors', title: 'CORS: can a foreign page read data?', description: 'Always runs. Sends requests with a foreign Origin and reads the headers.', always: true, inputs: [inputs.cors] },
  { key: 'exposure', title: 'Information exposure', description: '.env, .git, source maps, error pages that print stack traces, headers that reveal software versions.', defaultOn: true },
  { key: 'storedXss', title: 'Stored XSS', description: 'Sends a payload into an input, then reads it back to see whether it was escaped.', list: storedXssList },
  { key: 'reflectedXss', title: 'Reflected XSS', description: 'Puts a payload in the URL and checks whether the page prints it as is.', inputs: [inputs.reflectedXss] },
  { key: 'upload', title: 'Malicious file upload', description: 'Uploads HTML and scripted SVG files, downloads them again and checks whether a browser would run them.', inputs: [inputs.uploadUrl, inputs.uploadFileField, inputs.uploadExtra, inputs.uploadIdPath, inputs.uploadDownload] },
  { key: 'openRedirect', title: 'Open redirect', description: 'Tries unusual addresses in redirect parameters.', inputs: [inputs.openRedirect] },
  { key: 'csrf', title: 'Cross-site request forgery (CSRF)', description: 'Sends the action with a foreign Origin and no CSRF token. A sign-in is recommended.', list: csrfList },
  { key: 'sql', title: 'SQL injection', description: 'Error-provoking strings and true/false condition pairs. No data is extracted.', list: sqlList },
  {
    key: 'idor',
    title: 'Access control (IDOR)',
    description: 'Account A creates or picks a record, then account B and a visitor who is not signed in try to read it. Needs sign-in A; account B is recommended.',
    list: idorList,
    extra: el('div', { class: 'account-b' }, el('h3', { text: 'Sign-in of account B' }), loginB.node),
  },
  {
    key: 'ports',
    title: 'Open network ports (SSH, Remote Desktop, databases...)',
    description: 'Tries TCP connections to common ports on the host of the base URL. No other host is touched.',
    inputs: [inputs.portTimeout, inputs.portPublic],
  },
];

const cards = {};
for (const check of CHECKS) {
  const tick = check.always ? null : el('input', { type: 'checkbox', autocomplete: 'off', checked: Boolean(check.defaultOn) });
  const details = el('div', { class: 'details' }, check.inputs ? el('div', { class: 'grid' }, check.inputs.map((f) => f.node)) : null, check.list?.node, check.extra);
  const card = el(
    'div',
    { class: 'card' },
    el('label', { class: 'card-head' }, tick ?? el('span', { class: 'always-on', text: 'Always runs' }), el('span', { class: 'group-title', text: check.title })),
    el('p', { class: 'note', text: check.description }),
    details,
  );
  if (tick) {
    tick.addEventListener('change', () => {
      // First time a list-based check is ticked: add one pre-filled entry.
      if (tick.checked && check.list && check.list.size() === 0) check.list.addDefault();
      refresh();
    });
  }
  cards[check.key] = { tick, details, card };
  $('#checks-area').append(card);
}
const selected = (key) => (cards[key].tick ? cards[key].tick.checked : true);

// ---------------------------------------------------------------- reading and filling the form

/** Turn the form into a config (same shape as the command-line config file). Returns { config, secrets, problems }. */
function readForm() {
  const ctx = newContext();
  const cfg = {};
  for (const [k, v] of Object.entries(loadedConfig)) if (!MANAGED_KEYS.includes(k)) cfg[k] = structuredClone(v);

  const name = read(ctx, target.name, 'Project name');
  if (name) cfg.name = name;
  cfg.baseUrl = read(ctx, target.baseUrl, 'Base URL', (v) => (!v ? 'Required' : /^https?:\/\/[^/\s]+/i.test(v) || /^\$\{[A-Z0-9_]+\}/.test(v) ? '' : 'Must be http://... or https://...'));
  const pages = toLines(read(ctx, target.pages, 'Pages', checkPathLines));
  if (pages.length) cfg.pages = pages;
  const delay = read(ctx, target.delayMs, 'Pause between requests', (v) => (v === '' || (Number.isInteger(Number(v)) && Number(v) >= 0) ? '' : 'Must be a whole number, zero or more'));
  if (delay !== '' && Number(delay) > 0) cfg.delayMs = Number(delay);

  const cors = toLines(read(ctx, inputs.cors, 'CORS', checkPathLines));
  if (cors.length) cfg.cors = cors;

  const a = loginA.get(ctx, 'Sign-in A');
  if (a) cfg.login = a;

  if (!selected('exposure')) cfg.exposure = false;

  for (const [key, list, label] of [['storedXss', storedXssList, 'Stored XSS'], ['csrf', csrfList, 'CSRF'], ['sql', sqlList, 'SQL injection'], ['idor', idorList, 'IDOR']]) {
    if (!selected(key)) continue;
    const items = list.get(ctx, label);
    if (!items.length) ctx.problems.push(`${label}: the check is ticked but has no entry`);
    cfg[key] = items;
  }
  for (const [key, label, placeholder] of [['reflectedXss', 'Reflected XSS', '{{PAYLOAD}}'], ['openRedirect', 'Open redirect', '{{URL}}']]) {
    if (!selected(key)) continue;
    const urls = toLines(read(ctx, inputs[key], label, (v) => (toLines(v).length ? (toLines(v).map(checkPath({ must: [placeholder] })).find(Boolean) ?? '') : 'Required')));
    cfg[key] = urls.map((url) => ({ url }));
  }
  if (selected('upload')) {
    const u = structuredClone(loadedConfig.upload && typeof loadedConfig.upload === 'object' ? loadedConfig.upload : {});
    u.url = read(ctx, inputs.uploadUrl, 'Upload / address', checkPath({ required: true }));
    setDeep(u, 'fileField', inputs.uploadFileField.get() || undefined);
    setDeep(u, 'extraFields', readJson(ctx, inputs.uploadExtra, 'Upload / other fields'));
    setDeep(u, 'idPath', inputs.uploadIdPath.get() || undefined);
    u.downloadUrl = read(ctx, inputs.uploadDownload, 'Upload / download address', checkPath({ required: true, must: ['{{ID}}'] }));
    cfg.upload = u;
  }
  if (selected('idor')) {
    const b = loginB.get(ctx, 'Sign-in B');
    if (b) cfg.loginB = b;
    if (!cfg.login) ctx.problems.push('IDOR: sign-in for account A is required');
  }
  if (selected('ports')) {
    const p = structuredClone(loadedConfig.ports && typeof loadedConfig.ports === 'object' ? loadedConfig.ports : {});
    const timeout = read(ctx, inputs.portTimeout, 'Ports / timeout', (v) => (v === '' || (Number.isInteger(Number(v)) && Number(v) > 0 && Number(v) <= 10000) ? '' : 'From 1 to 10000'));
    setDeep(p, 'timeoutMs', timeout === '' ? undefined : Number(timeout));
    let host = '';
    try {
      host = new URL(cfg.baseUrl).hostname;
    } catch {
      // the base URL field already shows its own error
    }
    const isPublic = host && !isInternalHost(host);
    inputs.portPublic.node.hidden = !isPublic;
    if (isPublic) {
      const ok = read(ctx, inputs.portPublic, 'Ports', (v) => (v ? '' : `"${host}" is not an internal host: confirm that you are allowed to probe its ports`));
      setDeep(p, 'confirmPublic', ok || undefined);
    } else delete p.confirmPublic;
    cfg.ports = p;
  }
  return { config: cfg, secrets: ctx.secrets, problems: ctx.problems };
}

/** Fill the form from a config (a saved profile or a command-line config file). */
function fillForm(cfg) {
  loadedConfig = cfg && typeof cfg === 'object' && !Array.isArray(cfg) ? structuredClone(cfg) : {};
  const c = loadedConfig;
  target.name.set(c.name);
  target.baseUrl.set(c.baseUrl);
  target.pages.set(Array.isArray(c.pages) ? c.pages.join('\n') : '');
  target.delayMs.set(c.delayMs ?? '');
  inputs.cors.set(Array.isArray(c.cors) ? c.cors.join('\n') : '');
  loginA.set(c.login);
  loginB.set(c.loginB);
  cards.exposure.tick.checked = c.exposure !== false;
  for (const [key, list] of [['storedXss', storedXssList], ['csrf', csrfList], ['sql', sqlList], ['idor', idorList]]) {
    cards[key].tick.checked = Array.isArray(c[key]) && c[key].length > 0;
    list.set(c[key]);
  }
  for (const key of ['reflectedXss', 'openRedirect']) {
    cards[key].tick.checked = Array.isArray(c[key]) && c[key].length > 0;
    inputs[key].set((c[key] ?? []).map((x) => x.url).join('\n'));
  }
  const u = c.upload ?? {};
  cards.upload.tick.checked = Boolean(c.upload);
  inputs.uploadUrl.set(u.url);
  inputs.uploadFileField.set(u.fileField);
  inputs.uploadExtra.set(prettyJson(u.extraFields));
  inputs.uploadIdPath.set(u.idPath);
  inputs.uploadDownload.set(u.downloadUrl);
  cards.ports.tick.checked = Boolean(c.ports);
  inputs.portTimeout.set(c.ports?.timeoutMs ?? '');
  inputs.portPublic.set(c.ports?.confirmPublic === true);
  refresh();
}

// ---------------------------------------------------------------- button state and problems

let running = null; // AbortController of the current run

function refresh() {
  for (const c of Object.values(cards)) if (c.tick) c.details.hidden = !c.tick.checked;
  const { problems } = readForm();
  const list = $('#problems');
  list.replaceChildren(...problems.slice(0, 8).map((m) => el('li', { text: m })));
  if (problems.length > 8) list.append(el('li', { text: `and ${problems.length - 8} more` }));
  const confirmed = $('#confirm-authorized').checked;
  if (!problems.length && !confirmed) list.append(el('li', { class: 'hint', text: 'Tick the authorization box to enable the Run button.' }));
  $('#run-button').disabled = Boolean(running) || problems.length > 0 || !confirmed;
  $('#save-button').disabled = Boolean(running) || problems.length > 0;
  return problems;
}
$('#confirm-authorized').addEventListener('change', refresh);
$('#headers-only').addEventListener('change', refresh);

// ---------------------------------------------------------------- profiles

const profileStatus = (message, kind = '') => {
  const p = $('#profile-status');
  p.textContent = message;
  p.className = `status ${kind}`;
};

async function loadProfileList(choose) {
  const { profiles } = await api('/api/profiles');
  const select = $('#profile-list');
  select.replaceChildren(el('option', { value: '', text: '(new profile)' }), ...profiles.map((p) => el('option', { value: p, text: p })));
  select.value = choose && profiles.includes(choose) ? choose : '';
}

$('#profile-list').addEventListener('change', async (e) => {
  const name = e.target.value;
  if (!name) return;
  try {
    const { config } = await api(`/api/profiles/${encodeURIComponent(name)}`);
    fillForm(config);
    $('#profile-name').value = name;
    profileStatus(`Opened profile "${name}".`);
  } catch (err) {
    profileStatus(err.message, 'fail');
  }
});

const toProfileName = (s) => String(s ?? '').normalize('NFD').replace(/\p{M}/gu, '').replace(/đ/g, 'd').replace(/Đ/g, 'D').replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60);

$('#save-button').addEventListener('click', async () => {
  const { config, secrets, problems } = readForm();
  if (problems.length) return profileStatus('Fix the fields marked with errors before saving.', 'fail');
  const name = $('#profile-name').value.trim() || toProfileName(config.name);
  if (!/^[A-Za-z0-9_-]{1,60}$/.test(name)) return profileStatus('A profile name may only contain letters A-Z, digits, "-" and "_".', 'fail');
  if ([...$('#profile-list').options].some((x) => x.value === name) && $('#profile-list').value !== name && !confirm(`Profile "${name}" already exists. Overwrite it?`)) return;
  try {
    Object.assign(pageSecrets, secrets);
    const { removed } = await api(`/api/profiles/${encodeURIComponent(name)}`, { method: 'PUT', body: { config } });
    $('#profile-name').value = name;
    await loadProfileList(name);
    // Reload the saved version so the form matches the file on disk (typed secrets stay in page memory).
    fillForm((await api(`/api/profiles/${encodeURIComponent(name)}`)).config);
    profileStatus(
      removed.length ? `Saved "${name}". Replaced ${removed.join(', ')} with variables; the real values are asked for when you run.` : `Saved "${name}" (no password, token or cookie in the file).`,
      'pass',
    );
  } catch (err) {
    profileStatus(err.message, 'fail');
  }
});

$('#delete-button').addEventListener('click', async () => {
  const name = $('#profile-list').value;
  if (!name) return profileStatus('Choose a saved profile to delete.', 'fail');
  if (!confirm(`Delete profile "${name}"? The file profiles/${name}.json will be removed permanently.`)) return;
  try {
    await api(`/api/profiles/${encodeURIComponent(name)}`, { method: 'DELETE' });
    await loadProfileList();
    profileStatus(`Deleted profile "${name}".`, 'pass');
  } catch (err) {
    profileStatus(err.message, 'fail');
  }
});

$('#new-button').addEventListener('click', () => {
  $('#profile-list').value = '';
  $('#profile-name').value = '';
  fillForm({});
  profileStatus('New form.');
});

$('#import-button').addEventListener('click', () => $('#import-file').click());
$('#import-file').addEventListener('change', async (e) => {
  const file = e.target.files?.[0];
  e.target.value = '';
  if (!file) return;
  try {
    const cfg = JSON.parse(await file.text());
    if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) throw new Error('The file must hold a JSON object');
    fillForm(cfg);
    $('#profile-list').value = '';
    $('#profile-name').value = toProfileName(cfg.name ?? file.name.replace(/\.json$/i, ''));
    profileStatus(`Imported "${file.name}". Click "Save profile" to keep it.`);
  } catch (err) {
    profileStatus(`Could not read the file: ${err.message}`, 'fail');
  }
});

// ---------------------------------------------------------------- asking for variable values

const LOOKS_SECRET = /PASS|TOKEN|COOKIE|SECRET|KEY|HEADER|OTP/;

function askVariables(names) {
  const dialog = $('#variables-dialog');
  const rows = names.map((name) => {
    const input = el('input', { type: LOOKS_SECRET.test(name) ? 'password' : 'text', autocomplete: 'off', spellcheck: 'false' });
    return { name, input, node: el('label', { class: 'field wide' }, el('span', { class: 'label' }, el('code', { text: '${' + name + '}' })), input) };
  });
  $('#variables-area').replaceChildren(...rows.map((x) => x.node));
  return new Promise((resolve) => {
    dialog.addEventListener(
      'close',
      () => {
        if (dialog.returnValue !== 'run') return resolve(false);
        for (const x of rows) if (x.input.value) pageSecrets[x.name] = x.input.value;
        for (const x of rows) x.input.value = '';
        resolve(true);
      },
      { once: true },
    );
    dialog.returnValue = '';
    dialog.showModal();
    rows[0]?.input.focus();
  });
}

// ---------------------------------------------------------------- running and showing results

const LEVELS = ['FAIL', 'WARN', 'PASS', 'SKIP'];
const LEVEL_NAMES = { FAIL: 'Failed', WARN: 'Warnings', PASS: 'Passed', SKIP: 'Skipped' };
const levelClass = (level) => String(level).toLowerCase();
let totals = {};

function drawTotals() {
  $('#totals').replaceChildren(
    ...LEVELS.map((level) => el('div', { class: `total ${levelClass(level)}` }, el('span', { class: 'count', text: String(totals[level] ?? 0) }), el('span', { text: LEVEL_NAMES[level] }))),
  );
}

function drawGroup(group) {
  const inGroup = {};
  for (const item of group.items) {
    inGroup[item.level] = (inGroup[item.level] ?? 0) + 1;
    totals[item.level] = (totals[item.level] ?? 0) + 1;
  }
  const worst = LEVELS.find((level) => inGroup[level]) ?? 'SKIP';
  const summary = Object.entries(inGroup)
    .map(([level, n]) => `${n} ${level}`)
    .join(', ');
  const node = el(
    'details',
    { class: `result-group ${levelClass(worst)}`, open: worst === 'FAIL' || worst === 'WARN' },
    el('summary', {}, el('span', { class: 'group-title', text: group.title }), el('span', { class: 'group-summary', text: summary })),
    el(
      'ul',
      {},
      group.items.map((item) => el('li', { class: levelClass(item.level) }, el('span', { class: 'level', text: item.level }), el('span', { class: 'message', text: item.message }))),
    ),
  );
  $('#groups').append(node);
  drawTotals();
}

function reportLink(file) {
  return el('a', { href: `/reports/${encodeURIComponent(file)}`, target: '_blank', rel: 'noopener noreferrer', text: file.split('.').pop().toUpperCase() });
}

async function run() {
  const { config, secrets, problems } = readForm();
  if (problems.length || !$('#confirm-authorized').checked) return refresh();
  const names = [...new Set([...JSON.stringify(config).matchAll(/\$\{([A-Z0-9_]+)\}/g)].map((m) => m[1]))];
  const missing = names.filter((n) => !secrets[n] && !pageSecrets[n]);
  if (missing.length && !(await askVariables(missing))) return;
  const values = {};
  for (const n of names) if (secrets[n] || pageSecrets[n]) values[n] = secrets[n] || pageSecrets[n];

  totals = {};
  $('#results').hidden = false;
  $('#groups').replaceChildren();
  $('#report-links').replaceChildren();
  drawTotals();
  const status = $('#run-status');
  status.className = 'status';
  status.textContent = 'Sending requests...';
  running = new AbortController();
  $('#stop-button').hidden = false;
  refresh();
  $('#results').scrollIntoView({ behavior: 'smooth', block: 'start' });

  try {
    const r = await fetch('/api/run', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ config, secrets: values, headersOnly: $('#headers-only').checked, confirmAuthorized: true, profileName: $('#profile-list').value || undefined }),
      signal: running.signal,
    });
    if (!r.ok) {
      const j = await r.json().catch(() => ({}));
      throw new Error(j.error ?? `The server answered ${r.status}`);
    }
    const stream = r.body.pipeThrough(new TextDecoderStream()).getReader();
    let buffer = '';
    for (;;) {
      const { done, value } = await stream.read();
      if (done) break;
      buffer += value;
      let i;
      while ((i = buffer.indexOf('\n')) >= 0) {
        const line = buffer.slice(0, i);
        buffer = buffer.slice(i + 1);
        if (line.trim()) handleEvent(JSON.parse(line));
      }
    }
  } catch (e) {
    status.textContent = e.name === 'AbortError' ? 'Stopped. The run ends after the step in progress and writes no report.' : `Error: ${e.message}`;
    status.className = 'status fail';
  } finally {
    running = null;
    $('#stop-button').hidden = true;
    refresh();
    loadReportList().catch(() => {});
  }
}

function handleEvent(event) {
  const status = $('#run-status');
  if (event.type === 'start') status.textContent = `Testing ${event.name} (${event.baseUrl}), run marker ${event.runId}...`;
  else if (event.type === 'group') drawGroup(event.group);
  else if (event.type === 'done') {
    const c = event.counts;
    status.textContent = `Done: ${c.FAIL} failed, ${c.WARN} warnings, ${c.PASS} passed, ${c.SKIP} skipped.`;
    status.className = `status ${c.FAIL ? 'fail' : 'pass'}`;
    const area = $('#report-links');
    area.append(el('p', {}, 'Report: ', reportLink(event.reports.html), ' · ', reportLink(event.reports.md), ' · ', reportLink(event.reports.sarif)));
    const diff = event.diff;
    if (diff) {
      area.append(el('p', { text: `Compared with the run of ${diff.previous}: ${diff.added.length} new issues, ${diff.resolved.length} no longer seen.` }));
      if (diff.added.length) area.append(el('ul', { class: 'diff-list' }, diff.added.slice(0, 20).map((x) => el('li', { text: `New, ${x.level}: ${x.group} / ${x.message}` }))));
    }
  } else if (event.type === 'stopped') {
    status.textContent = 'Stopped half-way. No report was written.';
    status.className = 'status fail';
  } else if (event.type === 'error') {
    status.textContent = `The run failed: ${event.message}`;
    status.className = 'status fail';
  }
}

$('#run-button').addEventListener('click', () => run());
$('#stop-button').addEventListener('click', () => running?.abort());

// ---------------------------------------------------------------- recent reports

async function loadReportList() {
  const { reports } = await api('/api/reports');
  const list = $('#report-list');
  if (!reports.length) return list.replaceChildren(el('li', { class: 'note', text: 'No report yet.' }));
  list.replaceChildren(
    ...reports.map((r) =>
      el(
        'li',
        {},
        el('span', { class: 'report-name', text: r.name }),
        el('span', { class: 'report-time', text: r.time ? new Date(r.time).toLocaleString() : '' }),
        el('span', {}, reportLink(r.html), r.md ? [' · ', reportLink(r.md)] : null, r.sarif ? [' · ', reportLink(r.sarif)] : null),
      ),
    ),
  );
}

// ---------------------------------------------------------------- quick scan

const setScanStatus = (message, kind = '') => {
  const p = $('#scan-status');
  p.textContent = message;
  p.className = `status ${kind}`;
};

async function scanTarget() {
  const url = target.baseUrl.get();
  if (!url || !/^https?:\/\//i.test(url)) return setScanStatus('Enter a base URL starting with http:// or https:// first.', 'fail');
  if (!$('#confirm-authorized').checked) return setScanStatus('Tick "I own the target system or I am allowed to test it" under Run first.', 'fail');
  $('#scan-button').disabled = true;
  $('#scan-notes').replaceChildren();
  setScanStatus('Scanning a few pages of the site (read-only, no sign-in, no payload)...');
  try {
    const { config, notes, found } = await api('/api/discover', { method: 'POST', body: { baseUrl: url, confirmAuthorized: true } });
    fillForm(config);
    if (!$('#profile-name').value) $('#profile-name').value = toProfileName(config.name);
    setScanStatus(`Scan done: ${found.pages} page(s), ${found.forms} form(s), ${found.queryUrls} URL(s) with a query parameter. Review what was filled in below before running.`, 'pass');
    $('#scan-notes').replaceChildren(...notes.map((m) => el('li', { text: m })));
  } catch (err) {
    setScanStatus(err.message, 'fail');
  } finally {
    $('#scan-button').disabled = false;
  }
}
$('#scan-button').addEventListener('click', () => scanTarget());

// ---------------------------------------------------------------- start-up

(async () => {
  fillForm({ pages: ['/'] });
  try {
    await Promise.all([loadProfileList(), loadReportList()]);
  } catch (e) {
    profileStatus(e.message, 'fail');
  }
})();
