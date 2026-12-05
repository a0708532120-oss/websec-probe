// Report writer: Markdown, HTML, SARIF 2.1.0 and JSON (used to compare with the previous run).

import { createHash } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { FAIL, LEVELS, PASS, SKIP, WARN } from './levels.mjs';

const ISSUE_LEVELS = new Set([FAIL, WARN]);

const NOTES = [
  'This test sends real attack payloads to the application. Run it only against systems you own or are allowed to test, and clean up the test data afterwards.',
  'A PASS on stored XSS only means the server returns data with a safe type. Also run the browser check described in the README ("Checking the UI in a browser").',
];

export const RULES = {
  'session': 'Sign-in and session cookies',
  'clickjacking': 'Framing protection (clickjacking)',
  'csp': 'Content Security Policy',
  'headers': 'Protective headers',
  'cors': 'CORS configuration',
  'open-ports': 'Open network ports',
  'exposure': 'Information exposure',
  'stored-xss': 'Stored XSS',
  'reflected-xss': 'Reflected XSS',
  'upload': 'Malicious file upload',
  'open-redirect': 'Open redirect',
  'csrf': 'Cross-site request forgery (CSRF)',
  'sql-injection': 'SQL injection',
  'idor': 'Access control (IDOR)',
};

// Remove what is unique to each run so the same issue keeps the same key across runs: the run marker
// (wsp<8 chars>) and numeric ids right after a "/" in paths (such as the record the IDOR step creates),
// since those change between runs while the issue stays the same.
const normalize = (s) => s.replace(/wsp[0-9a-z]{8}/g, 'wsp<ID>').replace(/\/\d+\b/g, '/<ID>');
const issueKey = (group, item) => `${group.title}\n${item.level}\n${normalize(item.message)}`;

function issues(groups) {
  const map = new Map();
  for (const g of groups) for (const it of g.items) if (ISSUE_LEVELS.has(it.level)) map.set(issueKey(g, it), { group: g.title, level: it.level, message: it.message });
  return map;
}

/** Compare with the previous run. "resolved" only counts groups that this run still checked. */
export function compareRuns(previous, current) {
  const before = issues(previous);
  const now = issues(current);
  const groupsNow = new Set(current.map((g) => g.title));
  return {
    added: [...now].filter(([k]) => !before.has(k)).map(([, v]) => v),
    resolved: [...before].filter(([k, v]) => !now.has(k) && groupsNow.has(v.group)).map(([, v]) => v),
  };
}

function previousRun(dir, fileName, baseUrl, mode) {
  const pattern = new RegExp(`^report-${fileName}-\\d{4}-\\d{2}-\\d{2}T[\\d-]+\\.json$`);
  const files = readdirSync(dir).filter((f) => pattern.test(f)).sort().reverse();
  for (const f of files) {
    try {
      const j = JSON.parse(readFileSync(path.join(dir, f), 'utf8'));
      if (j.baseUrl === baseUrl && j.mode === mode && Array.isArray(j.groups)) return j;
    } catch {
      // broken file: skip
    }
  }
  return null;
}

const summaryLine = (counts) => `${counts[PASS]} passed, ${counts[WARN]} warnings, ${counts[FAIL]} failed, ${counts[SKIP]} skipped`;

function markdown({ name, baseUrl, time, counts, groups, diff }) {
  const md = (s) => s.replace(/</g, '&lt;');
  const lines = (list) => list.map((it) => `- **${it.level}**: ${md(it.group ? `${it.group}: ${it.message}` : it.message)}`);
  return [
    `# Security test report: ${md(name)}`,
    '',
    `- Target: ${md(baseUrl)}`,
    `- Time: ${time}`,
    `- Result: ${summaryLine(counts)}`,
    '',
    ...(diff
      ? [`## Compared with the run of ${diff.previous}`, '', `New: ${diff.added.length}`, '', ...lines(diff.added), '', `No longer seen: ${diff.resolved.length}`, '', ...lines(diff.resolved), '']
      : []),
    ...groups.flatMap((g) => [`## ${md(g.title)}`, '', ...lines(g.items), '']),
    '## Notes',
    '',
    ...NOTES.map((x) => `- ${x}`),
    '',
  ].join('\n');
}

const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
const CLASS = { [PASS]: 'pass', [WARN]: 'warn', [FAIL]: 'fail', [SKIP]: 'skip' };

function html({ name, baseUrl, time, counts, groups, diff }) {
  const row = (it) => `<tr><td><span class="lvl ${CLASS[it.level]}">${esc(it.level)}</span></td><td>${esc(it.group ? `${it.group}: ${it.message}` : it.message)}</td></tr>`;
  const table = (list) => (list.length ? `<table>${list.map(row).join('')}</table>` : '<p>None.</p>');
  const block = (g) => {
    const fail = g.items.filter((it) => it.level === FAIL).length;
    const warn = g.items.filter((it) => it.level === WARN).length;
    return `<details${fail || warn ? ' open' : ''}><summary>${esc(g.title)} <small>${fail} failed, ${warn} warnings, ${g.items.length} lines</small></summary>${table(g.items)}</details>`;
  };
  // The report contains attack payloads: every value is escaped and the CSP forbids all scripts.
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security test report: ${esc(name)}</title>
<style>
:root{color-scheme:light dark;--line:#8884}
body{font:15px/1.5 system-ui,sans-serif;max-width:960px;margin:0 auto;padding:24px 16px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px}
.totals{display:flex;flex-wrap:wrap;gap:8px;margin:16px 0}
.totals div{border:1px solid var(--line);border-radius:8px;padding:8px 16px;min-width:90px}
.totals b{display:block;font-size:24px}
details{border:1px solid var(--line);border-radius:8px;padding:8px 12px;margin:8px 0}
summary{cursor:pointer;font-weight:600;overflow-wrap:anywhere}summary small{font-weight:400;opacity:.7}
table{border-collapse:collapse;width:100%;margin-top:8px}
td{border-top:1px solid var(--line);padding:6px 4px;vertical-align:top;overflow-wrap:anywhere}
td:first-child{width:72px}
.lvl{display:inline-block;font-size:12px;font-weight:700;border-radius:4px;padding:1px 6px;color:#fff;white-space:nowrap}
.pass{background:#1a7f37}.warn{background:#9a6700}.fail{background:#cf222e}.skip{background:#6e7781}
</style>
</head>
<body>
<h1>Security test report: ${esc(name)}</h1>
<div>${esc(baseUrl)} · ${esc(time)}</div>
<div class="totals">
${LEVELS.map((l) => `<div><b>${counts[l]}</b><span class="lvl ${CLASS[l]}">${l}</span></div>`).join('\n')}
</div>
${diff ? `<h2>Compared with the run of ${esc(diff.previous)}</h2><p>New: ${diff.added.length}</p>${table(diff.added)}<p>No longer seen: ${diff.resolved.length}</p>${table(diff.resolved)}` : ''}
<h2>Details</h2>
${groups.map(block).join('\n')}
<h2>Notes</h2>
<ul>${NOTES.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>
</body>
</html>
`;
}

function sarif({ baseUrl, groups, configFile }) {
  // GitHub code scanning requires a file location on every result: point it at the run's config file.
  const rel = path.relative(process.cwd(), path.resolve(configFile));
  const uri = encodeURI((rel.startsWith('..') || path.isAbsolute(rel) ? path.basename(configFile) : rel).replace(/\\/g, '/'));
  const results = new Map();
  for (const g of groups) {
    for (const it of g.items) {
      if (!ISSUE_LEVELS.has(it.level)) continue;
      const fingerprint = createHash('sha256').update(`${g.id}\n${issueKey(g, it)}`).digest('hex').slice(0, 32);
      results.set(fingerprint, {
        ruleId: g.id,
        level: it.level === FAIL ? 'error' : 'warning',
        message: { text: `${g.title}: ${it.message}` },
        locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 1 } }, logicalLocations: [{ fullyQualifiedName: baseUrl }] }],
        partialFingerprints: { 'websecProbe/v1': fingerprint },
      });
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'websec-probe',
            informationUri: 'https://github.com/a0708532120-oss/websec-probe',
            rules: Object.entries(RULES).map(([id, text]) => ({ id, name: id, shortDescription: { text } })),
          },
        },
        results: [...results.values()],
      },
    ],
  };
}

/** Write the four report files. Returns their paths and the comparison with the previous run (if any). */
export function writeReport({ dir, name, baseUrl, groups, counts, mode, configFile }) {
  mkdirSync(dir, { recursive: true });
  const fileName = name.replace(/[^A-Za-z0-9_-]+/g, '-');
  const prev = previousRun(dir, fileName, baseUrl, mode);
  const diff = prev ? { previous: prev.time, ...compareRuns(prev.groups, groups) } : null;
  const now = new Date();
  const time = now.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  const stamp = now.toISOString().replace(/[:.]/g, '-').slice(0, 23);
  const data = { name, baseUrl, time, mode, counts, groups, diff, configFile };
  const content = {
    md: markdown(data),
    html: html(data),
    sarif: JSON.stringify(sarif(data), null, 2),
    json: JSON.stringify({ name, baseUrl, time, mode, counts, groups }, null, 2),
  };
  const files = {};
  for (const [ext, text] of Object.entries(content)) {
    files[ext] = path.join(dir, `report-${fileName}-${stamp}.${ext}`);
    writeFileSync(files[ext], text, 'utf8');
  }
  return { files, diff };
}
