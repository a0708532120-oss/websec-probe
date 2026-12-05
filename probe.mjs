#!/usr/bin/env node
// websec-probe: attacks a web application the way an attacker would, then reports whether it held.
// Usage:  node probe.mjs <config.json> [--report-dir <dir>] [--headers-only]
// Web UI: node web/server.mjs
// Run it only against systems you own or are allowed to test.

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FAIL, PASS, SKIP, WARN } from './src/levels.mjs';
import { writeReport } from './src/report.mjs';
import { getBaseUrl, runProbe } from './src/run.mjs';

const args = process.argv.slice(2);
const configPath = args.find((a) => !a.startsWith('--'));
if (!configPath) {
  console.error('Usage: node probe.mjs <config.json> [--report-dir <dir>] [--headers-only]');
  process.exit(2);
}
const flag = (name) => {
  const i = args.indexOf(name);
  return i < 0 ? undefined : args[i + 1] && !args[i + 1].startsWith('--') ? args[i + 1] : true;
};
const headersOnly = Boolean(flag('--headers-only'));

const cfg = JSON.parse(readFileSync(configPath, 'utf8'));
try {
  getBaseUrl(cfg);
} catch (e) {
  console.error(e.message);
  process.exit(2);
}

const COLOR = { [PASS]: '\x1b[32m', [FAIL]: '\x1b[31m', [WARN]: '\x1b[33m', [SKIP]: '\x1b[90m' };
const { baseUrl, groups, counts } = await runProbe(cfg, {
  headersOnly,
  onStart: ({ name, baseUrl, runId }) => console.log(`Testing: ${name}\nTarget: ${baseUrl}\nRun marker: ${runId}`),
  onGroup: (g) => {
    console.log(`\n== ${g.title} ==`);
    for (const it of g.items) console.log(`${COLOR[it.level] ?? ''}${it.level.padEnd(5)}\x1b[0m ${it.message}`);
  },
});

console.log(`\nSummary: ${counts[PASS]} passed, ${counts[WARN]} warnings, ${counts[FAIL]} failed, ${counts[SKIP]} skipped`);
const dir = typeof flag('--report-dir') === 'string' ? flag('--report-dir') : path.join(path.dirname(fileURLToPath(import.meta.url)), 'reports');
const { files, diff } = writeReport({ dir, name: cfg.name ?? 'app', baseUrl, groups, counts, mode: headersOnly ? 'headers-only' : 'full', configFile: configPath });
if (diff) console.log(`Compared with the run of ${diff.previous}: ${diff.added.length} new issues, ${diff.resolved.length} no longer seen`);
console.log(`Reports: ${files.md}\n         ${files.html}\n         ${files.sarif}`);
process.exit(counts[FAIL] > 0 ? 1 : 0);
