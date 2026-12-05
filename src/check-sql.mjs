// SQL injection detection: only error-provoking strings and true/false comparison. No payloads that extract data
// and no time-based strings that slow the server down, so a real database is not harmed.

import { fill } from './http.mjs';
import { FAIL, PASS, SKIP, WARN } from './levels.mjs';

// Common SQL syntax error signatures from each database engine.
const ERROR_SIGNATURES = [
  /SQL syntax.*MySQL|Warning.*mysqli?_/i,
  /PostgreSQL.*ERROR|pg_query\(\)|org\.postgresql/i,
  /SQLite3?::|sqlite3\.OperationalError|near ".*": syntax error/i,
  /Microsoft OLE DB Provider|Unclosed quotation mark|System\.Data\.SqlClient/i,
  /ORA-\d{5}/,
  /SQLSTATE\[\w+\]/,
  /quoted string not properly terminated/i,
];

// Strings that cause a syntax error when the value is concatenated straight into SQL, and do nothing else.
const ERROR_PAYLOADS = [`'`, `''`, `\\`, `' --`, `" --`];

// True/false pairs: a condition that is always true and one that is always false. If the server filters on
// them without escaping, the two responses differ (more or fewer records, or the tested record disappears).
const TRUE_FALSE_PAIRS = [
  { yes: `' OR '1'='1`, no: `' OR '1'='2` },
  { yes: `" OR "1"="1`, no: `" OR "1"="2` },
  { yes: `1 OR 1=1`, no: `1 OR 1=2` },
];

const hasSqlError = (text) => ERROR_SIGNATURES.some((m) => m.test(text));

async function sendPayload(session, item, table) {
  const url = fill(item.url, table, {});
  if (item.body !== undefined) {
    return session.request(url, { method: item.method ?? 'POST', body: fill(item.body, table) });
  }
  return session.request(url, { method: item.method ?? 'GET' });
}

/** Probe one input (URL parameter or body field) for SQL injection. item: { url, method, body }. */
export async function probeSqlInjection(session, item) {
  const results = [];
  const label = item.url ?? JSON.stringify(item.body);

  // 1) syntax-breaking strings: look for SQL error messages in the response
  let sawError = false;
  for (const payload of ERROR_PAYLOADS) {
    let res;
    try {
      res = await sendPayload(session, item, { PAYLOAD: payload });
    } catch (e) {
      results.push({ level: SKIP, message: `${label} / ${JSON.stringify(payload)}: request failed (${e.message})` });
      continue;
    }
    if (res.status >= 500 || hasSqlError(res.text)) {
      sawError = true;
      const evidence = res.status >= 500 && !hasSqlError(res.text) ? `server error ${res.status} on a single quote` : 'an SQL syntax error message leaks into the response';
      results.push({ level: FAIL, message: `${label} / ${JSON.stringify(payload)}: ${evidence}, a sign that input is concatenated straight into SQL` });
    }
  }
  if (!sawError) results.push({ level: PASS, message: `${label}: no SQL syntax error when sending quote characters` });

  // 2) true/false: an always-true condition must not answer differently from an always-false one
  // (unless both are refused the same way)
  let differs = false;
  for (const pair of TRUE_FALSE_PAIRS) {
    let resYes, resNo;
    try {
      resYes = await sendPayload(session, item, { PAYLOAD: pair.yes });
      resNo = await sendPayload(session, item, { PAYLOAD: pair.no });
    } catch (e) {
      results.push({ level: SKIP, message: `${label} / ${pair.yes}: request failed (${e.message})` });
      continue;
    }
    if (resYes.status >= 400 && resNo.status >= 400) continue; // both refused: no conclusion
    const statusDiffers = resYes.status !== resNo.status;
    const lengthDiffers = Math.abs(resYes.buf.length - resNo.buf.length) > Math.max(8, resNo.buf.length * 0.02);
    if (statusDiffers || lengthDiffers) {
      differs = true;
      results.push({
        level: FAIL,
        message: `${label}: condition "${pair.yes}" (${resYes.status}, ${resYes.buf.length} bytes) differs from "${pair.no}" (${resNo.status}, ${resNo.buf.length} bytes): the SQL condition appears to be concatenated instead of using bound parameters (prepared statements)`,
      });
    }
  }
  if (!differs && !sawError) results.push({ level: PASS, message: `${label}: the response does not change between true and false conditions` });
  else if (!differs) results.push({ level: WARN, message: `${label}: syntax error seen but not confirmed by the true/false comparison; review by hand` });

  return results;
}
