// Access control (IDOR, Insecure Direct Object Reference): can account B, or a visitor who is not signed in,
// read or change account A's data by changing the identifier in the URL?
// Only replays the requests declared in the config; never guesses other identifiers.

import { fill, getPath } from './http.mjs';
import { FAIL, PASS, SKIP } from './levels.mjs';

const ok = (status) => status >= 200 && status < 300;

/**
 * item: { name, url (with {{ID}}), method, sampleId } or { name, url, method, create: { url, method, body, idPath } }.
 * "create" creates a sample record with account A, then reads its id at "idPath" (default "id"). Use "sampleId"
 * when you already know the id of a record owned by account A.
 */
export async function probeIdor(sessionA, sessionB, item) {
  let id = item.sampleId;
  if (item.create) {
    let res;
    try {
      res = await sessionA.request(fill(item.create.url, {}), { method: item.create.method ?? 'POST', body: item.create.body });
    } catch (e) {
      return [{ level: SKIP, message: `${item.name}: could not create a sample record with account A (${e.message})` }];
    }
    id = getPath(res.json, item.create.idPath ?? 'id');
    if (!id) return [{ level: SKIP, message: `${item.name}: created a sample record but found no id at "${item.create.idPath ?? 'id'}"` }];
  }
  if (!id) return [{ level: SKIP, message: `${item.name}: missing "sampleId" or "create", so there is no record of account A to test with` }];

  const url = fill(item.url, { ID: String(id) }, {});
  const method = item.method ?? 'GET';
  const results = [];

  // Confirm account A can access the record itself, to avoid false reports when the id expired or the path is wrong.
  let resA;
  try {
    resA = await sessionA.request(url, { method });
  } catch (e) {
    return [{ level: SKIP, message: `${item.name}: request to "${url}" failed (${e.message})` }];
  }
  if (!ok(resA.status)) return [{ level: SKIP, message: `${item.name}: account A itself got ${resA.status} from "${url}", cannot continue` }];

  if (sessionB) {
    try {
      const resB = await sessionB.request(url, { method });
      results.push(
        ok(resB.status)
          ? { level: FAIL, message: `${item.name}: account B can ${method} "${url}" (account A's data, ${resB.status}): ownership is not checked` }
          : { level: PASS, message: `${item.name}: account B is refused (${resB.status})` },
      );
    } catch (e) {
      results.push({ level: SKIP, message: `${item.name} / account B: request failed (${e.message})` });
    }
  } else {
    results.push({ level: SKIP, message: `${item.name}: no "loginB" in the config, so a second account was not tried` });
  }

  try {
    const resAnon = await sessionA.request(url, { method, noCookies: true });
    results.push(
      ok(resAnon.status)
        ? { level: FAIL, message: `${item.name}: a visitor who is not signed in can ${method} "${url}" (${resAnon.status})` }
        : { level: PASS, message: `${item.name}: a visitor who is not signed in is refused (${resAnon.status})` },
    );
  } catch (e) {
    results.push({ level: SKIP, message: `${item.name} / not signed in: request failed (${e.message})` });
  }

  return results;
}
