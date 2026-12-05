// Save and read test profiles (same format as the command-line config file) in one folder.
// Passwords, tokens and cookies are never written to disk: they must be ${NAME} variables.

import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';

export const NAME_PATTERN = /^[A-Za-z0-9_-]{1,60}$/;
const IS_VARIABLE = /^\$\{[A-Z0-9_]+\}$/;
const SECRET_FIELD = /pass|mat.?khau|secret|token|otp/i;
const PASSWORD_FIELD = /pass|mat.?khau/i;

export class RequestError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const varNameFrom = (s) => s.toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '');

/**
 * Replace secret values still written as plain text with ${NAME} variables. Looks inside login and loginB:
 * token, cookie, every value in headers, and body fields whose name looks like a password, token or OTP.
 * Returns { config, removed } where removed lists the replaced locations.
 */
export function stripSecrets(cfg) {
  const copy = structuredClone(cfg);
  const removed = [];
  for (const [key, suffix] of [['login', ''], ['loginB', '_B']]) {
    const d = copy[key];
    if (!d || typeof d !== 'object') continue;
    const replace = (obj, k, varName, where) => {
      const v = obj[k];
      if ((typeof v === 'string' && v !== '' && !IS_VARIABLE.test(v)) || (v !== undefined && v !== null && typeof v !== 'string')) {
        obj[k] = '${' + varName + suffix + '}';
        removed.push(where);
      }
    };
    replace(d, 'token', 'WSP_TOKEN', `${key}.token`);
    replace(d, 'cookie', 'WSP_COOKIE', `${key}.cookie`);
    if (d.headers && typeof d.headers === 'object') {
      for (const k of Object.keys(d.headers)) replace(d.headers, k, `WSP_HEADER_${varNameFrom(k)}`, `${key}.headers.${k}`);
    }
    if (d.body && typeof d.body === 'object') {
      for (const k of Object.keys(d.body)) {
        if (SECRET_FIELD.test(k)) replace(d.body, k, PASSWORD_FIELD.test(k) ? 'WSP_PASS' : `WSP_${varNameFrom(k)}`, `${key}.body.${k}`);
      }
    }
  }
  return { config: copy, removed };
}

export function profileStore(dir) {
  const fileOf = (name) => {
    if (typeof name !== 'string' || !NAME_PATTERN.test(name)) throw new RequestError(400, 'A profile name may only contain letters A-Z, digits, "-" and "_", up to 60 characters');
    return path.join(dir, `${name}.json`);
  };
  return {
    list() {
      if (!existsSync(dir)) return [];
      return readdirSync(dir)
        .filter((f) => f.endsWith('.json'))
        .map((f) => f.slice(0, -5))
        .filter((n) => NAME_PATTERN.test(n))
        .sort((a, b) => a.localeCompare(b));
    },
    read(name) {
      const p = fileOf(name);
      if (!existsSync(p)) throw new RequestError(404, `No profile named "${name}"`);
      try {
        return JSON.parse(readFileSync(p, 'utf8'));
      } catch {
        throw new RequestError(422, `Profile "${name}" is not valid JSON`);
      }
    },
    save(name, cfg) {
      const p = fileOf(name);
      if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) throw new RequestError(400, 'The config must be a JSON object');
      const { config, removed } = stripSecrets(cfg);
      mkdirSync(dir, { recursive: true });
      const tmp = `${p}.${process.pid}.tmp`;
      writeFileSync(tmp, JSON.stringify(config, null, 2) + '\n', 'utf8');
      renameSync(tmp, p);
      return { removed };
    },
    remove(name) {
      const p = fileOf(name);
      if (!existsSync(p)) throw new RequestError(404, `No profile named "${name}"`);
      unlinkSync(p);
    },
  };
}
