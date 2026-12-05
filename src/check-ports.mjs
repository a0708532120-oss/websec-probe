// Open TCP port check on the target host itself (the host of "baseUrl" in the config).
// No address ranges and no other hosts: only the host of "baseUrl" is probed, to warn users when their web
// application exposes an admin or database service alongside it (SSH, Remote Desktop, databases...).

import net from 'node:net';
import { FAIL, PASS, SKIP, WARN } from './levels.mjs';

// FAIL for plain-text services or services commonly hit by automated password guessing; WARN for powerful but
// encrypted admin services, which should be open only when needed and restricted by source address.
export const KNOWN_PORTS = [
  { port: 21, name: 'FTP', level: FAIL },
  { port: 22, name: 'SSH', level: WARN },
  { port: 23, name: 'Telnet', level: FAIL },
  { port: 25, name: 'SMTP', level: WARN },
  { port: 139, name: 'NetBIOS/SMB', level: FAIL },
  { port: 445, name: 'SMB', level: FAIL },
  { port: 1433, name: 'SQL Server', level: FAIL },
  { port: 3306, name: 'MySQL', level: FAIL },
  { port: 3389, name: 'Remote Desktop (RDP)', level: WARN },
  { port: 5432, name: 'PostgreSQL', level: FAIL },
  { port: 5900, name: 'VNC', level: FAIL },
  { port: 6379, name: 'Redis', level: FAIL },
  { port: 9200, name: 'Elasticsearch', level: FAIL },
  { port: 27017, name: 'MongoDB', level: FAIL },
];

/** Hosts treated as internal: loopback, private IPv4 ranges and local-only names. */
export function isInternalHost(host) {
  return (
    /^(127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(host) ||
    host === 'localhost' ||
    host === '::1' ||
    host === '[::1]' ||
    /\.(local|localhost|test)$/.test(host)
  );
}

/** Try a TCP connection to one port. true when it connects within the timeout. */
function isOpen(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const s = net.connect({ host, port });
    const done = (result) => {
      s.removeAllListeners();
      s.destroy();
      resolve(result);
    };
    s.setTimeout(timeoutMs, () => done(false));
    s.once('connect', () => done(true));
    s.once('error', () => done(false));
  });
}

/**
 * Probe the KNOWN_PORTS on the host of baseUrl. Returns SKIP when the host is not internal and the config
 * does not confirm that testing it is allowed ("ports.confirmPublic").
 */
export async function probePorts(baseUrl, cfg = {}) {
  const host = new URL(baseUrl).hostname;
  if (!isInternalHost(host) && !cfg.confirmPublic) {
    return [{ level: SKIP, message: `${host}: ports not probed because this is not an internal host. Set "ports": { "confirmPublic": true } in the config if you are allowed to test this host` }];
  }
  const timeoutMs = cfg.timeoutMs ?? 800;
  const results = await Promise.all(KNOWN_PORTS.map(async (p) => ({ ...p, open: await isOpen(host, p.port, timeoutMs) })));
  const open = results.filter((p) => p.open);
  if (!open.length) return [{ level: PASS, message: `${host}: none of the ${results.length} admin and database ports probed is open` }];
  return open.map((p) => ({
    level: p.level,
    message: `${host}:${p.port} (${p.name}) is open. If it does not need outside access, close it or restrict it with a firewall or private network (VPN)`,
  }));
}
