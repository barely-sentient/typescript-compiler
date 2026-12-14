// ============================================================================
// stdlib/os.ts — the `os` module: homedir/tmpdir from process.env, uptime/
// cpus/memory/release/hostname over the `os-primitives` provider (TR-066).
// All Node policy (env fallbacks, cpus() entry shape, loadavg zeros on
// Windows, release() unpacking) lives here; codegen only fetches raw system
// values. networkInterfaces throws until GetAdaptersAddresses is bound.
// ============================================================================

import * as prim from 'os-primitives';

export function platform() {
  return prim.platform();
}

export function arch() {
  return prim.arch();
}

export function type() {
  if (prim.platform() === 'win32') return 'Windows_NT';
  return 'Linux';
}

export function release() {
  const packed = prim.releasePacked();
  if (packed === 0) return '';
  const build = packed % 100000;
  const rest = (packed - build) / 100000;
  const minor = rest % 100;
  const major = (rest - minor) / 100;
  return major + '.' + minor + '.' + build;
}

export function hostname() {
  return prim.hostname();
}

export function homedir() {
  const userProfile = process.env.USERPROFILE;
  if (userProfile !== undefined) return userProfile;
  const home = process.env.HOME;
  if (home !== undefined) return home;
  return '';
}

export function tmpdir() {
  if (prim.platform() === 'win32') {
    const temp = process.env.TEMP;
    if (temp !== undefined) return temp;
    const tmp = process.env.TMP;
    if (tmp !== undefined) return tmp;
    return 'C:\\Windows\\Temp';
  }
  const tmpdirEnv = process.env.TMPDIR;
  if (tmpdirEnv !== undefined) return tmpdirEnv;
  return '/tmp';
}

export function uptime() {
  return prim.uptimeMs() / 1000;
}

export function totalmem() {
  return prim.totalMem();
}

export function freemem() {
  return prim.freeMem();
}

export function cpus() {
  const count = prim.cpuCount();
  const model = prim.cpuModel().trim();
  const out = [];
  for (let i = 0; i < count; i++) {
    out.push({
      model: model,
      speed: 0,
      times: { user: 0, nice: 0, sys: 0, idle: 0, irq: 0 },
    });
  }
  return out;
}

export function loadavg() {
  // Node returns [0, 0, 0] on Windows.
  return [0, 0, 0];
}

export function endianness() {
  return 'LE';
}

export function networkInterfaces() {
  const e = new Error('os.networkInterfaces is not supported in this runtime (until GetAdaptersAddresses is bound)');
  e.code = 'ERR_UNSUPPORTED_OPERATION';
  throw e;
}

function eolText() {
  if (prim.platform() === 'win32') return '\r\n';
  return '\n';
}

export const EOL = eolText();

// Default-import surface (`import os from 'os'`).
const osNamespace = {
  platform: platform,
  arch: arch,
  type: type,
  release: release,
  hostname: hostname,
  homedir: homedir,
  tmpdir: tmpdir,
  uptime: uptime,
  totalmem: totalmem,
  freemem: freemem,
  cpus: cpus,
  loadavg: loadavg,
  endianness: endianness,
  networkInterfaces: networkInterfaces,
  EOL: EOL,
};
export default osNamespace;
