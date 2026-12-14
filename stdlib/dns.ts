// ============================================================================
// stdlib/dns.ts — the `dns` module: lookup/resolve/resolve4/resolve6/reverse
// in TypeScript over the `dns-primitives` provider (getaddrinfo/getnameinfo).
// Address-family filtering happens in the prim hints; IP classification
// (isIP/isIPv4/isIPv6) is pure TypeScript below. getServers returns the
// configured server list (empty by default; setServers stores a list here —
// this runtime performs no custom-server queries).
// ============================================================================

import * as prim from 'dns-primitives';

let servers = [];

function dnsError(code, syscall, hostname) {
  const e = new Error(syscall + ' ' + code + ' ' + hostname);
  e.code = code;
  e.syscall = syscall;
  e.hostname = hostname;
  return e;
}

function familyOf(address) {
  return isIPv6(address) ? 6 : 4;
}

export function lookup(hostname, options, callback) {
  let opts = {};
  let cb = callback;
  if (typeof options === 'function') cb = options;
  else if (options !== undefined) opts = options;
  if (typeof cb !== 'function') {
    const e = new Error('lookup requires a callback');
    e.code = 'ERR_INVALID_ARG_TYPE';
    throw e;
  }
  const famHint = opts.family === 4 ? 2 : opts.family === 6 ? 10 : 0;
  const list = prim.resolveAll(hostname, famHint);
  if (list === null || list.length === 0) {
    cb(dnsError('ENOTFOUND', 'getaddrinfo', hostname), undefined, undefined);
    return;
  }
  if (opts.all) {
    const out = [];
    for (let i = 0; i < list.length; i++) {
      out.push({ address: list[i], family: familyOf(list[i]) });
    }
    cb(null, out);
    return;
  }
  cb(null, list[0], familyOf(list[0]));
}

function resolveFamily(hostname, famHint, cb) {
  if (typeof cb !== 'function') {
    const e = new Error('dns.resolve requires a callback');
    e.code = 'ERR_INVALID_ARG_TYPE';
    throw e;
  }
  const list = prim.resolveAll(hostname, famHint);
  if (list === null || list.length === 0) {
    cb(dnsError('ENOTFOUND', 'getaddrinfo', hostname), undefined);
    return;
  }
  cb(null, list);
}

export function resolve4(hostname, callback) {
  resolveFamily(hostname, 2, callback);
}

export function resolve6(hostname, callback) {
  resolveFamily(hostname, 10, callback);
}

export function resolve(hostname, rrtype, callback) {
  let type = rrtype;
  let cb = callback;
  if (typeof rrtype === 'function') { cb = rrtype; type = 'A'; }
  if (type === 'A') { resolve4(hostname, cb); return; }
  if (type === 'AAAA') { resolve6(hostname, cb); return; }
  const e = new Error('unsupported record type \'' + type + '\'');
  e.code = 'ERR_INVALID_ARG_VALUE';
  throw e;
}

export function reverse(ip, callback) {
  if (typeof callback !== 'function') {
    const e = new Error('reverse requires a callback');
    e.code = 'ERR_INVALID_ARG_TYPE';
    throw e;
  }
  const host = prim.reverseLookup(ip);
  if (host === null) {
    callback(dnsError('ENOTFOUND', 'getnameinfo', ip), undefined);
    return;
  }
  callback(null, [host]);
}

export function getServers() {
  return servers;
}

export function setServers(newServers) {
  servers = newServers;
}

function isDigitChar(ch) {
  const c = ch.charCodeAt(0);
  return c >= 48 && c <= 57;
}

export function isIPv4(str) {
  if (typeof str !== 'string') return false;
  const parts = str.split('.');
  if (parts.length !== 4) return false;
  for (let p = 0; p < 4; p++) {
    const part = parts[p];
    if (part.length === 0 || part.length > 3) return false;
    if (part.length > 1 && part.charAt(0) === '0') return false;
    let value = 0;
    for (let i = 0; i < part.length; i++) {
      const ch = part.charAt(i);
      if (!isDigitChar(ch)) return false;
      value = value * 10 + (ch.charCodeAt(0) - 48);
    }
    if (value > 255) return false;
  }
  return true;
}

function isHexGroup(s) {
  if (s.length === 0 || s.length > 4) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charAt(i).charCodeAt(0);
    const ok = (c >= 48 && c <= 57) || (c >= 97 && c <= 102) || (c >= 65 && c <= 70);
    if (!ok) return false;
  }
  return true;
}

// Self-contained IPv6 validation (single function, local int counters only):
// helper-function numeric returns have unreliable static types in this
// compiler (string-layout leaks), so all scans/comparisons stay local.
export function isIPv6(str) {
  if (typeof str !== 'string' || str.length === 0) return false;
  // Locate '::' (at most one allowed).
  let dc = -1;
  for (let i = 0; i + 1 < str.length; i++) {
    if (str.charAt(i) === ':' && str.charAt(i + 1) === ':') {
      if (dc >= 0) return false;
      dc = i;
      i = i + 1;
    }
  }
  // Count groups in [from, to): returns count via groupCount, or sets bad.
  let groupCount = 0;
  let bad = false;
  for (let side = 0; side < 2 && !bad; side++) {
    let from = 0;
    let to = str.length;
    if (dc >= 0) {
      if (side === 0) { to = dc; }
      else { from = dc + 2; }
    }
    if (side === 1 && dc < 0) break;
    if (from > to) { bad = true; break; }
    if (from === to) continue;
    let i = from;
    while (i <= to) {
      let j = i;
      while (j < to && str.charAt(j) !== ':') j = j + 1;
      // group = str[i..j): hex group, or dotted-quad tail (counts 2) when
      // it is the final group of the whole string.
      let hasDot = false;
      for (let k = i; k < j; k++) {
        if (str.charAt(k) === '.') hasDot = true;
      }
      if (hasDot) {
        if (j !== to || side === 0) { bad = true; break; }
        let quad = '';
        for (let k = i; k < j; k++) quad = quad + str.charAt(k);
        if (!isIPv4(quad)) { bad = true; break; }
        groupCount = groupCount + 2;
      } else {
        const glen = j - i;
        if (glen === 0 || glen > 4) { bad = true; break; }
        let ok = true;
        for (let k = i; k < j; k++) {
          const c = str.charAt(k).charCodeAt(0);
          const isOk = (c >= 48 && c <= 57) || (c >= 97 && c <= 102) || (c >= 65 && c <= 70);
          if (!isOk) ok = false;
        }
        if (!ok) { bad = true; break; }
        groupCount = groupCount + 1;
      }
      if (j === to) break;
      i = j + 1;
      if (i > to) { bad = true; break; }
    }
  }
  if (bad) return false;
  if (dc >= 0) return groupCount < 8;
  return groupCount === 8;
}

export function isIP(str) {
  if (isIPv4(str)) return 4;
  if (isIPv6(str)) return 6;
  return 0;
}

function unsupported(name) {
  return function () {
    const e = new Error(name + ' is not supported in this runtime');
    e.code = 'ERR_UNSUPPORTED_OPERATION';
    throw e;
  };
}

export const resolveCname = unsupported('dns.resolveCname');
export const resolveMx = unsupported('dns.resolveMx');
export const resolveNs = unsupported('dns.resolveNs');
export const resolveTxt = unsupported('dns.resolveTxt');
export const resolveSrv = unsupported('dns.resolveSrv');
export const resolvePtr = unsupported('dns.resolvePtr');
export const resolveNaptr = unsupported('dns.resolveNaptr');
export const getDefaultResultOrder = unsupported('dns.getDefaultResultOrder');
export const setDefaultResultOrder = unsupported('dns.setDefaultResultOrder');

// Default-import surface (`import dns from 'dns'`).
const dnsNamespace = {
  lookup: lookup,
  resolve: resolve,
  resolve4: resolve4,
  resolve6: resolve6,
  reverse: reverse,
  getServers: getServers,
  setServers: setServers,
  isIP: isIP,
  isIPv4: isIPv4,
  isIPv6: isIPv6,
  resolveCname: resolveCname,
  resolveMx: resolveMx,
  resolveNs: resolveNs,
  resolveTxt: resolveTxt,
  resolveSrv: resolveSrv,
  resolvePtr: resolvePtr,
  resolveNaptr: resolveNaptr,
  getDefaultResultOrder: getDefaultResultOrder,
  setDefaultResultOrder: setDefaultResultOrder,
};
export default dnsNamespace;
