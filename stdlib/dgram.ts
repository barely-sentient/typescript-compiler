// ============================================================================
// stdlib/dgram.ts — the `dgram` module: UDP sockets in TypeScript over the
// `dgram-primitives` codegen provider (Winsock socket/bind/sendto/recvfrom,
// non-blocking receives driven by the drain-loop dgram step). Listener
// registries and argument handling live here; codegen owns sockets, address
// packing, datagram delivery, and rinfo construction.
// ============================================================================

import * as prim from 'dgram-primitives';

const KIND_MESSAGE = 0;
const KIND_LISTENING = 1;
const KIND_ERROR = 2;
const KIND_CLOSE = 3;

function errnoError(errno, syscall) {
  const e = new Error(syscall + ' ' + errno);
  e.code = 'ERR_' + errno;
  e.errno = -errno;
  e.syscall = syscall;
  return e;
}

function normalizeHost(host) {
  // inet_addr has no hostname resolution; map the common loopback name.
  if (host === 'localhost') return '127.0.0.1';
  return host;
}

function scheduleError(fire, errno, syscall) {
  setTimeout(() => { fire('error', errnoError(errno, syscall), undefined); }, 0);
}

export function createSocket(typeOrOptions, callback) {
  let type = typeOrOptions;
  let cb = callback;
  if (typeOrOptions !== null && typeof typeOrOptions === 'object') {
    type = typeOrOptions.type;
    if (cb === undefined) cb = typeOrOptions.onmessage;
  }
  if (type !== 'udp4') {
    const e = new Error('dgram socket type \'' + type + '\' is not supported (only \'udp4\')');
    e.code = 'ERR_INVALID_ARG_VALUE';
    throw e;
  }
  const rawOrErr = prim.createSocket();
  const listeners = { message: [], listening: [], error: [], close: [] };
  function fire(ev, a, b) {
    const arr = listeners[ev];
    if (arr === undefined) return;
    for (let i = 0; i < arr.length; i++) arr[i](a, b);
  }
  if (rawOrErr < 0) {
    const err = errnoError(-rawOrErr, 'socket');
    const dead = {
      bind: () => dead,
      send: () => dead,
      close: () => dead,
      address: () => ({ address: '0.0.0.0', port: 0, family: 'IPv4' }),
      on: (ev2, cb2) => {
        if (ev2 === 'error') setTimeout(() => { cb2(err); }, 0);
        return dead;
      },
    };
    return dead;
  }
  const raw = rawOrErr;
  prim.setCallback(raw, KIND_MESSAGE, (msg, rinfo) => { fire('message', msg, rinfo); });
  prim.setCallback(raw, KIND_LISTENING, () => { fire('listening', undefined, undefined); });
  prim.setCallback(raw, KIND_ERROR, (e) => { fire('error', e, undefined); });
  prim.setCallback(raw, KIND_CLOSE, () => { fire('close', undefined, undefined); });

  const socket = {
    bind: (port, hostOrCb, cbOpt) => {
      let host = null;
      let bindCb = cbOpt;
      if (typeof hostOrCb === 'function') bindCb = hostOrCb;
      else if (hostOrCb !== undefined) host = hostOrCb;
      const err = prim.bind(raw, port, normalizeHost(host));
      if (err < 0) {
        scheduleError(fire, -err, 'bind');
        if (typeof bindCb === 'function') bindCb(errnoError(-err, 'bind'));
        return socket;
      }
      // Listening fires on the next drain pass (prim step) or immediately
      // when no loop work remains; deliver via the prim callback queue by
      // scheduling through the same setTimeout channel the step uses.
      setTimeout(() => {
        fire('listening', undefined, undefined);
        if (typeof bindCb === 'function') bindCb();
      }, 0);
      return socket;
    },
    send: (data, portOrCb, hostOrCb, cbOpt) => {
      let port = portOrCb;
      let host = hostOrCb;
      let sendCb = cbOpt;
      if (typeof portOrCb === 'function') {
        const e = new Error('send requires a port and address (connected send is not supported)');
        e.code = 'ERR_INVALID_ARG_TYPE';
        throw e;
      }
      if (typeof hostOrCb === 'function') { sendCb = hostOrCb; host = undefined; }
      const buf = Buffer.isBuffer(data) ? data : Buffer.from('' + data);
      const n = prim.send(raw, buf, port, normalizeHost(host));
      if (typeof sendCb === 'function') {
        if (n < 0) sendCb(errnoError(-n, 'sendto'));
        else sendCb(null, n);
      }
      return socket;
    },
    close: (cb) => {
      prim.close(raw);
      setTimeout(() => {
        fire('close', undefined, undefined);
        if (typeof cb === 'function') cb();
      }, 0);
      return socket;
    },
    address: () => {
      return {
        address: prim.getAddress(raw),
        port: prim.getBoundPort(raw),
        family: 'IPv4',
      };
    },
    on: (event, cb2) => {
      const arr = listeners[event];
      if (arr !== undefined) arr.push(cb2);
      return socket;
    },
  };
  if (typeof cb === 'function') socket.on('message', cb);
  return socket;
}

function unsupported(name) {
  return function () {
    const e = new Error(name + ' is not supported in this runtime');
    e.code = 'ERR_UNSUPPORTED_OPERATION';
    throw e;
  };
}

export const createBind = unsupported('dgram.createBind');
export const isIP = unsupported('dgram.isIP');
export const isIPv4 = unsupported('dgram.isIPv4');
export const isIPv6 = unsupported('dgram.isIPv6');

// Default-import surface (`import dgram from 'dgram'`).
const dgramNamespace = {
  createSocket: createSocket,
  createBind: createBind,
  isIP: isIP,
  isIPv4: isIPv4,
  isIPv6: isIPv6,
};
export default dgramNamespace;
