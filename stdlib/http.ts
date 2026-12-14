// ============================================================================
// stdlib/http.ts — the `http` module (server + client) over net sockets.
//
// This file is intentionally thin: all message-layer behaviour lives in
// http-shared.ts (shared with https, TR-058-B); all byte movement lives
// in the codegen `net` primitives (the ADR-0001 layering, TR-058-A).
// What remains here is the transport selection: TCP sockets from `net`.
// ============================================================================

import * as net from 'net';
import { serveConnection, makeClientRequest } from './http-shared.ts';

export function createServer(handler) {
  return net.createServer((socket) => serveConnection(socket, handler));
}

export function request(target, cb) {
  return makeClientRequest((t) => net.connect(t.port, t.host), target, cb);
}

export function get(target, cb) {
  const r = request(target, cb);
  r.end();
  return r;
}
