// ============================================================================
// stdlib/https.ts — the `https` module: http semantics over TLS.
//
// Like http.ts, this file is a thin transport wrapper: message handling
// lives in http-shared.ts (TR-058-B), byte movement in the codegen `tls`
// provider (WinHTTP client / Schannel server on Windows — see the tls
// emitters in TypeScriptRuntime.CodeGeneration). All that is added here
// is TLS-flavoured target/option handling:
//
//   * Default port 443 (URL strings and option objects alike).
//   * `servername` (SNI) and `hostname` honoured for the TLS handshake;
//     `rejectUnauthorized: false` tolerates self-signed development
//     certificates (the WinHTTP adapter sets the ignore-certificate
//     security flags; see EmitTlsBeginRequest in codegen).
//   * Anything else TLS-specific (`ca`, `key`, `cert`, `pfx`,
//     `passphrase`, `ALPNProtocols`, ciphers, session options…) is
//     rejected loudly by name instead of being silently ignored
//     (TR-056-D) — a wrapper that pretends to verify with a custom CA
//     it never loads would be worse than an error.
// ============================================================================

import * as tls from 'tls';
import { serveConnection, makeClientRequest } from './http-shared.ts';

const SUPPORTED_OPTIONS = {
  hostname: true,
  host: true,
  port: true,
  path: true,
  method: true,
  headers: true,
  servername: true,
  rejectUnauthorized: true,
};

// Validates https-specific options on an options-object target and
// returns the normalized TLS settings. String targets have no options
// to validate and take Node's defaults (verify certificates, SNI from
// the URL host).
function tlsSettings(target) {
  let servername = null;
  let rejectUnauthorized = true;
  if (typeof target !== 'string') {
    const keys = Object.keys(target);
    for (let i = 0; i < keys.length; i++) {
      if (!SUPPORTED_OPTIONS[keys[i]]) {
        throw new Error("Unsupported https option '" + keys[i] + "'");
      }
      // Detect presence by key, not by !== undefined: a present `false`
      // is indistinguishable from absent (both read as the zero value).
      if (keys[i] === 'rejectUnauthorized') {
        rejectUnauthorized = target.rejectUnauthorized ? true : false;
      }
    }
    if (target.servername !== undefined) servername = target.servername;
    else if (target.hostname !== undefined) servername = target.hostname;
    else if (target.host !== undefined) servername = target.host;
  }
  return { servername: servername, rejectUnauthorized: rejectUnauthorized };
}

export function request(target, cb) {
  const o = tlsSettings(target);
  return makeClientRequest(
    (t) => tls.connect(t.host, t.port, o.servername === null ? t.host : o.servername, o.rejectUnauthorized),
    target, cb, 443);
}

export function get(target, cb) {
  const r = request(target, cb);
  r.end();
  return r;
}

// Server-side credential options honoured by the Schannel transport
// (TR-057-B): `pfx` (a filesystem path string or a Buffer of PFX bytes)
// plus optional `passphrase`. PEM `key`/`cert` pairs are not honoured by
// the Schannel credential path used here and are rejected by name rather
// than silently ignored — supply a PFX instead.
const SERVER_SUPPORTED_OPTIONS = {
  pfx: true,
  passphrase: true,
};

export function createServer(options, handler) {
  // One-argument form createServer(handler): a missing second argument
  // reads as undefined (zero-filled), which is unambiguous here.
  if (handler === undefined) {
    handler = options;
    options = {};
  }
  if (options === undefined || options === null) options = {};
  const keys = Object.keys(options);
  let pfx = null;
  let passphrase = null;
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i];
    if (!SERVER_SUPPORTED_OPTIONS[k]) {
      throw new Error("Unsupported https option '" + k + "'");
    }
    if (k === 'pfx') pfx = options.pfx;
    else if (k === 'passphrase') passphrase = options.passphrase;
  }
  // No pfx -> the codegen provider falls back to its embedded development
  // certificate (TR-057-A).
  return tls.createServer(pfx, passphrase, (socket) => serveConnection(socket, handler));
}
