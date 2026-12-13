namespace TypeScriptRuntime.CodeGeneration;

/// <summary>
/// Bundled SDK module sources (layered SDK, ADR-0001): higher-level Node
/// modules written in TypeScript over codegen primitives (`net` sockets),
/// linked in at compile time when imported — mirroring Node's own lib.
/// `http` composes shared head parse/build and one body decoder over
/// `net` socket objects; `https` will wrap the same layers with a TLS
/// transport (TR-056/TR-057).
/// </summary>
internal static class SdkSources
{
    /// <summary>SDK specifier (node: prefix stripped) → TypeScript source.</summary>
    public static readonly Dictionary<string, string> BySpecifier = new(StringComparer.Ordinal)
    {
        ["http"] = Http,
    };

    public const string Http = """
        import * as net from 'net';

        function concatBuf(a, b) {
          const out = Buffer.alloc(a.length + b.length);
          for (let i = 0; i < a.length; i++) out[i] = a[i];
          for (let j = 0; j < b.length; j++) out[a.length + j] = b[j];
          return out;
        }

        function sliceBuf(b, from, to) {
          const out = Buffer.alloc(to - from);
          for (let i = from; i < to; i++) out[i - from] = b[i];
          return out;
        }

        function findHeadEnd(b) {
          for (let i = 0; i + 3 < b.length; i++) {
            if (b[i] === 13 && b[i + 1] === 10 && b[i + 2] === 13 && b[i + 3] === 10) return i + 4;
          }
          return -1;
        }

        function findCRLF(b, from) {
          for (let i = from; i + 1 < b.length; i++) {
            if (b[i] === 13 && b[i + 1] === 10) return i;
          }
          return -1;
        }

        function parseHexAt(b, from, to) {
          let v = 0;
          for (let i = from; i < to; i++) {
            const c = b[i];
            let d = 0;
            if (c >= 48 && c <= 57) d = c - 48;
            else if (c >= 97 && c <= 102) d = c - 87;
            else if (c >= 65 && c <= 70) d = c - 55;
            else return -1;
            v = v * 16 + d;
          }
          return v;
        }

        function trimStr(s) {
          let a = 0;
          let z = s.length;
          while (a < z && (s.charCodeAt(a) === 32 || s.charCodeAt(a) === 9)) a++;
          while (z > a && (s.charCodeAt(z - 1) === 32 || s.charCodeAt(z - 1) === 9)) z--;
          return s.substring(a, z);
        }

        function parseHeaders(lines, from) {
          const headers = {};
          for (let i = from; i < lines.length; i++) {
            const line = lines[i];
            const idx = line.indexOf(':');
            if (idx < 0) continue;
            const name = line.substring(0, idx).toLowerCase();
            headers[name] = trimStr(line.substring(idx + 1));
          }
          return headers;
        }

        function parseDecimal(s) {
          let v = 0;
          let any = false;
          for (let i = 0; i < s.length; i++) {
            const c = s.charCodeAt(i);
            if (c < 48 || c > 57) break;
            v = v * 10 + (c - 48);
            any = true;
          }
          return any ? v : -1;
        }

        function reasonPhrase(code) {
          if (code === 200) return 'OK';
          if (code === 201) return 'Created';
          if (code === 202) return 'Accepted';
          if (code === 204) return 'No Content';
          if (code === 301) return 'Moved Permanently';
          if (code === 302) return 'Found';
          if (code === 304) return 'Not Modified';
          if (code === 400) return 'Bad Request';
          if (code === 401) return 'Unauthorized';
          if (code === 403) return 'Forbidden';
          if (code === 404) return 'Not Found';
          if (code === 405) return 'Method Not Allowed';
          if (code === 500) return 'Internal Server Error';
          if (code === 501) return 'Not Implemented';
          if (code === 502) return 'Bad Gateway';
          if (code === 503) return 'Service Unavailable';
          return '';
        }

        function toBuffer(data) {
          if (Buffer.isBuffer(data)) return data;
          return Buffer.from('' + data);
        }

        // Shared body decoder: content-length (1), chunked (2), EOF (3).
        function makeDecoder(headers, onData, onEnd) {
          const te = headers['transfer-encoding'];
          let mode = 3;
          let cl = 0;
          if (te !== undefined) { if (te.toLowerCase().indexOf('chunked') >= 0) mode = 2; }
          else if (headers['content-length'] !== undefined) { mode = 1; cl = parseDecimal(headers['content-length']); }
          let pending = Buffer.alloc(0);
          let got = 0;
          let cstate = 0;
          let crem = 0;
          let ended = false;
          function finish() {
            if (ended) return;
            ended = true;
            onEnd();
          }
          function pump() {
            if (mode === 1) {
              let take = pending.length;
              const remain = cl - got;
              if (take > remain) take = remain;
              if (take > 0) {
                onData(sliceBuf(pending, 0, take));
                pending = sliceBuf(pending, take, pending.length);
                got = got + take;
              }
              if (got >= cl) finish();
              return;
            }
            if (mode === 3) {
              if (pending.length > 0) { onData(pending); pending = Buffer.alloc(0); }
              return;
            }
            while (true) {
              if (cstate === 0) {
                const eol = findCRLF(pending, 0);
                if (eol < 0) return;
                const size = parseHexAt(pending, 0, eol);
                pending = sliceBuf(pending, eol + 2, pending.length);
                if (size === 0) cstate = 3;
                else { crem = size; cstate = 1; }
              } else if (cstate === 1) {
                if (pending.length === 0) return;
                let take = pending.length;
                if (take > crem) take = crem;
                onData(sliceBuf(pending, 0, take));
                pending = sliceBuf(pending, take, pending.length);
                crem = crem - take;
                if (crem === 0) cstate = 2;
              } else if (cstate === 2) {
                if (pending.length < 2) return;
                pending = sliceBuf(pending, 2, pending.length);
                cstate = 0;
              } else {
                if (pending.length < 2) return;
                if (pending[0] === 13 && pending[1] === 10) { pending = sliceBuf(pending, 2, pending.length); finish(); return; }
                const eol = findCRLF(pending, 0);
                if (eol < 0) return;
                pending = sliceBuf(pending, eol + 2, pending.length);
              }
            }
          }
          const dec = {};
          dec.feed = (chunk) => { if (!ended) { pending = concatBuf(pending, chunk); pump(); } };
          dec.finish = () => {
            if (mode === 3 && pending.length > 0) { onData(pending); pending = Buffer.alloc(0); }
            finish();
          };
          return dec;
        }

        function headerValue(headers, name) {
          const keys = Object.keys(headers);
          for (let i = 0; i < keys.length; i++) {
            if (keys[i].toLowerCase() === name.toLowerCase()) return headers[keys[i]];
          }
          return undefined;
        }

        function removeHeader(headers, name) {
          const keys = Object.keys(headers);
          for (let i = 0; i < keys.length; i++) {
            if (keys[i].toLowerCase() === name.toLowerCase()) headers[keys[i]] = undefined;
          }
        }

        function makeServerResponse(socket) {
          const res = {
            statusCode: 200,
            headers: {},
            _socket: socket,
            _sent: false,
            _ended: false,
            _reason: null,
          };
          res.writeHead = (code, a, b) => {
            res.statusCode = code;
            let hdrs = a;
            if (typeof a === 'string') { res._reason = a; hdrs = b; }
            if (hdrs !== undefined && hdrs !== null) {
              const keys = Object.keys(hdrs);
              for (let i = 0; i < keys.length; i++) res.headers[keys[i]] = hdrs[keys[i]];
            }
            return res;
          };
          res.setHeader = (k, v) => { res.headers[k] = v; return res; };
          res.getHeader = (k) => headerValue(res.headers, k);
          res.hasHeader = (k) => headerValue(res.headers, k) !== undefined;
          res.removeHeader = (k) => { removeHeader(res.headers, k); };
          res.write = (data) => { sendResponseHead(res); socket.write(data); return true; };
          res.end = (data) => {
            sendResponseHead(res);
            if (data !== undefined) socket.write(data);
            socket.end();
            res._ended = true;
            return res;
          };
          res.on = (_evt, _cb) => res;
          return res;
        }

        function sendResponseHead(res) {
          if (res._sent) return;
          res._sent = true;
          const reason = res._reason !== null ? res._reason : reasonPhrase(res.statusCode);
          let head = 'HTTP/1.1 ' + res.statusCode + ' ' + reason + '\r\n';
          const keys = Object.keys(res.headers);
          for (let i = 0; i < keys.length; i++) {
            const k = keys[i];
            const v = res.headers[k];
            if (v !== undefined) head = head + k + ': ' + v + '\r\n';
          }
          head = head + 'Connection: close\r\n\r\n';
          res._socket.write(head);
        }

        function serveConnection(socket, handler) {
          let pending = Buffer.alloc(0);
          let parsed = false;
          let decoder = null;
          let req = null;
          socket.on('data', (chunk) => {
            if (parsed) { decoder.feed(chunk); return; }
            pending = concatBuf(pending, chunk);
            const headEnd = findHeadEnd(pending);
            if (headEnd < 0) return;
            parsed = true;
            const headText = sliceBuf(pending, 0, headEnd).toString();
            const rest = sliceBuf(pending, headEnd, pending.length);
            pending = Buffer.alloc(0);
            const lines = headText.split('\r\n');
            const first = lines[0];
            const sp1 = first.indexOf(' ');
            const sp2 = first.indexOf(' ', sp1 + 1);
            req = {
              method: first.substring(0, sp1),
              url: first.substring(sp1 + 1, sp2),
              httpVersion: first.substring(sp2 + 1),
              headers: parseHeaders(lines, 1),
              _dataCb: null,
              _endCb: null,
              _errCb: null,
            };
            req.on = (evt, cb) => {
              if (evt === 'data') req._dataCb = cb;
              else if (evt === 'end') req._endCb = cb;
              else if (evt === 'error') req._errCb = cb;
              return req;
            };
            const res = makeServerResponse(socket);
            decoder = makeDecoder(req.headers,
              (d) => { if (req._dataCb) req._dataCb(d); },
              () => { if (req._endCb) req._endCb(); });
            handler(req, res);
            if (rest.length > 0) decoder.feed(rest);
          });
          socket.on('end', () => { if (decoder) decoder.finish(); });
          socket.on('error', (err) => { if (req && req._errCb) req._errCb(err); });
        }

        export function createServer(handler) {
          return net.createServer((socket) => serveConnection(socket, handler));
        }

        function parseTarget(target) {
          if (typeof target === 'string') {
            const s = target;
            let rest = s;
            const schemeEnd = s.indexOf('://');
            if (schemeEnd >= 0) rest = s.substring(schemeEnd + 3);
            const slash = rest.indexOf('/');
            const colon = rest.indexOf(':');
            let host = rest;
            let port = 80;
            let path = '/';
            if (slash >= 0) path = rest.substring(slash);
            if (colon >= 0 && (slash < 0 || colon < slash)) {
              host = rest.substring(0, colon);
              let pEnd = slash;
              if (pEnd < 0) pEnd = rest.length;
              const p = parseDecimal(rest.substring(colon + 1, pEnd));
              if (p >= 0) port = p;
            } else if (slash >= 0) {
              host = rest.substring(0, slash);
            }
            return { host: host, port: port, path: path, method: 'GET', headers: {} };
          }
          const o = target;
          let host2 = 'localhost';
          if (o.hostname !== undefined) host2 = o.hostname;
          else if (o.host !== undefined) host2 = o.host;
          let port2 = 80;
          if (o.port !== undefined) port2 = typeof o.port === 'string' ? parseDecimal(o.port) : o.port;
          if (port2 < 0) port2 = 80;
          let path2 = '/';
          if (o.path !== undefined) path2 = o.path;
          let method2 = 'GET';
          if (o.method !== undefined) method2 = o.method;
          let headers2 = {};
          if (o.headers !== undefined && o.headers !== null) headers2 = o.headers;
          return { host: host2, port: port2, path: path2, method: method2, headers: headers2 };
        }

        function sendRequestHead(req, t) {
          let head = t.method + ' ' + t.path + ' HTTP/1.1\r\nHost: ' + t.host;
          if (t.port !== 80) head = head + ':' + t.port;
          head = head + '\r\n';
          const keys = Object.keys(t.headers);
          for (let i = 0; i < keys.length; i++) {
            const k = keys[i];
            const v = t.headers[k];
            if (v !== undefined) head = head + k + ': ' + v + '\r\n';
          }
          head = head + 'Content-Length: ' + req._body.length + '\r\nConnection: close\r\n\r\n';
          req._socket.write(head);
          if (req._body.length > 0) req._socket.write(req._body);
        }

        export function request(target, cb) {
          const t = parseTarget(target);
          const socket = net.connect(t.port, t.host);
          const req = {
            _socket: socket,
            _body: Buffer.alloc(0),
            _errCb: null,
            _respCb: null,
          };
          req.write = (data) => { req._body = concatBuf(req._body, toBuffer(data)); return true; };
          req.end = (data) => {
            if (data !== undefined) req._body = concatBuf(req._body, toBuffer(data));
            sendRequestHead(req, t);
            return req;
          };
          req.on = (evt, c) => {
            if (evt === 'error') req._errCb = c;
            else if (evt === 'response') req._respCb = c;
            return req;
          };
          socket.on('error', (err) => { if (req._errCb) req._errCb(err); });
          let pending = Buffer.alloc(0);
          let parsed = false;
          let decoder = null;
          socket.on('data', (chunk) => {
            if (parsed) { decoder.feed(chunk); return; }
            pending = concatBuf(pending, chunk);
            const headEnd = findHeadEnd(pending);
            parsed = true;
            const headText = sliceBuf(pending, 0, headEnd).toString();
            const rest = sliceBuf(pending, headEnd, pending.length);
            pending = Buffer.alloc(0);
            const lines = headText.split('\r\n');
            const first = lines[0];
            const sp1 = first.indexOf(' ');
            const sp2 = first.indexOf(' ', sp1 + 1);
            const res = {
              statusCode: parseDecimal(first.substring(sp1 + 1, sp2)),
              headers: parseHeaders(lines, 1),
              _dataCb: null,
              _endCb: null,
              _errorCb: null,
            };
            res.on = (evt, c) => {
              if (evt === 'data') res._dataCb = c;
              else if (evt === 'end') res._endCb = c;
              else if (evt === 'error') res._errorCb = c;
              return res;
            };
            decoder = makeDecoder(res.headers,
              (d) => { if (res._dataCb) res._dataCb(d); },
              () => { if (res._endCb) res._endCb(); });
            if (cb) cb(res);
            if (req._respCb) req._respCb(res);
            if (rest.length > 0) decoder.feed(rest);
          });
          socket.on('end', () => { if (decoder) decoder.finish(); });
          return req;
        }

        export function get(target, cb) {
          const r = request(target, cb);
          r.end();
          return r;
        }

        """;
}
