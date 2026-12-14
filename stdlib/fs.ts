// ============================================================================
// stdlib/fs.ts — the `fs` module: the full Node fs surface (sync, callback,
// promises, streams) implemented in TypeScript over the codegen `fs`
// syscall primitives (TR-060, layered SDK pattern of TR-058).
//
// All policy lives here: option parsing (encoding/options objects), error
// objects ({name,message,code,errno,syscall,path}), stat result shaping,
// recursive mkdir/rm walks, read/write looping and chunk assembly.
// The codegen provider (`fs-primitives` import below) exposes only raw
// kernel operations with uniform shapes: handles are numbers, byte
// movement goes through Buffers, and every operation returns a negative
// Win32 errno on failure (never throws), which this layer converts to
// Node-shaped errors delivered as sync throws, error-first callbacks or
// promise rejections according to the API form.
//
// Residuals vs Node (deliberate, pre-existing runtime limits):
//   * Error messages are `${code}: ${strerror}` without Node's trailing
//     `, open 'path'` suffix (the runtime's pinned shape).
//   * stat mode is the runtime's type tag (1 = directory, 0 = file),
//     not permission bits; atime/ctime/birthtime alias mtime (numbers,
//     not Date objects — no Date surface in the runtime yet).
//   * fs.constants is not provided; options like bigint are accepted
//     and ignored (numeric stat fields are returned).
//   * Callback forms invoke synchronously (the runtime's existing
//     behaviour for codegen fs callbacks); promises settle normally.
// ============================================================================

import * as fsp from 'fs-primitives';

// ---- errors ---------------------------------------------------------------

function errnoCode(errno) {
  switch (errno) {
    case 2: return 'ENOENT';
    case 3: return 'ENOENT';
    case 5: return 'EACCES';
    case 6: return 'EBADF';
    case 17: return 'EEXIST';
    case 87: return 'EINVAL';
    case 112: return 'ENOSPC';
    case 145: return 'ENOTEMPTY';
    case 183: return 'EEXIST';
    case 206: return 'ENAMETOOLONG';
    case 267: return 'ENOTDIR';
    default: return 'EIO';
  }
}

function errnoText(code) {
  switch (code) {
    case 'ENOENT': return 'no such file or directory';
    case 'EACCES': return 'permission denied';
    case 'EBADF': return 'bad file descriptor';
    case 'EEXIST': return 'file already exists';
    case 'EINVAL': return 'invalid argument';
    case 'ENOSPC': return 'no space left on device';
    case 'ENOTEMPTY': return 'directory not empty';
    case 'ENAMETOOLONG': return 'file name too long';
    case 'ENOTDIR': return 'not a directory';
    default: return 'i/o error';
  }
}

function fsError(errno, syscall, path) {
  const code = errnoCode(errno);
  const err = new Error(code + ': ' + errnoText(code));
  err.code = code;
  err.errno = errno;
  err.syscall = syscall;
  err.path = path;
  return err;
}

function typeError(message) {
  const err = new Error(message);
  err.code = 'ERR_INVALID_ARG_TYPE';
  return err;
}

function requirePath(path) {
  if (typeof path !== 'string') throw typeError('path must be a string');
  return path;
}

// ---- primitive helpers ----------------------------------------------------

// Open with a Node-style mode; throws the Node-shaped error on failure.
function openOrThrow(path, mode, syscall) {
  const h = fsp.open(path, mode);
  if (h < 0) throw fsError(-h, syscall, path);
  return h;
}

function closeQuietly(handle) {
  fsp.close(handle);
}

// Loop readInto until EOF; returns the assembled Buffer.
function readAll(handle, syscall, path) {
  const parts = [];
  let total = 0;
  for (;;) {
    const chunk = Buffer.alloc(65536);
    const n = fsp.readInto(handle, chunk, 0, 65536);
    if (n < 0) throw fsError(-n, syscall, path);
    if (n === 0) break;
    if (n === 65536) {
      parts.push(chunk);
    } else {
      const part = Buffer.alloc(n);
      for (let i = 0; i < n; i++) part[i] = chunk[i];
      parts.push(part);
    }
    total = total + n;
  }
  if (parts.length === 1) return parts[0];
  const out = Buffer.alloc(total);
  let at = 0;
  for (let p = 0; p < parts.length; p++) {
    const part = parts[p];
    for (let i = 0; i < part.length; i++) out[at + i] = part[i];
  }
  return out;
}

function writeAll(handle, buf, syscall, path) {
  let offset = 0;
  while (offset < buf.length) {
    const n = fsp.write(handle, buf, offset, buf.length - offset);
    if (n < 0) throw fsError(-n, syscall, path);
    if (n === 0) throw fsError(5, syscall, path);
    offset = offset + n;
  }
}

function toBuffer(data, encoding) {
  if (typeof data === 'string') {
    // Buffer.from requires a literal encoding in this runtime: branch.
    if (encoding === 'hex') return Buffer.from(data, 'hex');
    if (encoding === 'base64') return Buffer.from(data, 'base64');
    if (encoding === undefined || encoding === 'utf8' || encoding === 'utf-8') return Buffer.from(data);
    throw typeError('Unknown encoding: ' + encoding);
  }
  if (Buffer.isBuffer(data)) return data;
  throw typeError('data must be a string or Buffer');
}

function decodeBuffer(buf, encoding) {
  if (encoding === undefined || encoding === 'utf8' || encoding === 'utf-8') return buf.toString();
  if (encoding === 'hex') return buf.toString('hex');
  if (encoding === 'base64') return buf.toString('base64');
  throw typeError('Unknown encoding: ' + encoding);
}

function encodingOf(options) {
  if (typeof options === 'string') return options;
  if (options === undefined || options === null) return undefined;
  if (typeof options === 'object') return options.encoding;
  return undefined;
}

// NOTE: `obj && ...` chains mis-evaluate for object operands in this
// runtime (objects test falsy in && position — probe-verified), so all
// option probing goes through stepwise checks here.
function optFlag(options, key) {
  if (options === undefined) return false;
  if (options === null) return false;
  if (typeof options !== 'object') return false;
  return !!options[key];
}

// ---- stat shaping -----------------------------------------------------------

function makeStats(st) {
  const isDir = (st.attrs & 16) !== 0;
  const isLink = (st.attrs & 1024) !== 0;
  const ftHi = st.mtHi;
  const ftLo = st.mtLo;
  const mtimeMs = (ftHi * 4294967296 + ftLo) / 10000 - 11644473600000;
  const size = st.size;
  let blocks = 0;
  if (size > 0) blocks = ((size - (size % 512)) / 512) + (size % 512 === 0 ? 0 : 1);
  return {
    dev: 0,
    ino: 0,
    mode: isDir ? 1 : 0,
    nlink: 1,
    uid: 0,
    gid: 0,
    rdev: 0,
    size: size,
    blksize: 4096,
    blocks: blocks,
    atimeMs: mtimeMs,
    mtimeMs: mtimeMs,
    ctimeMs: mtimeMs,
    birthtimeMs: mtimeMs,
    atime: mtimeMs,
    mtime: mtimeMs,
    ctime: mtimeMs,
    birthtime: mtimeMs,
    isFile: () => !isDir,
    isDirectory: () => isDir,
    isSymbolicLink: () => isLink,
    isBlockDevice: () => false,
    isCharacterDevice: () => false,
    isFIFO: () => false,
    isSocket: () => false,
  };
}

function statOrThrow(path, syscall) {
  requirePath(path);
  const st = fsp.stat(path);
  if (st < 0) throw fsError(-st, syscall, path);
  return st;
}

// ---- sync surface -----------------------------------------------------------

export function readFileSync(path, options) {
  const encoding = encodingOf(options);
  if (typeof path === 'number') {
    const buf = readAll(path, 'read', '');
    return encoding ? decodeBuffer(buf, encoding) : buf;
  }
  requirePath(path);
  const handle = openOrThrow(path, 0, 'open');
  try {
    const buf = readAll(handle, 'read', path);
    return encoding ? decodeBuffer(buf, encoding) : buf;
  } finally {
    closeQuietly(handle);
  }
}

export function writeFileSync(path, data, options) {
  const encoding = encodingOf(options);
  const buf = toBuffer(data, encoding);
  if (typeof path === 'number') {
    writeAll(path, buf, 'write', '');
    return;
  }
  requirePath(path);
  const handle = openOrThrow(path, 1, 'open');
  try {
    writeAll(handle, buf, 'write', path);
  } finally {
    closeQuietly(handle);
  }
}

export function appendFileSync(path, data, options) {
  const encoding = encodingOf(options);
  const buf = toBuffer(data, encoding);
  if (typeof path === 'number') {
    writeAll(path, buf, 'write', '');
    return;
  }
  requirePath(path);
  const handle = openOrThrow(path, 2, 'open');
  try {
    writeAll(handle, buf, 'write', path);
  } finally {
    closeQuietly(handle);
  }
}

export function existsSync(path) {
  if (typeof path !== 'string') return false;
  return fsp.exists(path) === 1;
}

export function statSync(path, options) {
  return makeStats(statOrThrow(path, 'stat'));
}

function scandir(path, withFileTypes) {
  requirePath(path);
  const names = fsp.readdir(path);
  if (names < 0) {
    if (-names === 2) {
      // Missing directory or empty one? stat decides (Node: ENOENT vs []).
      const st = fsp.stat(path);
      if (st < 0) throw fsError(-st, 'scandir', path);
      if ((st.attrs & 16) === 0) throw fsError(267, 'scandir', path);
      return [];
    }
    throw fsError(-names, 'scandir', path);
  }
  if (!withFileTypes) return names;
  const out = [];
  for (let i = 0; i < names.length; i++) {
    const name = names[i];
    const st = fsp.stat(path + '/' + name);
    let isDir = false;
    let isLink = false;
    if (st >= 0) {
      isDir = (st.attrs & 16) !== 0;
      isLink = (st.attrs & 1024) !== 0;
    }
    out.push({
      name: name,
      isDirectory: () => isDir,
      isFile: () => !isDir,
      isSymbolicLink: () => isLink,
    });
  }
  return out;
}

export function readdirSync(path, options) {
  return scandir(path, optFlag(options, 'withFileTypes'));
}

function parentOf(path) {
  let cut = -1;
  for (let i = path.length - 1; i >= 0; i--) {
    // NOTE: string indexing yields char codes in this runtime; charAt
    // returns the 1-char string (verified against Node semantics here).
    const c = path.charAt(i);
    if (c === '/' || c === '\\') { cut = i; break; }
  }
  if (cut < 0) return '';
  if (cut === 0) return path.charAt(0);
  // Keep a drive root ("C:") intact: "C:\\x" -> "C:" never recurses oddly
  // because mkdir("C:") reports EEXIST and we stop there.
  return path.slice(0, cut);
}

function mkdirRecursive(path, holder) {
  const r = fsp.mkdir(path);
  if (r >= 0) {
    if (!holder.created) holder.created = path;
    return;
  }
  const errno = -r;
  if (errno === 183) {
    const st = fsp.stat(path);
    if (st >= 0 && (st.attrs & 16) !== 0) return;
    throw fsError(errno, 'mkdir', path);
  }
  const parent = parentOf(path);
  if (parent === '' || parent === path) throw fsError(errno, 'mkdir', path);
  mkdirRecursive(parent, holder);
  const r2 = fsp.mkdir(path);
  if (r2 >= 0) {
    if (!holder.created) holder.created = path;
    return;
  }
  if (-r2 === 183) {
    const st = fsp.stat(path);
    if (st >= 0 && (st.attrs & 16) !== 0) return;
  }
  throw fsError(-r2, 'mkdir', path);
}

export function mkdirSync(path, options) {
  requirePath(path);
  const recursive = optFlag(options, 'recursive');
  if (!recursive) {
    const r = fsp.mkdir(path);
    if (r < 0) throw fsError(-r, 'mkdir', path);
    return undefined;
  }
  const holder = { created: undefined };
  mkdirRecursive(path, holder);
  return holder.created;
}

function removeRecursive(path, st) {
  if ((st.attrs & 16) === 0) {
    const r = fsp.remove(path);
    if (r < 0) throw fsError(-r, 'rm', path);
    return;
  }
  const names = fsp.readdir(path);
  if (names < 0) {
    if (-names === 2) {
      const r = fsp.remove(path);
      if (r < 0) throw fsError(-r, 'rm', path);
      return;
    }
    throw fsError(-names, 'scandir', path);
  }
  for (let i = 0; i < names.length; i++) {
    const child = path + '/' + names[i];
    const cst = fsp.stat(child);
    if (cst < 0) throw fsError(-cst, 'stat', child);
    removeRecursive(child, cst);
  }
  const r = fsp.remove(path);
  if (r < 0) throw fsError(-r, 'rm', path);
}

export function rmSync(path, options) {
  requirePath(path);
  const recursive = optFlag(options, 'recursive');
  const force = optFlag(options, 'force');
  try {
    if (recursive) {
      const st = statOrThrow(path, 'stat');
      removeRecursive(path, st);
    } else {
      const r = fsp.remove(path);
      if (r < 0) throw fsError(-r, 'rm', path);
    }
  } catch (e) {
    if (force) {
      if (e.code === 'ENOENT') return;
    }
    throw e;
  }
}

// ---- callback surface ---------------------------------------------------------

function callbackify(cb, fn) {
  try {
    const value = fn();
    cb(null, value);
  } catch (e) {
    cb(e);
  }
}

export function readFile(path, options, cb) {
  if (typeof options === 'function') { cb = options; options = undefined; }
  callbackify(cb, () => readFileSync(path, options));
}

export function writeFile(path, data, options, cb) {
  if (typeof options === 'function') { cb = options; options = undefined; }
  callbackify(cb, () => { writeFileSync(path, data, options); return undefined; });
}

export function appendFile(path, data, options, cb) {
  if (typeof options === 'function') { cb = options; options = undefined; }
  callbackify(cb, () => { appendFileSync(path, data, options); return undefined; });
}

export function stat(path, options, cb) {
  if (typeof options === 'function') { cb = options; options = undefined; }
  callbackify(cb, () => statSync(path, options));
}

export function readdir(path, options, cb) {
  if (typeof options === 'function') { cb = options; options = undefined; }
  callbackify(cb, () => readdirSync(path, options));
}

export function mkdir(path, options, cb) {
  if (typeof options === 'function') { cb = options; options = undefined; }
  callbackify(cb, () => mkdirSync(path, options));
}

export function rm(path, options, cb) {
  if (typeof options === 'function') { cb = options; options = undefined; }
  callbackify(cb, () => { rmSync(path, options); return undefined; });
}

// ---- promises surface -----------------------------------------------------------

function promisify(fn) {
  return new Promise((resolve, reject) => {
    try {
      resolve(fn());
    } catch (e) {
      reject(e);
    }
  });
}

export const promises = {
  readFile: (path, options) => promisify(() => readFileSync(path, options)),
  writeFile: (path, data, options) => promisify(() => { writeFileSync(path, data, options); return undefined; }),
  appendFile: (path, data, options) => promisify(() => { appendFileSync(path, data, options); return undefined; }),
  stat: (path, options) => promisify(() => statSync(path, options)),
  readdir: (path, options) => promisify(() => readdirSync(path, options)),
  mkdir: (path, options) => promisify(() => mkdirSync(path, options)),
  rm: (path, options) => promisify(() => { rmSync(path, options); return undefined; }),
  access: (path, mode) => promisify(() => {
    statOrThrow(path, 'access');
    return undefined;
  }),
};

// ---- streams ------------------------------------------------------------------
// Stream objects are codegen magic objects (StreamMagic/WriteStreamMagic)
// driven by the shared dyn-stream pump; creation (alloc + link + props) is
// the primitive, option interpretation lives here.

export function createReadStream(path, options) {
  requirePath(path);
  const encoding = encodingOf(options);
  return fsp.createReadStream(path, encoding === 'utf8' || encoding === 'utf-8' ? 1 : 0);
}

export function createWriteStream(path, options) {
  requirePath(path);
  return fsp.createWriteStream(path);
}

// Default-import surface (`import fs from 'fs'`): the namespace object,
// mirroring Node's module.exports shape for this module. (Named const +
// identifier export: the linker registers identifier-form defaults.)
const fsNamespace = {
  readFileSync: readFileSync,
  writeFileSync: writeFileSync,
  appendFileSync: appendFileSync,
  existsSync: existsSync,
  statSync: statSync,
  readdirSync: readdirSync,
  mkdirSync: mkdirSync,
  rmSync: rmSync,
  readFile: readFile,
  writeFile: writeFile,
  appendFile: appendFile,
  stat: stat,
  readdir: readdir,
  mkdir: mkdir,
  rm: rm,
  promises: promises,
  createReadStream: createReadStream,
  createWriteStream: createWriteStream,
};
export default fsNamespace;
