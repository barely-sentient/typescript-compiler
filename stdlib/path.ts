// ============================================================================
// stdlib/path.ts — the `path` module in pure TypeScript (TR-067, migrated
// from the former LowerPathCall codegen special cases, TR-024). Win32 is
// the default flavor (matching TR-024 expectations, including
// dirname('/a') === '/'); `posix` is the same core with '/' separators and
// no drive handling. join/resolve take up to five segments (missing
// arguments arrive zero-filled, hence the typeof filters).
// ============================================================================

function isSepChar(ch) {
  return ch === '\\' || ch === '/';
}

function isAlphaChar(ch) {
  const c = ch.charCodeAt(0);
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
}

function sliceRange(str, from, to) {
  let out = '';
  for (let i = from; i < to; i++) out = out + str.charAt(i);
  return out;
}

function replaceSeps(str, sep) {
  let out = '';
  for (let i = 0; i < str.length; i++) {
    const ch = str.charAt(i);
    if (isSepChar(ch)) out = out + sep;
    else out = out + ch;
  }
  return out;
}

function endsWithSep(str, sep) {
  return str.length > 0 && str.charAt(str.length - 1) === sep;
}

function normalizePath(p, cfg) {
  let prefix = '';
  let rest = p;
  if (cfg.win && p.length >= 2 && p.charAt(1) === ':' && isAlphaChar(p.charAt(0))) {
    prefix = p.slice(0, 2);
    rest = p.slice(2);
  }
  let absolute = false;
  if (rest.length > 0 && isSepChar(rest.charAt(0))) absolute = true;
  const parts = [];
  let cur = '';
  for (let i = 0; i <= rest.length; i++) {
    const atEnd = i === rest.length;
    const ch = atEnd ? cfg.sep : rest.charAt(i);
    if (isSepChar(ch)) {
      if (cur === '..') {
        if (parts.length > 0 && parts[parts.length - 1] !== '..') parts.pop();
        else if (!absolute) parts.push('..');
      } else if (cur.length !== 0 && cur !== '.') {
        parts.push(cur);
      }
      cur = '';
    } else {
      cur = cur + ch;
    }
  }
  let out = prefix;
  if (absolute) out = out + cfg.sep;
  for (let i = 0; i < parts.length; i++) {
    if (i > 0) out = out + cfg.sep;
    out = out + parts[i];
  }
  if (out.length === 0) return '.';
  if (p.length > 0 && isSepChar(p.charAt(p.length - 1)) && !endsWithSep(out, cfg.sep)) {
    out = out + cfg.sep;
  }
  return out;
}

function joinPath(segments, cfg) {
  let joined = '';
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    if (typeof seg !== 'string' || seg.length === 0) continue;
    if (joined.length !== 0) joined = joined + cfg.sep;
    joined = joined + seg;
  }
  if (joined.length === 0) return '.';
  return normalizePath(joined, cfg);
}

function splitPath(p, cfg) {
  let rest = p;
  if (cfg.win && p.length >= 2 && p.charAt(1) === ':' && isAlphaChar(p.charAt(0))) {
    rest = p.slice(2);
  }
  const parts = [];
  let cur = '';
  for (let i = 0; i <= rest.length; i++) {
    const atEnd = i === rest.length;
    const ch = atEnd ? cfg.sep : rest.charAt(i);
    if (isSepChar(ch)) {
      if (cur.length !== 0) parts.push(cur);
      cur = '';
    } else {
      cur = cur + ch;
    }
  }
  return parts;
}

function segEq(a, b, cfg) {
  if (!cfg.win) return a === b;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    let ca = a.charAt(i);
    let cb = b.charAt(i);
    const na = ca.charCodeAt(0);
    const nb = cb.charCodeAt(0);
    if (na >= 65 && na <= 90) ca = 'abcdefghijklmnopqrstuvwxyz'.charAt(na - 65);
    if (nb >= 65 && nb <= 90) cb = 'abcdefghijklmnopqrstuvwxyz'.charAt(nb - 65);
    if (ca !== cb) return false;
  }
  return true;
}

function isAbsolutePath(p, cfg) {
  if (typeof p !== 'string' || p.length === 0) return false;
  if (isSepChar(p.charAt(0))) return true;
  if (cfg.win && p.length >= 3 && p.charAt(1) === ':' && isAlphaChar(p.charAt(0)) && isSepChar(p.charAt(2))) return true;
  return false;
}

function resolvePath(segments, cfg) {
  // Forward accumulation (joined-string pattern): concatenating two
  // tainted operands directly produces malformed strings in this compiler.
  let startIdx = 0;
  let absolute = false;
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    if (typeof seg === 'string' && seg.length !== 0 && isAbsolutePath(seg, cfg)) {
      startIdx = i;
      absolute = true;
    }
  }
  let joined = '';
  for (let i = startIdx; i < segments.length; i++) {
    const seg = segments[i];
    if (typeof seg !== 'string' || seg.length === 0) continue;
    if (joined.length !== 0) joined = joined + cfg.sep;
    joined = joined + seg;
  }
  if (!absolute) {
    const cwd = process.cwd();
    if (joined.length === 0) {
      joined = cwd;
    } else {
      let full = cwd;
      full = full + cfg.sep;
      full = full + joined;
      joined = full;
    }
  }
  return normalizePath(joined, cfg);
}

function appendStr(a, b) {
  let r = '';
  for (let i = 0; i < a.length; i++) r = r + a.charAt(i);
  for (let i = 0; i < b.length; i++) r = r + b.charAt(i);
  return r;
}

function relativePath(from, to, cfg) {
  const fromR = resolvePath([from], cfg);
  const toR = resolvePath([to], cfg);
  if (fromR === toR) return '';
  const fromParts = splitPath(fromR, cfg);
  const toParts = splitPath(toR, cfg);
  let common = 0;
  let maxCommon = fromParts.length;
  if (toParts.length < maxCommon) maxCommon = toParts.length;
  while (common < maxCommon && segEq(fromParts[common], toParts[common], cfg)) {
    common = common + 1;
  }
  let out = '';
  for (let i = common; i < fromParts.length; i++) {
    if (out.length !== 0) out = out + cfg.sep;
    out = out + '..';
  }
  for (let i = common; i < toParts.length; i++) {
    if (out.length !== 0) out = out + cfg.sep;
    out = out + toParts[i];
  }
  return out;
}

function dirnamePath(p, cfg) {
  if (typeof p !== 'string' || p.length === 0) return '.';
  let idx = -1;
  for (let i = 0; i < p.length; i++) {
    if (isSepChar(p.charAt(i))) idx = i;
  }
  if (idx < 0) return '.';
  if (idx === 0) return p.charAt(0);
  let dir = replaceSeps(sliceRange(p, 0, idx), cfg.sep);
  if (cfg.win && dir.length === 2 && dir.charAt(1) === ':') dir = dir + cfg.sep;
  return dir;
}

function suffixMatches(str, suffix) {
  if (str.length < suffix.length) return false;
  const off = str.length - suffix.length;
  for (let i = 0; i < suffix.length; i++) {
    if (str.charAt(off + i) !== suffix.charAt(i)) return false;
  }
  return true;
}

function basenamePath(p, ext, cfg) {
  if (typeof p !== 'string') return '';
  let end = p.length;
  while (end > 0 && isSepChar(p.charAt(end - 1))) end = end - 1;
  let start = 0;
  for (let i = 0; i < end; i++) {
    if (isSepChar(p.charAt(i))) start = i + 1;
  }
  let base = sliceRange(p, start, end);
  if (typeof ext === 'string' && ext.length !== 0 && base.length > ext.length && suffixMatches(base, ext)) {
    base = sliceRange(base, 0, base.length - ext.length);
  }
  return base;
}

function extnamePath(p, cfg) {
  const base = basenamePath(p, undefined, cfg);
  if (base === '..') return '';
  let idx = -1;
  for (let i = 0; i < base.length; i++) {
    if (base.charAt(i) === '.') idx = i;
  }
  if (idx <= 0) return '';
  return sliceRange(base, idx, base.length);
}

function rootOf(p, cfg) {
  if (cfg.win && p.length >= 2 && p.charAt(1) === ':' && isAlphaChar(p.charAt(0))) {
    if (p.length >= 3 && isSepChar(p.charAt(2))) return p.slice(0, 2) + cfg.sep;
    return p.slice(0, 2);
  }
  if (p.length > 0 && isSepChar(p.charAt(0))) return cfg.sep;
  return '';
}

function parsePath(p, cfg) {
  const base = basenamePath(p, undefined, cfg);
  const ext = extnamePath(p, cfg);
  const name = sliceRange(base, 0, base.length - ext.length);
  return {
    root: rootOf(p, cfg),
    dir: dirnamePath(p, cfg),
    base: base,
    ext: ext,
    name: name,
  };
}

function formatPath(obj, cfg) {
  let base = obj.base;
  if (base === undefined) {
    let namePart = '';
    if (obj.name !== undefined) namePart = obj.name;
    let extPart = '';
    if (obj.ext !== undefined) extPart = obj.ext;
    if (namePart.length === 0) return obj.dir !== undefined ? obj.dir : '';
    base = appendStr(namePart, extPart);
  }
  if (obj.dir !== undefined) {
    if (obj.dir.length === 0) return base;
    if (endsWithSep(obj.dir, cfg.sep)) return appendStr(obj.dir, base);
    let withSep = appendStr(obj.dir, cfg.sep);
    return appendStr(withSep, base);
  }
  let rootPart = '';
  if (obj.root !== undefined) rootPart = obj.root;
  return appendStr(rootPart, base);
}

function makeFlavor(cfg) {
  return {
    sep: cfg.sep,
    delimiter: cfg.win ? ';' : ':',
    join: function (a, b, c, d, e) { return joinPath([a, b, c, d, e], cfg); },
    resolve: function (a, b, c, d, e) { return resolvePath([a, b, c, d, e], cfg); },
    normalize: function (p) { return normalizePath(p, cfg); },
    isAbsolute: function (p) { return isAbsolutePath(p, cfg); },
    relative: function (from, to) { return relativePath(from, to, cfg); },
    dirname: function (p) { return dirnamePath(p, cfg); },
    basename: function (p, ext) { return basenamePath(p, ext, cfg); },
    extname: function (p) { return extnamePath(p, cfg); },
    parse: function (p) { return parsePath(p, cfg); },
    format: function (obj) { return formatPath(obj, cfg); },
  };
}

const win32Cfg = { sep: '\\', win: true };
const posixCfg = { sep: '/', win: false };
const win32Path = makeFlavor(win32Cfg);
const posixPath = makeFlavor(posixCfg);

export const sep = '\\';
export const delimiter = ';';
export const join = win32Path.join;
export const resolve = win32Path.resolve;
export const normalize = win32Path.normalize;
export const isAbsolute = win32Path.isAbsolute;
export const relative = win32Path.relative;
export const dirname = win32Path.dirname;
export const basename = win32Path.basename;
export const extname = win32Path.extname;
export const parse = win32Path.parse;
export const format = win32Path.format;
export const win32 = win32Path;
export const posix = posixPath;

// Default-import surface (`import path from 'path'`).
const pathNamespace = {
  sep: sep,
  delimiter: delimiter,
  join: join,
  resolve: resolve,
  normalize: normalize,
  isAbsolute: isAbsolute,
  relative: relative,
  dirname: dirname,
  basename: basename,
  extname: extname,
  parse: parse,
  format: format,
  win32: win32Path,
  posix: posixPath,
};
export default pathNamespace;
