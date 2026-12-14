// ============================================================================
// stdlib/child_process.ts — the `child_process` module: spawn/exec/execFile
// over the `childprocess-primitives` codegen provider (CreateProcessW +
// anonymous pipes on Windows, fork+execve thunks on Linux). Event listener
// registries, stdio streams (with setEncoding conversion), command-line
// quoting, environment-block building, and exec result collection all live
// here in TypeScript; codegen owns only process creation, handle tables,
// pipe reads, exit polling, and callback invocation from the drain loop.
// ============================================================================

import * as prim from 'childprocess-primitives';

const KIND_SPAWN = 0;
const KIND_ERROR = 1;
const KIND_EXIT = 2;
const KIND_CLOSE = 3;
const KIND_STDOUT = 4;
const KIND_STDERR = 5;

function errnoError(errno, cmdline) {
  const e = new Error('spawn ' + cmdline + ' ' + errnoText(errno));
  e.code = errnoCode(errno);
  e.errno = -errno;
  e.syscall = 'spawn';
  e.path = cmdline;
  return e;
}

function errnoCode(errno) {
  if (errno === 2 || errno === 193) return 'ENOENT';
  if (errno === 5 || errno === 13) return 'EACCES';
  return 'EUNKNOWN';
}

function errnoText(errno) {
  if (errno === 2 || errno === 193) return 'ENOENT';
  if (errno === 5 || errno === 13) return 'EACCES';
  return 'error ' + errno;
}

function unsupported(name) {
  return function () {
    const e = new Error(name + ' is not supported in this runtime');
    e.code = 'ERR_UNSUPPORTED_OPERATION';
    throw e;
  };
}

// Quote one command-line argument the way CreateProcessW consumers expect:
// wrap in double quotes when it contains whitespace or a quote.
function quoteArg(s) {
  const str = '' + s;
  let needs = false;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charAt(i);
    if (ch === ' ' || ch === '"' || ch === '\t') needs = true;
  }
  if (!needs) return str;
  let out = '"';
  for (let i = 0; i < str.length; i++) {
    const ch = str.charAt(i);
    if (ch === '"') out = out + '\\"';
    else out = out + ch;
  }
  return out + '"';
}

function buildCmdline(command, args) {
  let out = quoteArg(command);
  if (args !== undefined) {
    for (let i = 0; i < args.length; i++) out = out + ' ' + quoteArg(args[i]);
  }
  return out;
}

// Environment block: "K=V\0K2=V2\0" (the prim adds the final NUL).
function buildEnvBlock(env) {
  if (env === undefined) return null;
  let out = '';
  const keys = Object.keys(env);
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i];
    const v = env[k];
    if (v !== undefined) out = out + k + '=' + v + '\0';
  }
  return out;
}

function kindOf(v, dflt) {
  if (v === 'ignore') return 0;
  if (v === 'inherit') return 1;
  if (v === 'pipe') return 2;
  return dflt;
}

function stdioKinds(options) {
  const stdio = options !== undefined ? options.stdio : undefined;
  let stdin = 2;
  let stdout = 2;
  let stderr = 2;
  if (stdio === 'inherit') { stdin = 1; stdout = 1; stderr = 1; }
  else if (stdio === 'ignore') { stdin = 0; stdout = 0; stderr = 0; }
  else if (stdio === 'pipe') { stdin = 2; stdout = 2; stderr = 2; }
  else if (stdio !== undefined) {
    stdin = kindOf(stdio[0], 2);
    stdout = kindOf(stdio[1], 2);
    stderr = kindOf(stdio[2], 2);
  }
  return stdin + stdout * 256 + stderr * 65536;
}

function concatChunks(parts) {
  let total = 0;
  for (let i = 0; i < parts.length; i++) total = total + parts[i].length;
  const out = Buffer.alloc(total);
  let at = 0;
  for (let p = 0; p < parts.length; p++) {
    const part = parts[p];
    for (let i = 0; i < part.length; i++) out[at + i] = part[i];
    at = at + part.length;
  }
  return out;
}

function makeOutputStream(raw, kind) {
  const listeners = [];
  const stream = {
    encoding: undefined,
    on: (event, cb) => {
      if (event === 'data') listeners.push(cb);
      return stream;
    },
    setEncoding: (enc) => {
      stream.encoding = enc;
      return stream;
    },
  };
  prim.setCallback(raw, kind, (chunk) => {
    let data = chunk;
    if (stream.encoding !== undefined) data = chunk.toString(stream.encoding);
    for (let i = 0; i < listeners.length; i++) listeners[i](data);
  });
  return stream;
}

function makeStdinStream(raw) {
  const stream = {
    write: (data, cb) => {
      const buf = Buffer.isBuffer(data) ? data : Buffer.from('' + data);
      const n = prim.writeStdin(raw, buf);
      if (typeof cb === 'function') {
        if (n < 0) cb(errnoError(-n, 'stdin'));
        else cb(null);
      }
      return n >= 0;
    },
    end: (cb) => {
      prim.closeStdin(raw);
      if (typeof cb === 'function') cb();
      return stream;
    },
  };
  return stream;
}

const SIGNAL_NAMES = ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGBREAK', 'SIGKILL'];

function isKnownSignal(signal) {
  // NOTE: Array.includes compares strings by reference in this runtime;
  // explicit === checks are required for runtime-built strings.
  return signal === 'SIGINT' || signal === 'SIGTERM' || signal === 'SIGHUP'
      || signal === 'SIGBREAK' || signal === 'SIGKILL';
}

function makeChild(raw, spawnErrno, cmdline, kinds) {
  const stdinKind = kinds & 255;
  const stdoutKind = (kinds >>> 8) & 255;
  const listeners = { spawn: [], error: [], exit: [], close: [] };
  function fire(ev, a, b) {
    const arr = listeners[ev];
    if (arr === undefined) return;
    for (let i = 0; i < arr.length; i++) arr[i](a, b);
  }
  const child = {
    pid: raw === null ? undefined : prim.getPid(raw),
    exitCode: null,
    killed: false,
    stdout: (raw === null || stdoutKind !== 2) ? null : makeOutputStream(raw, KIND_STDOUT),
    stderr: (raw === null || ((kinds >>> 16) & 255) !== 2) ? null : makeOutputStream(raw, KIND_STDERR),
    stdin: (raw === null || stdinKind !== 2) ? null : makeStdinStream(raw),
    on: (event, cb) => {
      const arr = listeners[event];
      if (arr !== undefined) arr.push(cb);
      return child;
    },
    once: (event, cb) => {
      const arr = listeners[event];
      if (arr !== undefined) arr.push(cb);
      return child;
    },
    removeListener: (event, cb) => {
      const arr = listeners[event];
      if (arr !== undefined) {
        for (let i = arr.length - 1; i >= 0; i--) {
          if (arr[i] === cb) arr.splice(i, 1);
        }
      }
      return child;
    },
    kill: (signal) => {
      const sig = signal === undefined ? 'SIGTERM' : signal;
      if (!isKnownSignal(sig)) {
        const e = new Error("Unknown signal: '" + sig + "'");
        e.code = 'ERR_UNKNOWN_SIGNAL';
        throw e;
      }
      if (raw === null) return false;
      const sent = prim.terminate(raw);
      if (sent !== 0) child.killed = true;
      return sent !== 0;
    },
  };
  if (raw !== null) {
    prim.setCallback(raw, KIND_SPAWN, () => { fire('spawn', undefined, undefined); });
    prim.setCallback(raw, KIND_EXIT, (code, sig) => {
      child.exitCode = code;
      fire('exit', code, sig);
    });
    prim.setCallback(raw, KIND_CLOSE, (code, sig) => { fire('close', code, sig); });
  } else if (spawnErrno !== 0) {
    // Failed spawn: deliver the error on the next tick (listeners attach
    // synchronously after spawn() returns, before the drain runs).
    setTimeout(() => { fire('error', errnoError(spawnErrno, cmdline), undefined); }, 0);
  }
  return child;
}

export function spawn(command, argsOpt, optionsOpt) {
  let args = [];
  let options = {};
  if (argsOpt !== undefined && argsOpt.length !== undefined) args = argsOpt;
  else if (argsOpt !== undefined) options = argsOpt;
  if (optionsOpt !== undefined) options = optionsOpt;
  const cmdline = buildCmdline(options.shell ? 'cmd.exe' : command,
      options.shell ? ['/c', buildCmdline(command, args)] : args);
  const cwd = options.cwd === undefined ? null : options.cwd;
  const envBlock = buildEnvBlock(options.env);
  const kinds = stdioKinds(options);
  const rawOrErr = prim.spawn(cmdline, cwd, envBlock, kinds);
  if (rawOrErr < 0) {
    return makeChild(null, -rawOrErr, command, kinds);
  }
  return makeChild(rawOrErr, 0, command, kinds);
}

function collect(child, options, command, done) {
  const encoding = options !== undefined && options.encoding !== undefined ? options.encoding : 'utf8';
  const useBuffer = encoding === 'buffer';
  const outStr = { value: '' };
  const errStr = { value: '' };
  const outChunks = [];
  const errChunks = [];
  let finished = false;
  function finish(error) {
    if (finished) return;
    finished = true;
    const stdout = useBuffer ? concatChunks(outChunks) : outStr.value;
    const stderr = useBuffer ? concatChunks(errChunks) : errStr.value;
    done(error, stdout, stderr);
  }
  if (child.stdout !== null) {
    if (useBuffer) {
      child.stdout.on('data', (chunk) => { outChunks.push(chunk); });
    } else {
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', (chunk) => { outStr.value = outStr.value + chunk; });
    }
  }
  if (child.stderr !== null) {
    if (useBuffer) {
      child.stderr.on('data', (chunk) => { errChunks.push(chunk); });
    } else {
      child.stderr.setEncoding('utf8');
      child.stderr.on('data', (chunk) => { errStr.value = errStr.value + chunk; });
    }
  }
  child.on('error', (e) => { finish(e); });
  child.on('close', (code) => {
    if (code !== 0 && code !== null && code !== undefined) {
      const e = new Error('Command failed: ' + command + '\n' + errStr.value);
      e.code = code;
      e.status = code;
      finish(e);
    } else {
      finish(null);
    }
  });
}

export function exec(command, optionsOpt, callbackOpt) {
  let options = {};
  let callback = callbackOpt;
  if (typeof optionsOpt === 'function') callback = optionsOpt;
  else if (optionsOpt !== undefined) options = optionsOpt;
  if (typeof callback !== 'function') {
    const e = new Error('exec requires a callback');
    e.code = 'ERR_INVALID_ARG_TYPE';
    throw e;
  }
  const child = spawn('cmd.exe', ['/c', command], options);
  collect(child, options, command, (error, stdout, stderr) => { callback(error, stdout, stderr); });
  return child;
}

export function execFile(file, argsOpt, optionsOpt, callbackOpt) {
  let args = [];
  let options = {};
  let callback = callbackOpt;
  if (argsOpt !== undefined && argsOpt.length !== undefined) args = argsOpt;
  else if (argsOpt !== undefined && typeof argsOpt !== 'function') options = argsOpt;
  if (typeof argsOpt === 'function') callback = argsOpt;
  if (typeof optionsOpt === 'function') callback = optionsOpt;
  else if (optionsOpt !== undefined) options = optionsOpt;
  if (typeof callback !== 'function') {
    const e = new Error('execFile requires a callback');
    e.code = 'ERR_INVALID_ARG_TYPE';
    throw e;
  }
  if (options.shell) {
    const child = spawn('cmd.exe', ['/c', buildCmdline(file, args)], options);
    collect(child, options, file, (error, stdout, stderr) => { callback(error, stdout, stderr); });
    return child;
  }
  const child = spawn(file, args, options);
  collect(child, options, file, (error, stdout, stderr) => { callback(error, stdout, stderr); });
  return child;
}

export function fork(modulePath, argsOpt, optionsOpt) {
  let args = [];
  let options = {};
  if (argsOpt !== undefined && argsOpt.length !== undefined) args = argsOpt;
  else if (argsOpt !== undefined) options = argsOpt;
  if (optionsOpt !== undefined) options = optionsOpt;
  const fullArgs = [modulePath];
  for (let i = 0; i < args.length; i++) fullArgs.push(args[i]);
  return spawn(process.argv[0], fullArgs, options);
}

export const spawnSync = unsupported('child_process.spawnSync');
export const execSync = unsupported('child_process.execSync');
export const execFileSync = unsupported('child_process.execFileSync');

// Default-import surface (`import childProcess from 'child_process'`).
const childProcessNamespace = {
  spawn: spawn,
  exec: exec,
  execFile: execFile,
  fork: fork,
  spawnSync: spawnSync,
  execSync: execSync,
  execFileSync: execFileSync,
};
export default childProcessNamespace;
