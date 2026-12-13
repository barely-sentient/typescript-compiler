# TypeScript Engine — `tsexe`

**Compile TypeScript directly to a standalone Windows executable.** No Node.js,
no runtime to install, no `node_modules` — one `.ts` entry file in, one native
`.exe` out.

```powershell
dotnet tool install -g TypeScriptRuntime.Cli
tsexe src/index.ts
.\src\index.exe
```

## Quick start

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download) to install
and run the `tsexe` tool itself. The executables it produces are plain native
Windows x64 programs — they need neither .NET nor Node to run.

```powershell
# one-time install
dotnet tool install -g TypeScriptRuntime.Cli

# update later
dotnet tool update -g TypeScriptRuntime.Cli

# compile your app (entry file + everything it imports relatively)
tsexe src/index.ts              # writes src/index.exe next to the entry file
tsexe src/index.ts -o app.exe   # choose the output path
tsexe src/index.ts --target linux -o app  # Linux ELF x64 executable
```

`tsexe` exits `0` on success, `1` on a compile error (details on stderr), and
`2` on bad usage.

## Hello world

`src/index.ts`:

```ts
function greet(name: string): string {
  return `Hello from a real .exe, ${name}!`;
}

const who = process.argv.length > 2 ? process.argv[2] : "world";
console.log(greet(who));
```

```powershell
tsexe src/index.ts -o hello.exe
.\hello.exe TypeScript
# Hello from a real .exe, TypeScript!
```

## What you can use

**Language** — classes (inheritance, statics, getters/setters, `#private`
fields), closures, generators and async generators, `async`/`await` with
Promises (`all`, `race`, `allSettled`, `any`), `try`/`catch`/`finally`,
`switch` with fallthrough, destructuring, template literals, spread calls and
objects, multi-file programs via relative `import`/`export` (named, default,
namespace, re-exports, circular imports), and `Error`/`TypeError`/`RangeError`.

Type annotations matter at runtime: `number` compiles to floating point,
unannotated arithmetic to integers — annotate where you mean fractions.

**Node.js built-ins** (the implemented surface, Windows semantics):

- `fs` — sync, promise, and callback forms of read/write/append/stat/readdir/
  mkdir/rm, plus `createReadStream(...).on('data' | 'end' | 'error', …)` with
  bounded chunks; failures arrive as `Error` objects with a `code`
- `path` — `join`, `dirname`, `basename` (win32 separators)
- `process` — `argv`, `pid`, `platform`, `exit(n)`, `nextTick`, `stdout`/`stderr.write`
- `os` — `platform()`, `arch()`
- `Buffer` — `from` (utf8/hex/base64/arrays), `alloc`, `byteLength`, `isBuffer`
- `console.log` / `console.error`, `setTimeout` / `setInterval` / `clearTimeout`
  / `clearInterval` — with a real event loop (microtasks, nextTick, timers)
- Unhandled promise rejections and uncaught timer exceptions are reported to
  stderr and exit nonzero, like Node

## Multi-file apps

Relative imports are followed automatically; dependencies run before the
entry file, and exported functions, classes, and constants work across files:

```ts
// src/lib.ts
export class Greeter {
  name: string;
  constructor(name: string) { this.name = name; }
  hello(): string { return `hi ${this.name}`; }
}
export const version = "1.0";
```

```ts
// src/index.ts
import { Greeter, version } from "./lib";

const greeter = new Greeter("native");
console.log(greeter.hello(), version);
```

```powershell
tsexe src/index.ts -o app.exe
.\app.exe   # hi native 1.0
```

## Good to know

- Targets **Windows x64** (native PE, the default) and **Linux x64**
  (`--target linux`, native ELF via direct syscalls).
- The Node.js surface is the implemented subset listed above, not all of Node —
  unsupported APIs fail at compile time with a clear error rather than silently.
- The compiler is self-contained in the `tsexe` tool; compiled apps don’t
  carry any runtime with them.

## License

MIT — see [LICENSE](LICENSE).
