# stdlib — bundled Node-compatible modules, written in TypeScript

This directory is the standard library that ships **inside** the
compiler: every `.ts` file here is embedded as an assembly resource in
`TypeScriptRuntime.CodeGeneration` (see ADR-0002) and linked into a
user program at compile time when it is imported.

It mirrors Node's own `lib/` layout: Node implements `http` itself in
JavaScript over lower-level primitives; we do the same in TypeScript
over the codegen socket primitives (`net`). See
`docs/adr/0001-layered-socket-http-sdk.md` for the layering and
`docs/adr/0002-stdlib-embedded-resources-and-node-modules.md` for why
the sources live here as files.

## Layout

| File | Module | Composes over |
| --- | --- | --- |
| `http.ts` | `http` / `node:http` | `net` sockets (codegen primitives) |

Future modules (e.g. `https` pieces) land here as they are implemented,
each registering itself as an embedded resource (below).

## How a stdlib module gets into the binary

1. Add `stdlib/<name>.ts`.
2. Add an `EmbeddedResource` item for it in
   `TypeScriptRuntime.CodeGeneration.csproj` with logical name
   `stdlib/<name>.ts`.
3. Importers write `import ... from '<name>'` or `'node:<name>'`;
   `StdlibSources` + `ModuleLinker` resolve the specifier (with the
   `node:` prefix stripped) to the embedded source. No other wiring
   is needed.

## Authoring rules for stdlib sources

The runtime supports a focused TypeScript subset (the same subset
user programs get). Styles that keep stdlib code inside it:

- **Buffers by index**: `buf[i]` read/write, `buf.length`,
  `Buffer.alloc`, `Buffer.from`, `Buffer.isBuffer`. No
  `Buffer.concat` — copy with explicit loops.
- **Plain objects + closure methods** for request/response/socket
  facades; no class machinery is needed at this layer.
- **Explicit guard nesting** around optional values before method
  calls (`if (x !== undefined) { x.method() }`), not `&&` chains
  with calls on the right.
- **Header comments** explaining what the file is and the reasoning
  behind non-obvious encodings — this is a research codebase;
  the next reader should be able to follow *why*.
- **One shared implementation per concern**: e.g. body decoding
  exists exactly once (`makeDecoder` in `http.ts`) and is used by
  both directions. Duplicating a helper per direction is the bug
  TR-058 was created to prevent.

## Resolution order for bare specifiers

`import x from 'name'` in a user program resolves in this order
(full table in `ModuleLinker.ResolveBareSpecifier`):

1. stdlib (`stdlib/<name>.ts`, `node:` prefix stripped)
2. `node_modules` walk-up from the importing file
3. built-in names handled by the lowerer (`net`, `fs`, `path`, …)
