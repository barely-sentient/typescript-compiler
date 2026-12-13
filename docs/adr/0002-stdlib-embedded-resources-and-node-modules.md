# ADR-0002: Stdlib sources as embedded resources; `node_modules` resolution

- **Status:** Accepted
- **Context:** TR-058 (layered SDK), TR-047 (multi-file modules)
- **Date:** 2026-12-13

## Context

The layered SDK (ADR-0001) implemented `http` as a ~400-line TypeScript
program embedded in a C# string literal (`SdkSources.cs`). That made the
source invisible to TypeScript tooling, painful to edit (escape sequences
for `\r\n`, quotes, and `${}`), and impossible to review line-by-line in
diffs. The linker also had no answer for bare import specifiers other
than the built-in/stdlib names: a user program doing
`import { x } from 'some-package'` could not resolve anything, unlike
Node, where `node_modules` walk-up is the primary compatibility point.

This is a research codebase as much as a utility: sources should read
like a textbook, with the reasoning in the comments, so the next reader
(human or agent) can follow *why* each piece exists, not just what it
does.

## Decision

### 1. Stdlib lives in a repo-root `stdlib/` directory as real `.ts` files

- TypeScript sources for bundled Node modules live under `stdlib/`
  (today: `stdlib/http.ts`), mirroring Node's own `lib/` layout.
- The `TypeScriptRuntime.CodeGeneration` project embeds them at build
  time (`EmbeddedResource` with stable logical names `stdlib/<path>`),
  so the shipped `tsexe` tool carries the library inside its assembly
  with no loose-file dependency.
- `StdlibSources` (in the linker folder) reads the manifest resources
  by specifier. The C# string literal is deleted; a fitness test
  asserts both the resource presence and the absence of the old type.
- Stdlib sources carry the same explanatory-header standard as the C#
  code: what the module is, which layer it composes (ADR-0001), and
  the reasoning for non-obvious encodings.

### 2. Bare-specifier resolution order in `ModuleLinker`

For a non-relative specifier imported by module *M*:

1. **Stdlib**: `http` / `node:http` (and future stdlib modules) resolve
   to `stdlib/<name>.ts` embedded resources. These are the trusted
   built-ins and always win.
2. **`node_modules` walk-up**: starting at *M*'s directory (for
   in-memory entries, the supplied base directory), walk to the file
   system root; at each level try `node_modules/<specifier>`:
   exact file, `+ ".ts"`, package directory with `index.ts`, or
   `package.json` `"main"` (then the same file/`+ ".ts"` treatment).
   Scoped specifiers (`@scope/name`) map to nested directories.
3. **Built-in names** (`net`, `fs`, `path`, …): unchanged — resolution
   is skipped and the lowerer's ambient/builtin handling applies.
4. Otherwise the specifier stays unresolved exactly as before this
   change (the lowerer then reports or traps as it did historically).

A `node_modules` package directory that exists but has no resolvable
entry fails fast with an error naming the specifier and importer,
matching Node's "cannot find module" diagnosability.

### 3. Code-quality standard (same slice)

- Every C# source file starts with an explanatory header comment:
  what the file is, why it exists, and how it fits the layering.
  A source-scan fitness test enforces presence.
- Public API carries full XML documentation (`<summary>`,
  `<param>`, `<returns>`); library projects generate documentation
  files and build with zero CS1591 warnings (enforced as errors).
- `WindowsX64CodeGenerator` — historically one ~16k-line file — is
  split into partial-class files by subsystem under organized project
  folders (Compiler/Linking/Emission/Driver). Moves are mechanical:
  behavior must not change, and the full suite is the gate.
- Internal methods that encode non-obvious reasoning keep (or gain) a
  comment stating the *why*, in the idiom the codebase already uses
  for its hard-won emitter invariants.
- Two files carry an explicit, reviewed CS1591 suppression instead of
  per-member boilerplate: `Ast.cs` (every node *type* is summarized;
  per-member docs on ~100 node classes would restate the type
  summaries ~1,400 times) and `TokenKind.cs` (members documented by
  group comments + the token registry). The rationale lives in each
  file's header; new node/kind types must still add a type summary
  (Ast) or join the correct group (TokenKind).

## Alternatives considered

- **Keep stdlib inside the CodeGeneration project folder.** Simpler
  csproj globbing, but buries a user-facing library inside the
  compiler's tree and couples its layout to the compiler project.
  Repo-root `stdlib/` mirrors Node and lets the library evolve
  independently.
- **Ship stdlib as loose files next to `tsexe`.** Breaks the
  single-file tool story and invites version skew between compiler
  and library.
- **Full Node resolution (exports/module/.js variants).** Our parser
  targets a TypeScript subset; `.js` entry points add little until
  the language surface grows. The minimal walk-up covers the
  layout 95% of packages use (`index.ts` or `main`) and can grow
  deliberately later.
- **Docs-only pass without the partial split.** The generator file
  is the main navigability problem; documenting a 16k-line file
  in place would not fix that.

## Consequences

- Editing `http` now means editing `stdlib/http.ts` with full
  tooling; the compiler binary embeds the result.
- User programs can import real packages from `node_modules`
  (TypeScript-authored), which is the main Node compatibility
  surface beyond built-ins.
- The partial split creates merge churn in `WindowsX64CodeGenerator`
  history; mitigated by doing it as mechanical moves in one slice
  with the full suite as the gate.
- Fitness functions: TR-059-A/B/C tests (resource presence + no
  string-literal type, executed `node_modules` fixtures, source-scan
  header/docs checks) plus the unchanged TR-054/TR-055/TR-058 suites.
