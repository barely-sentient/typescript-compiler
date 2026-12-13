# ADR-0001: Layered SDK — socket primitives and shared HTTP message layer

## Status

Accepted, 2026-12-13

## Context

The Node API surface grew one `if (module == "http" && method == ...)`
dispatch branch and one bespoke codegen emitter per method. The http
server (TR-054) and http client (TR-055) each re-implemented socket
setup (startup/socket/bind/connect), epilogue readiness handling,
HTTP head parse/build, and body decoding. Duplicated decoders drifted
apart and produced distinct bugs (several register-across-call and
state-machine defects found only in the client copy), and TR-056/057
(https) would have meant a third copy of everything. Per-method
dispatch in the lowerer does not scale: every new method adds another
branch in the central call-lowering function.

## Options considered

1. Continue per-method specials (status quo ante) — rejected: proven
   duplication cost; https would triple it.
2. Layered SDK: narrow socket capability primitives in codegen,
   shared HTTP message helpers (head build/parse, one body decoder),
   modules (net/http/https) composed on top; lowerer dispatch via a
   per-module provider registry (composition root). (Chosen)
3. Full `net` module first, http/https after — rejected as sequencing:
   the primitives can be extracted from existing server/client code
   now and `net` exposed on top afterwards without rework.

## Decision

- **Ports (capability primitives, codegen)**: `EmitSocket*` helpers —
  startup, create, bind/listen, build sockaddr, resolve, connect,
  send-all, accept, guarded close, and the epilogue select driver —
  with one slot/object convention. Adapters: Winsock via
  `EmitBinderCall` extern names; Linux via syscall thunks with the
  same Win64 shapes.
- **Shared kernel (messages)**: one header-lines parser and one body
  decoder (content-length / chunked / EOF) used by server and client;
  stream data/end/error delivery reuses the TR-046 stream machinery.
- **Composition root (lowerer)**: builtin dispatch goes through
  per-module provider registries; adding a method is a table entry in
  its provider, not a new branch in central dispatch. Applied to
  `http` first; other modules migrate incrementally.
- Dependencies point one way: modules → message layer → socket
  primitives → extern adapters. No module re-implements socket setup.

## Consequences

+ One fix in the decoder/select/resolve paths fixes every module.
+ https (TR-056/057) becomes transport + credentials on the same base.
+ Fitness functions: TR-054/TR-055 behavioral gates plus structural
  tests asserting server and client emit the same primitive thunk set.
- Refactor touches proven TR-054 code; mitigated by the full-suite
  regression gate per commit.
- Lowerer providers for other modules (fs/path/os/...) migrate
  incrementally; until then two dispatch styles coexist.
