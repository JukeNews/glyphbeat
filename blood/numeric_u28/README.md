# New, detached unsigned numerical codec research canary

This is a **new optional experiment**, not a migration or a claim of Glyphbeat support.
It defines a generic canonical unsigned base-128 variable-length integer protocol
for 0 through 268,435,455. It never reads application code or media data and
does not create, decode, copy, synthesize, or export any music or event stream.
No browser integration, media-format interoperability, performance or release
claims are made.

## Numeric ABI

- `glyphbeat_numeric_u28_pack_v1(uint64_t)` returns a length-tagged word:
  byte count 1–4 in the high 32 bits, canonical big-endian payload in the low
  32 bits. The final byte's high continuation bit is clear; earlier bytes
  set it. Zero is a one-byte token.
- `glyphbeat_numeric_u28_unpack_v1(uint64_t)` returns the decoded unsigned integer,
  or refuses malformed/noncanonical tokens (including leading zero groups,
  wrong continuation bits, nonzero unused bytes, or an invalid byte count).
- Semantic rejection returns `UINT64_MAX`, distinct from any valid token or
  result. Dynamic host adapters must require actual unsigned integers, not bool,
  fractional, negative, string or overflow inputs, and inspect both generated
  ABI trap-query functions after every call. Initialize each calling thread with
  `blood_thread_enter()`, leave with `blood_thread_leave()`.

The native gate compares 16 fixed boundary values plus 512 deterministic pure
numeric cases against an independent Python divmod oracle, checks malformed
and out-of-range tokens through the actual native library, and executes all
four Blood suites in VM/dev, native/dev and native/release. The fixture digest
is `19e8a5ae29c34696423d9da59574ee4ab3e1fe7dd6fe699f45d806ab0e38185f`.
Every CI output is a scope-limited receipt; no linked binary is published.

The exact official Blood 0.0.30 macOS ARM64 tar archive/profile is authenticated
by the copied Portkit archive census tooling from
JukeNews/arm64-portkit @a70caee847da4e29f7d0c71c65ee1a46e9c99d07, retaining
its original notice in `toolchain/PORTKIT-SOURCE-LICENSE.txt`. Glyphbeat's
existing repository license remains unchanged. No compiler or compiled product
is committed.
