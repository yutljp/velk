# Byte search, memory values and standard constants

Three operations read the loaded image: search for bytes, text or an integer (`--search`), typed
reads (`--read-memory`), and detection of standard constant tables and immediate groups
(`--detect-constants`). All three return JSON in the CLI. The JavaScript methods `b.search`,
`b.readMemory` and `b.detectConstants` also work through MCP's `velk_run_script` tool. The last
section describes how inlined copy, fill and string code prints as standard function calls.

## Search

```sh
velk --search app '48 8b ?? 24' --section .text
velk --search app 'hello' --encoding ascii
velk --search app 'hello' --encoding utf16 --byte-order big
velk --search app 0x12345678 --encoding integer --width 4 --byte-order little
```

```js
const b = velk.open("app");
b.search("48 8b ?? 24", {section: ".text", start: "0x1000", end: "0x2000"});
```

The default encoding is hex: space-separated pairs of digits, with `??` for one unknown byte.
ASCII rejects non-ASCII text, and UTF-16 encodes surrogate pairs when needed; text searches do
not include a terminating zero. Integer search accepts decimal or hexadecimal strings (negative
values use two's complement) with a width of 1, 2, 4 or 8 bytes, and rejects overflow. Byte
order defaults to the image's order.

All loaded sections are searched, including zero-initialized sections without file bytes.
`--start` is inclusive, `--end` exclusive, and `--section` selects an exact section name. Every
byte of a match must lie within both the range and one section, and matches may overlap. Results
are limited to 65536 matches. Each entry in `matches` contains `addr`, `section`, and the
containing `function` address (null outside discovered functions).

## Read values

```sh
velk --read-memory app 0x1000 --type u32 --count 4
velk --read-memory app record --type 'struct sample'
velk --read-memory app 0x2000 --type 'u16[3]'
```

```js
b.readMemory("record", "struct sample");
b.readMemory("0x1000", "u64", {count: 2});
```

Types are `u8/u16/u32/u64`, `i8/i16/i32/i64`, `f32/f64`, `pointer`, `cstring`,
`utf16`, fixed arrays `TYPE[N]`, and named structures from debug type information.
Count defaults to one. Structures return objects with named fields, arrays return nested arrays,
and strings advance through their terminating zero. Reads use the image's byte order and
pointer width.

Unsigned 64-bit integers and pointers are hex strings, signed 64-bit integers decimal strings,
and smaller integers and finite floats JSON numbers; nonfinite floats are strings. The result
contains `addr`, `type`, `values`, and the total `bytes` consumed.

Unmapped addresses and reads crossing a section boundary fail with the address and requested
size, and strings must end within their section. C strings require valid UTF-8, and UTF-16
rejects malformed surrogate pairs. Limits are 65536 values including nested fields and
elements, 16 nesting levels and 16 MiB. Debug type layouts are read only from little-endian
images; ambiguous layouts, unions and plain `char` fields of unknown signedness are rejected,
and bit-fields are omitted. Project annotations do not supply memory layouts.

## Detect constants

```sh
velk --detect-constants app
```

```js
b.detectConstants().matches.slice(0, 10);
```

The signature list is [crates/loader/src/tables/signatures.json](../crates/loader/src/tables/signatures.json).
It includes AES forward and inverse S-boxes and round constants; MD5 and SHA-1, SHA-224,
SHA-256, SHA-384 and SHA-512 initial values and round constants; CRC32, CRC32C and CRC64 tables;
base64 and base64url alphabets; ChaCha and Salsa key constants; the TEA delta; and deflate length
and distance bases. Numeric tables are checked in both byte orders. Partial or altered tables do
not match.

Non-executable loaded sections are searched for complete data tables. Code is searched through
decoded instruction immediates: all words of a signature must occur within one discovered
function. Big-endian instruction immediates are not decoded, and values assembled from several
instructions are not combined. A single magic value, such as the TEA delta, is an exact value
match; it does not establish the function's algorithm.

Matches give `name`, `addr`, `size`, `kind` (`data` or `immediates`), `section`, `byteOrder`,
and `functions`. For data matches, `functions` are the functions that reference any byte of the
range. Immediate matches report their containing function and the first matched instruction;
section and byte order are null. Functions whose references could not be computed are listed in
`failures`.

Exact data matches give the referenced globals names such as `aes_sbox` in printed C. A longer
match wins when signatures share an address. Only names change; values, access widths and
expressions stay as they were.

The fixture sources are in `tests/cases/memory/`; `sh tests/scripts/make_memory_fixtures.sh`
builds x86-64, i386, AArch64, ARM, Thumb and big-endian AArch64 images in
`tests/data/byte_search/`, and `cargo test --release --test memory -- --test-threads 3` checks
the CLI, JavaScript and MCP against them.

## Inlined memory functions

The renderer recognizes memory effects in the IR rather than instruction encodings.

- Consecutive constant stores of the same byte become `__builtin_memset` when their ranges form
  one contiguous interval, including zero fills. Gaps, different bytes and unsupported address
  expressions keep separate stores.
- Copy loops become `__builtin_memcpy` only when the ranges are proven disjoint; snapshot copies
  can use `__builtin_memmove`. Final pointer and count values are kept.
- Scalar byte scans can become `__builtin_strlen` or `__builtin_strchr`.
- Comparison loops and finite byte comparisons of up to 32 bytes can become `strcmp`, `strncmp`
  or `memcmp` calls. Because C guarantees only the sign of their result, the result is
  normalized to -1, 0 or 1, and a loop that returns a byte difference is kept. Runtime-count
  comparisons keep a zero-count guard.
- Connected constant stores ending in one zero byte can become `__builtin_strcpy` with a literal
  of at least three printable ASCII bytes (tabs allowed).

Copies between arbitrary pointers keep their loops, because overlapping inputs have not been
excluded. Calls that would make the printed function call itself are not introduced.
Unsupported control flow, word-at-a-time scans, vector searches and vector comparisons keep
their original loops.

```sh
velk --summary tests/data/inline_functions/aarch64.clang.O2.elf fill13
```

```js
const b = velk.open("tests/data/inline_functions/aarch64.clang.O2.elf");
b.getFunction("fill13").summary().inlineFunctions;
```

Each `inlineFunctions` entry in the summary contains `function` (`memcpy`, `memmove`, `memset`,
`strlen`, `strcmp`, `strncmp`, `memcmp`, `strchr` or `strcpy`) and `bytes` (a constant count,
including the terminator for a literal string copy, or null for a runtime count or string scan).
Entries describe replacements in the printed C body, not calls in the original source.
Structure assignments and copies through a temporary array are not listed, and an empty list
does not establish that no standard function was inlined.

```sh
velk --summary tests/data/string_functions/aarch64.clang.O2.debug.elf length
```

```js
const b = velk.open("tests/data/string_functions/aarch64.clang.O2.debug.elf");
b.getFunction("length").summary().inlineFunctions;
```

The fill tests exhaust small store widths, overlap offsets and byte values, and compile and run
the printed functions, checking the final bytes and surrounding sentinels. They treat recognized
accesses as ordinary accesses to valid storage, without volatile accesses, faults or C object
provenance. The compiler fixtures cover `-O2` and `-O3` for x86-64 and AArch64, with and without
debug information; rebuild them with `sh tests/scripts/make_inline_function_fixtures.sh` and
`sh tests/scripts/make_string_function_fixtures.sh`, which need cross compilers for both targets.
