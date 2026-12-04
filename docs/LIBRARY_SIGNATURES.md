# Library function names

When a binary with unnamed functions is opened, vlk matches them against embedded
instruction signatures of common libraries. A unique, confirmed match names the function in
the function list and printed C; symbol names stay in place.

## Usage

```sh
vlk -f app --json
vlk --identify app
vlk -D app XXH32
vlk -f app --no-default-signatures
vlk -f app --signatures first.json --signatures second.json
vlk -f app --no-default-signatures --signatures target/library-signatures/libraries.json.gz
```

```js
const b = vlk.open("app", {signatures: ["extra.json"]});
b.functions().filter(f => f.library).map(f => ({
  addr: f.addr, name: f.name, evidence: f.library
}));
const disabled = vlk.open("app", {defaultSignatures: false});
```

`--signatures` (repeatable) adds a JSON or gzip-compressed JSON database, and
`--no-default-signatures` disables the embedded one; JavaScript and MCP use the
`signatures` and `defaultSignatures` options.

## The `library` field

Function-list JSON, JavaScript `Func` objects and cards carry `library` for matched
functions: `candidates` (each a `name` and the `set` that supplied it) and `certainty`.

- `exact`: the whole normalized body, constants and direct-call destinations agree, with one
  possible name in the enabled sets. Only this supplies a name. It is not a probability or
  proof of source origin; different functions can compile to identical code.
- `ambiguous`: several names remain.
- `unconfirmed`: call destinations or uniqueness could not be established.

Names are recomputed when a database is added, so an added alias can withdraw a name.

## How matching works

The matcher compares instruction bytes, including immediates and internal branches, and masks
only addresses. Direct calls and external branches have their destination bytes masked, and the
destination names must agree through the candidate call graph or a symbol; callers of
ambiguous destinations are rejected. Names that would land at two addresses are not
assigned. Internal x86 branch targets must be instruction boundaries.

Fixed-width x86-64 PC-relative reads and AArch64 literal loads are masked only when the bytes
they refer to agree in loaded, read-only data. Writable data, address construction and
unsupported relocations are refused. Thumb signatures and ARM PC-relative data references are
not supported, and AArch64 and ARM matching requires little-endian data.

A body of four informative bytes can confirm a callee, but a name needs at least 32 body
bytes, 24 of them non-address; shorter bodies only confirm calls.

On x86-64, leaf functions can also match after swapping R10 and R11, when both registers are
fully defined before any branch or read of their initial values and nothing else depends on
them.

On A32, matching also follows direct branches and calls from known starts and from the starts in
the ARM exception index table, which finds A32 library code after Thumb startup code. Such a
start needs a complete body match, and its name still needs call confirmation. Other
architectures use the loader's function boundaries; arbitrary code bytes are not searched.

## Covered libraries

The full database contains builds of zlib's Adler-32 and xxHash's scalar XXH32 and XXH64,
musl, mbedTLS (including TF-PSA-Crypto), libsodium, OpenSSL libcrypto, and the Rust standard
library, each for x86-64, AArch64, x86-32 and little-endian A32 ARM at O0, O1, O2, O3 and Os.
[sources.json](../tools/signatures/sources.json) and
[library_sources.json](../tools/signatures/library_sources.json) record the source revisions,
compiler versions and input hashes, and
[build_libraries.py](../tools/signatures/build_libraries.py) records the build configuration.

The Rust sets come from programs that exercise strings, formatting, vectors, maps, sets,
paths, I/O, threads and mutexes. They contain only `std`, `core` and `alloc` functions without
generic arguments or closure-specific names, because generic instantiations with different type
names can have identical bodies. Other Rust dependencies and the linked C library are left out.

Go names come from Go's runtime function tables, so there is no Go signature set. Rust
symbols and debug information are used when present; stripped Rust code can use the Rust
sets.

These sets do not cover every build of those libraries. Different compilers, flags, vector
implementations, inlining and link-time optimization can prevent a match.

## Embedded and full databases

The executable embeds four compressed arrays, one per architecture, limited to 2 MiB in total.
Only the selected architecture is decoded, once per process. When every function of a binary
is already named, the data is not loaded until identification is requested explicitly.
Nothing is downloaded at run time.

[sets.json](../tools/signatures/sets.json) records each build's compressed size, entry count,
source commits and license, and [selection.json](../tools/signatures/selection.json) records
which sets are embedded. The selection favors x86-64 and AArch64, so the 32-bit targets keep
only a few small sets; load the full database for broader coverage there.

The full database is generated at `target/library-signatures/libraries.json.gz` (about 13 MB)
and is not stored in the repository. To load it:

```sh
vlk -f app --no-default-signatures --signatures target/library-signatures/libraries.json.gz
```

## Licenses

License notices and upstream copyright comments accompany the data:
[zlib](../crates/sigs/signatures/zlib.LICENSE), [xxHash](../crates/sigs/signatures/xxhash.LICENSE),
[musl](../crates/sigs/signatures/musl.LICENSE), [mbedTLS](../crates/sigs/signatures/mbedtls.LICENSE),
[TF-PSA-Crypto](../crates/sigs/signatures/tf-psa-crypto.LICENSE),
[libsodium](../crates/sigs/signatures/libsodium.LICENSE), [OpenSSL](../crates/sigs/signatures/openssl.LICENSE), and
Rust's [MIT](../crates/sigs/signatures/rust.LICENSE-MIT) and [Apache](../crates/sigs/signatures/rust.LICENSE-APACHE)
licenses. The terms are Zlib, BSD-2-Clause, MIT (with the BSD notices listed by musl),
Apache-2.0 for mbedTLS and OpenSSL, ISC for libsodium, and MIT/Apache-2.0 for Rust. The data
contains normalized instruction bytes, so these notices are kept with it. The compressed
`*.NOTICE.gz` files keep the upstream copyright and permission comments, and
`rust.NOTICE.html.gz` keeps the notices of the Rust standard library.
Every vlk executable embeds this data, so a copy of vlk that is passed on to others should
carry these notices too.

glibc is excluded. Its LGPL 2.1 covers works based on the library, and these sets contain
normalized machine code; no permission to redistribute such signatures apart from those
obligations was established.

## Rebuilding

The `signatures` Compose service uses the reference Dockerfile with the compiler versions
recorded in the manifests, and the scripts reject other tool versions.

```sh
docker compose run --rm signatures
cargo test --release --test library_signatures -- --include-ignored --test-threads 3
```

The first command fetches the sources into `target/library-signatures/sources`, verifies
versions and hashes, and builds the archives, static programs and full database. Existing
source checkouts must be clean. All generated files stay under `target/library-signatures/`,
including compressed reference, stripped and symbol-map files in `fixtures/`. Completed library
builds are cached in `target/library-signatures/libraries`; remove that directory after
changing build flags or source revisions. `build_libraries.py --refresh-signatures` reuses the
cached archives when only the signature builder changes.

The packer writes `*.bin.gz`, `sets.json` and the databases under
`target/library-signatures/`, and `pack_database.py --select` writes a proposed selection
there after measuring the full database. `target/library-signatures/defaults.json.gz` contains
the embedded entries. To update the embedded data, review the generated arrays and notice files
and copy them into `crates/sigs/signatures/`, copy the manifests into `tools/signatures/`, then rebuild and
test.

## Tests

The repository keeps the zlib and xxHash variants for the default tests. Every test run checks
the manifest counts and the 2 MiB limit. When `target/library-signatures/defaults.json.gz` is
present, a test compares every field of it with the embedded data. The native Adler-32
comparison links the system zlib development library.

The two tests that need the generated corpus run only with `--include-ignored`. They compare
every recovered name with the symbol table of the unstripped executable and fail on any wrong
name; missed names are counted, not failures. The tests also check the CLI, JavaScript and MCP
evidence, disabled defaults, ambiguity after aliases are added, and that the generated C for
musl `memcmp` and zlib Adler-32 computes the library's results. Counts and coverage are written
under `target/library-signatures/`, never into the repository.

Most library functions are not named: with the full database, the measured runs named between
about 1 and 12 percent of each library's functions, depending on the library, with no wrong
names. The usual reasons are a function start the loader did not find, a body too short
to name, PC-relative data that cannot be compared, a call graph that does not confirm, and a
function absent from or excluded by the sets.
