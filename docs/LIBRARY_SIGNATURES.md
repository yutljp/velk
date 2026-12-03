# Library function names

English | [日本語](LIBRARY_SIGNATURES.ja.md)

When a binary with unnamed functions is opened, velk matches them against embedded
instruction signatures of common libraries. A unique, confirmed match names the function in
the function list and printed C; symbol names stay in place.

## Usage

```sh
velk -f app --json
velk --identify app
velk -D app XXH32
velk -f app --no-default-signatures
velk -f app --signatures first.json --signatures second.json
velk -f app --no-default-signatures --signatures target/library-signatures/libraries.json.gz
```

```js
const b = velk.open("app", {signatures: ["extra.json"]});
b.functions().filter(f => f.library).map(f => ({
  addr: f.addr, name: f.name, evidence: f.library
}));
const disabled = velk.open("app", {defaultSignatures: false});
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

The matcher keeps non-address instruction bytes, including immediates and internal
branches. Direct calls and external branches have their destination bytes masked, and the
destination names must agree through the candidate call graph or a symbol; callers of
ambiguous destinations are rejected. Names that would land at two addresses are not
assigned. Internal x86 branch targets must be instruction boundaries.

Fixed-width x86-64 PC-relative reads and AArch64 literal loads can be masked only when the
exact bytes they refer to agree in loaded, read-only data. Writable data, address
construction and unsupported relocations are refused. Indirect register operands stay in
the signature. Thumb signatures and ARM PC-relative data references are not supported, and
AArch64 and ARM matching requires little-endian data.

A body of four informative bytes can confirm a callee, but a name needs at least 32 body
bytes, 24 of them non-address; shorter bodies only confirm calls.

On x86-64, leaf functions can also match after swapping R10 and R11. Both registers must be
fully defined before any branch or any read of their initial values. Arguments, return
registers, the stack and preserved registers stay fixed, and calls or implicit uses of
scratch registers rule out the swap. An SMT test checks one straight-line example that
returns; it does not prove the swap for arbitrary control-flow graphs.

On A32, matching follows direct branches and calls from known starts and from A32 starts
in the
[ARM exception index](https://github.com/ARM-software/abi-aa/blob/main/ehabi32/ehabi32.rst),
which finds A32 library code after Thumb startup code. Such a start needs a complete body
match, and its name still needs call confirmation. Other architectures use the loader's
function boundaries; arbitrary code bytes are not searched.

## Covered libraries

The full database contains builds of zlib 1.3.2's Adler-32 implementation and xxHash
0.8.3's scalar XXH32 and XXH64 implementations, compiled with Clang 21 for x86-64, AArch64,
x86-32 and little-endian A32 ARM at O0, O1, O2, O3 and Os. xxHash is built with
`XXH_NO_STREAM` and `XXH_NO_XXH3`; zlib uses `Z_SOLO`, with `NO_DIVIDE` on the 32-bit
targets. [sources.json](../tools/signatures/sources.json) records the exact compiler package
and the input hashes.

Further sets contain musl, mbedTLS (including TF-PSA-Crypto), libsodium and OpenSSL
libcrypto at the source revisions recorded in
[library_sources.json](../tools/signatures/library_sources.json). Their static archives are
built with GCC 15.2 for the same four architectures and five optimization levels. OpenSSL
uses `no-asm`, `no-shared`, `no-module`, `no-tests` and `no-apps`; libsodium uses its
portable C implementations, configured in
[build_libraries.py](../tools/signatures/build_libraries.py). mbedTLS uses its default
configuration, without the unused ML-DSA submodule.

The Rust sets come from programs that exercise strings, formatting, vectors, maps, sets,
paths, I/O, threads and mutexes, built for each target and optimization level. The
installed Rust standard library is precompiled, so only the programs and generic code are
compiled at each level. The sets contain only `std`, `core` and `alloc` functions without
generic arguments or closure-specific names, including concrete trait implementations.
Generic instantiations with different type names can have identical bodies, so they are
left out, as are other Rust dependencies and the linked libc. The manifest records the
compiler versions, target library hashes and source commits.

Go names come from Go's runtime function tables, so there is no Go signature set. Rust
symbols and debug information are used when present; stripped Rust code can use the Rust
sets.

These sets do not cover every build of those libraries. Different compilers, flags, vector
implementations, inlining and link-time optimization can prevent a match.

## Embedded and full databases

The executable embeds four compressed byte arrays, one per architecture, holding 61,915
entries in 2,093,031 bytes. Only the selected architecture is decoded, once per process.
When every function of a binary is already named, the data is not loaded until
identification is requested explicitly. Nothing is downloaded at run time.

The packer and a unit test limit the embedded subset to 2 MiB.
[sets.json](../tools/signatures/sets.json) records each build's compressed size, entry
count, source commits and license; [selection.json](../tools/signatures/selection.json)
records the selected sets and the full-database coverage estimate at each step. Entries with
unavailable callees are removed recursively first; body aliases and available callee
variants are kept. The greedy selection takes x86-64 and AArch64 before i386 and ARM32, then
names per compressed byte within each group; it does not prove the best subset. The 32-bit
targets therefore keep only the small mandatory sets; load the full database for broader
coverage.

The full database is generated at `target/library-signatures/libraries.json.gz`, 13,066,235
compressed bytes when built locally, and is not stored in the repository. To load it:

```sh
velk -f app --no-default-signatures --signatures target/library-signatures/libraries.json.gz
```

## Licenses

License notices and upstream copyright comments accompany the data:
[zlib](../signatures/zlib.LICENSE), [xxHash](../signatures/xxhash.LICENSE),
[musl](../signatures/musl.LICENSE), [mbedTLS](../signatures/mbedtls.LICENSE),
[TF-PSA-Crypto](../signatures/tf-psa-crypto.LICENSE),
[libsodium](../signatures/libsodium.LICENSE), [OpenSSL](../signatures/openssl.LICENSE), and
Rust's [MIT](../signatures/rust.LICENSE-MIT) and [Apache](../signatures/rust.LICENSE-APACHE)
licenses. The terms are Zlib, BSD-2-Clause, MIT (with the BSD notices listed by musl),
Apache-2.0 for mbedTLS and OpenSSL, ISC for libsodium, and MIT/Apache-2.0 for Rust. The data
contains normalized instruction bytes, so these notices are kept with it. The compressed
`*.NOTICE.gz` files keep the upstream copyright and permission comments, and
`rust.NOTICE.html.gz` keeps the notices of the installed standard library.

glibc is excluded. The
[LGPL 2.1](https://www.gnu.org/licenses/old-licenses/lgpl-2.1.en.html) covers works based
on the library, and these sets contain normalized machine code. No permission to
redistribute such signatures apart from those obligations was established.

## Rebuilding

The `signatures` Compose service uses the reference Dockerfile with the compiler versions
recorded in the manifests, and the scripts reject other tool versions.

```sh
docker compose run --rm signatures
cargo test --release --test library_signatures -- --include-ignored --test-threads 3
```

The first command fetches the sources into `target/library-signatures/sources`, verifies
versions and hashes, and builds the archives, static programs and full database. The source
manifest records URLs, commits and SHA-256 hashes: individual files for zlib and xxHash, and
Git tree listings, including submodule entries, for the other libraries. Existing source
checkouts must be clean. The local `include/string.h` supplies only declarations for
freestanding compilation.

All generated files stay under `target/library-signatures/`, including compressed
reference, stripped and symbol-map files in `fixtures/`. Reference files keep symbols but
omit debug sections. Compilation remaps source paths, including Rust sysroot paths, and
OpenSSL uses relative source names and `SOURCE_DATE_EPOCH=0`. Completed library builds are
cached in `target/library-signatures/libraries`; remove that directory after changing build
flags or source revisions. `build_libraries.py --refresh-signatures` reuses the cached
archives when only the signature builder changes.

The packer writes `*.bin.gz`, `sets.json` and the databases under
`target/library-signatures/`, and `pack_database.py --select` writes a proposed selection
there after measuring the full database. The generated
`target/library-signatures/defaults.json.gz` contains the embedded entries. To update the
embedded data, review the generated byte arrays and notice files and copy them into
`signatures/`, copy the manifests into `tools/signatures/`, then rebuild and test.

## Tests

The repository keeps the 40 zlib and xxHash variants (80 compressed files, 134,185 bytes)
for the default tests. Every test run checks the manifest counts and the 2 MiB limit. When
`target/library-signatures/defaults.json.gz` is present, a test compares every field of it
with the embedded data. The native Adler-32 comparison links the system zlib development
library.

The two tests that need the generated corpus run only with `--include-ignored`; they
measure the full database when present, otherwise the embedded sets. Tests write counts and
coverage under `target/library-signatures/`, never into the repository.

## Measurements

The additional libraries cover 100 combinations of library, architecture and optimization
level. The ground truth is every library function symbol in the unstripped executable,
including local helpers and functions too short to match. Each recovered name is compared
with the symbol table at its address, wrapper functions are also checked for false names,
and the measurement test fails on any wrong name. It also checks the CLI, JavaScript and MCP
evidence, disabled defaults, ambiguity after aliases are added, and generated C against
zlib's result on native x86-64.

The C fixtures statically link programs that use sorting, conversion and formatting (musl);
TLS/X.509 setup and SHA-256 (mbedTLS); hashing and secretbox (libsodium); and SHA, AES and
EVP digests (libcrypto). The archives contain more functions than these programs use. The
Rust ground truth includes every Rust function symbol in the program, including
dependencies and application functions that the standard library sets exclude. The test
also checks names recovered outside each library against all reference symbols.

Native x86-64 fixtures run at all five levels. The generated C for musl `memcmp` is compiled
against its fetched source, and zlib Adler-32 is compared with the system zlib, on 10,000
inputs each. Measurements on other architectures check names and addresses without running
the binaries, so they need no emulator.

The counts below were recorded from one run; the tests generate fresh counts rather than
comparing with stored snapshots. The 20 zlib variants have 26 correct names, 62 missed and
no wrong names; the 20 xxHash variants have 114 correct, 130 missed and no wrong names.
Across the 20 variants of each additional library:

| Library | Embedded correct | Full correct | Full missed | Wrong |
| --- | ---: | ---: | ---: | ---: |
| musl | 245 | 434 | 3,051 | 0 |
| mbedtls | 1,588 | 2,916 | 36,995 | 0 |
| libsodium | 352 | 664 | 13,064 | 0 |
| openssl | 5,428 | 10,061 | 261,682 | 0 |
| rust | 113 | 113 | 15,325 | 0 |

By architecture, summing the five optimization levels (every wrong count is zero):

| Library | Architecture | Embedded correct | Full correct | Full missed |
| --- | --- | ---: | ---: | ---: |
| musl | x86_64 | 110 | 112 | 542 |
| musl | aarch64 | 126 | 129 | 639 |
| musl | i386 | 4 | 130 | 544 |
| musl | arm32 | 5 | 63 | 1,326 |
| mbedtls | x86_64 | 807 | 807 | 6,906 |
| mbedtls | aarch64 | 781 | 781 | 9,043 |
| mbedtls | i386 | 0 | 773 | 6,966 |
| mbedtls | arm32 | 0 | 555 | 14,080 |
| libsodium | x86_64 | 174 | 177 | 1,759 |
| libsodium | aarch64 | 178 | 178 | 3,639 |
| libsodium | i386 | 0 | 180 | 1,754 |
| libsodium | arm32 | 0 | 129 | 5,912 |
| openssl | x86_64 | 2,725 | 2,725 | 57,863 |
| openssl | aarch64 | 2,703 | 2,703 | 61,020 |
| openssl | i386 | 0 | 2,624 | 57,947 |
| openssl | arm32 | 0 | 2,009 | 84,852 |
| rust | x86_64 | 34 | 34 | 3,846 |
| rust | aarch64 | 36 | 36 | 3,847 |
| rust | i386 | 19 | 19 | 3,818 |
| rust | arm32 | 24 | 24 | 3,814 |

The stripped Rust test fixture (rustc 1.98.1; the sets use 1.99.1) has 3 correct names,
0 wrong and 542 missed out of 545 functions with either database.

Clean rebuilds of one variant of each additional library produced identical signature
entries and identical compressed reference, stripped and symbol-map files. The other
variants were not rebuilt from scratch a second time.

### Sampled causes of misses

For each library, a sample of 100 misses takes five evenly spaced addresses from each
architecture and optimization variant and records the first check that failed. "PC/data"
groups unsupported PC-relative operands and unavailable constants. "Other" groups invalid
boundaries and body differences without a demonstrated cause; compiler flags, register
allocation and inlining are not inferred from a mismatch alone. These are samples, not
percentages of all missed functions.

| Library | Missing start | Short | PC/data | Graph | Absent/excluded | Indirect | Other |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| musl | 28 | 19 | 17 | 7 | 10 | 16 | 3 |
| mbedtls | 27 | 20 | 8 | 24 | 6 | 1 | 14 |
| libsodium | 34 | 19 | 14 | 22 | 9 | 1 | 1 |
| openssl | 33 | 13 | 14 | 17 | 14 | 6 | 3 |
| rust | 25 | 5 | 25 | 0 | 45 | 0 | 0 |

### Latency

One run with one warm-up and 15 samples per executable measured median single-function
times with embedded signatures of 0.646 seconds for `go_probe main.main` and 0.076 seconds
for `rust_probe rust_probe::main`. They describe that run, not other machines.
