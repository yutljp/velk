# Testing

This page lists the checks, how to run them, and how to regenerate the test binaries.

## Requirements

- Rust (stable) and a C compiler.
- `clang` for the checks that compile the printed C.
- [uv](https://docs.astral.sh/uv/) for the Python helper scripts.
- Docker for regenerating the test binaries and for running the tests in the reference Linux environment.

## Running the checks

From the repository root:

```bash
export UV_CACHE_DIR=target/uv-cache
cargo build --release
cargo test --workspace
cargo fmt -- --check
cargo clippy --release --workspace --all-targets -- -D warnings
BIN=target/release/vlk bash tests/scripts/smoke.sh
BIN=target/release/vlk bash tests/scripts/ladder.sh
```

- `cargo test --workspace` tests the `vlk` package and every crate under `crates/`; without
  `--workspace`, only the `vlk` package is tested. The `test` profile checks integer overflow and
  debug assertions that a release build leaves out. `cargo test --test mips32` runs one test file,
  and `cargo test -p vlk-analysis lift::mips32` the unit tests of one module.
- [tests/scripts/smoke.sh](../tests/scripts/smoke.sh) runs the command line and the MCP server end to end.
- [tests/scripts/ladder.sh](../tests/scripts/ladder.sh) checks expected results on functions of
  increasing difficulty. Entries marked `known_*` are known gaps.
- The tests and these scripts run with the analysis cache off (`VLK_CACHE=off`, set in
  [.cargo/config.toml](../.cargo/config.toml) and the scripts), so no run reads a cache an earlier
  one left beside a fixture.

## What the tests check

- **Instruction semantics.** Each lifted instruction is run on the processor and through the IR
  interpreter with many inputs, and the results must match. These tests need a host of the same
  architecture. The ARM32, x86-32, RISC-V and MIPS checks run in Docker containers and need a
  `clang` with the matching target; they print a skip message when that is unavailable.
- **Optimization passes.** Every function in the test binaries is interpreted before and after
  optimization, and the results must match. [tests/golden/semantics.txt](../tests/golden/semantics.txt)
  records how many runs were compared or left unfinished, and lists no mismatches.
- **Recompilation.** The printed C of each test function is compiled and run, and its register
  results and memory effects are compared with the IR interpreter. Every `differ` count in
  `tests/golden/recompile.txt` and `tests/golden/recompile_memory.txt` must be 0.
- **Compiling every function.** A slow check compiles the printed C of every function in every
  test binary together with the standard headers. It is marked `#[ignore]`; run it with
  `cargo test --release --test recompile every_fixture_function_compiles -- --ignored --test-threads 3`.
  A fast subset runs in the normal suite.
- **Golden output.** `tests/golden/` holds the expected output for each test binary and
  readability metrics (lines, variables, casts, gotos). Review every change to these files.

`VLK_TEST_CC` chooses the compiler for the C checks (default `clang`). When a newer clang is
installed, a subset of the checks also runs with it, because newer compilers reject some
conversions older ones accept. Compilation results are cached in `target/recompile-cache/` and
reused when their inputs are unchanged.

Checks that need an SMT solver print a skip line and pass when none is installed. Set
`VLK_REQUIRE_SOLVER=1` to make them fail instead, for example before a release. The SMT checks are
described in [SMT_RULES.md](SMT_RULES.md).

## Updating golden files

When an output change is intended, regenerate the golden files and review the diff:

```bash
VLK_BLESS=1 cargo test --release --workspace -- --test-threads 3
git diff tests/golden
```

## Regenerating test binaries

The sources are in `tests/cases/`. The binaries are checked in so that ordinary test runs do not
need every compiler and target. To rebuild them:

```bash
docker compose run --rm fixtures
```

To run the test suite in the same pinned Linux environment, use `docker compose run --rm check`.

This runs [make_fixtures.sh](../tests/scripts/make_fixtures.sh), which also calls the scripts for
the other checked-in groups in [tests/scripts/](../tests/scripts/), each with the clang its
fixtures were built with. Mach-O executables and libraries that link the macOS SDK's libraries
cannot be built there and are kept as they are: the Objective-C, AArch64 Rust, Mach-O type library
and Mach-O C++ library fixtures, built on macOS by `make_objc_fixtures.sh`,
`make_arm64_lang_fixtures.sh`, `make_type_library_fixtures.sh` and `make_cpp_fixtures.sh`.
The fixtures in `tests/fixtures/compilers/` are built by the `compilers` service in
[compose.yml](../compose.yml).
Rebuild deliberately and review the changed bytes and the recorded toolchain versions.

### C API type library

Regenerate the C API type library with `UV_CACHE_DIR=target/uv-cache uv run tests/scripts/generate_type_library.py`
and its Mach-O fixtures with `sh tests/scripts/make_type_library_fixtures.sh`.

Generate the Windows and Linux datasets and fixtures in the reference environment:

```sh
docker compose build fixtures
docker compose run --rm fixtures uv run tests/scripts/generate_type_library.py --platform windows
docker compose run --rm fixtures uv run tests/scripts/test_generate_type_library.py
docker compose run --rm fixtures uv run tests/scripts/generate_type_library.py --platform linux
docker compose run --rm fixtures sh tests/scripts/make_type_library_fixtures.sh linux
```

The Windows dataset covers x86-64 and x86-32, and the Linux dataset x86-64 and AArch64. Each
target's signatures, structure sizes, alignments and field offsets are checked by its compiler,
and function pointer fields are checked for type compatibility, including calling conventions.
Fields whose types or alignment cannot be represented remain padding. The datasets hold
declarations only: function types, calling conventions, structure layouts and constant values,
without header text. The Windows header license notices are in
[windows.LICENSE](../crates/prototypes/src/prototypes/windows.LICENSE).

The script API returns these layouts as data, including method parameters, result types and
calling conventions. This example also runs through the CLI's `-r` option and MCP's
`vlk_run_script` tool:

```js
const b = vlk.open("tests/fixtures/type_library_windows.win64.exe");
b.libraryType("struct IUnknownVtbl");
```

## Performance

To compare whole-binary throughput:

```bash
uv run tests/scripts/throughput.py target/release/vlk tests/fixtures/go_probe
```

## Optional bounded verification, fuzzing and Miri

These checks are separate from the default suite. They need Kani, nightly Rust with Miri,
`cargo-fuzz` and uv. All commands use this checkout's `target/`; do not share it between
checkouts.

```sh
sh tests/scripts/verify.sh kani
sh tests/scripts/verify.sh fuzz
sh tests/scripts/verify.sh miri
# Run all three, retaining failures from each:
sh tests/scripts/verify.sh all
```

On Linux, [verify.sh](../tests/scripts/verify.sh) waits while the one-minute load exceeds twice
the number of processors. It uses five build jobs and five test threads; set
`CARGO_BUILD_JOBS=2` on smaller machines. Up to `CARGO_BUILD_JOBS` harnesses run at once, each
with a 300-second solver timeout, and a timeout is a failure, not a proof. Select one harness with
`cargo kani --lib --harness instruction_word`. Results are saved to `target/verification/kani.json`.

### Kani harnesses

Every harness is behind `cfg(kani)`. Kani checks panics, arithmetic overflow and memory access,
with unwinding assertions enabled. A pass establishes only the bounds and preconditions listed
below, not safety for arbitrary binary sizes or for the whole decompilation pipeline. Each harness
also has reachability goals for its boundary cases; an unreachable goal is not evidence that the
case was checked.

Object readers and debug-information parsers:

| Harness | Input domain and checked property |
| --- | --- |
| `elf32_tables`, `elf64_tables` | Fixed ELF header, a null section and one arbitrary section with 0–24 data bytes; raw section data and REL/RELA arrays. |
| `pe32_tables`, `pe64_tables` | Fixed PE layout, one section, 0–1 COFF relocations, arbitrary section offsets and sizes. |
| `macho32_tables`, `macho64_tables` | One segment command and section, 0–1 relocations, arbitrary offsets, addresses and sizes. |
| `instruction_word` | 0–8 bytes, every offset; succeeds exactly when four bytes fit and returns their little-endian value. |
| `image_ranges` | 0–16 bytes, every base, offset and size; exact range success, length and bytes. |
| `relocation_words` | 0–16 bytes, every offset and 32/64-bit value; valid writes read back, invalid writes change nothing. |
| `aarch64_relocation` | Any instruction, PC and target; CALL26 keeps the opcode and encodes the modular displacement. |
| `leb_readers`, `leb_round_trip` | 0–10 arbitrary bytes, and every `u64`; exact LEB128 values and consumption, overflow and truncation rejected. |
| `encoded_pointers` | 0–16 bytes, every base and encoding, 4/8-byte widths; exception pointer decoding with sign extension, PC-relative addition and overflow rejection. |
| `codeview_records` | 0–16 bytes and every length; exact slices, bounded numeric reads and record counts. |
| `dwarf_units` | Prefixes of a 12-byte DWARF32 version-4 unit; success exactly for the complete unit, with exact header fields. |
| `unwind_entries`, `unwind_fde32`, `unwind_fde64` | One version-1 CIE, and one 32- or 64-bit FDE; fields match and iteration terminates. |
| `bit_fields` | Every 64-bit value and width 1–64; masks, low bits and sign extension. |
| `vector_window` | Every pair of 64-bit constants and offsets 0–63; agrees with a 128-bit shift. |
| `chained_pointer_*` | One eight-byte chained fixup pointer per format (1, 2, 6, 7, 9, 10, 12) with arbitrary payload and base; rebase value, authentication, bind ordinal and addend, and termination. |
| `chained_pointer_links` | All seven formats with zero payloads; traversal through two pointers and termination. |
| `export_trie_limit` | An unending export iterator; the entry limit yields values below `MAX_EXPORTS`, then stops. |
| `go_table_walk` | At most two Go function entries, 0–16 data bytes, 0–8 name bytes, every text base; bounded output and nonwrapping addresses. |
| `go_table_offsets` | One entry with every offset and text base; exact acceptance and output. |

The ELF checks do not build symbol tables or relocation maps, and the PE checks do not call
section-name lookup. These harnesses do not cover arbitrary section counts, big-endian objects,
compressed debug data, DIE traversal, executing unwind instructions, applying every format's
relocations, whole-file fixup application or export-trie decoding; normal tests such as
[crates/loader/src/loader/macho/fixups/tests.rs](../crates/loader/src/loader/macho/fixups/tests.rs)
and `cyclic_export_tries_finish_loading` exercise those paths.

UPX decoding and Windows page ranges:

| Harness | Input domain and checked property |
| --- | --- |
| `field_reads` | 8 bytes, every offset and length; a field is returned exactly when it lies inside the input. |
| `checksum_chunk_cannot_overflow` | One byte added anywhere in a 5552-byte checksum chunk; no addition overflows before the sums are reduced. |
| `image_writes`, `image_copies` | 8-byte image, every offset; writes and copies succeed exactly inside the image and change nothing else. |
| `image_strings_and_offsets` | 8 bytes, every offset; strings end at their first zero byte, and image offsets are returned exactly when the address is not below the base. |
| `headers_from_arbitrary_bytes` | 312 bytes; an accepted PE header has its section table and data directories inside the input. |
| `bit_reads` | One NRV bit read and integer extension; bits are 0 or 1 and positions stay inside the input. |
| `match_copies` | A 0–4 byte block and every match distance and length; accepted matches fit and copy from the given distance. |
| `x86_branch_filters` | Filters 0x26, 0x46 and 0x49 on lengths 0–12; decoding does not panic. |
| `arm_branch_filter`, `aarch64_branch_filter` | Filters 0x50 and 0x52 on lengths 0–13; decoding undoes the packer's transform. |
| `page_ranges_cover_the_request` | Every 64-bit address and size; a range is page aligned and covers exactly the pages of the request. |

The NRV harnesses check single decoder steps, not whole streams. The x86 filter's call addresses
are proved by the SMT test `smt_modular_branch_targets_round_trip` instead. The ELF header reader,
LZMA decoding and whole-file reconstruction have no harness and are covered by the UPX regression
tests.

Jump tables, PLT slots and value ranges:

| Harness | Input domain and checked property |
| --- | --- |
| `case_values_name_the_checked_value` | Every width, constant, limit and bounds check; the values that pass are exactly the case positions. |
| `table_entries_stay_in_the_address_space` | Every table address, position and entry size; entry addresses do not pass 2^64. |
| `absolute32_entries_follow_32_bit_addresses` | Every table constant and positions 0–4095 of a 4-byte address table. |
| `referenced_addresses_follow_the_encodings` | RIP-relative `lea` and every ADRP/ADD pair give the referenced address. |
| `aarch64_slots_follow_adrp_and_ldr` | Every ADRP/LDR pair gives the slot address. |
| `facts_keep_every_member`, `joins_and_meets_are_sound` | Value-range facts keep every value they describe through construction, joins and meets. |
| `sums_are_sound`, `differences_are_sound`, `bitwise_operations_are_sound` | Sums, differences, AND, OR and XOR keep every possible result, including wrapping. |
| `left_shifts_are_sound`, `right_shifts_are_sound`, `signed_right_shifts_are_sound` | The same for shifts. |
| `remainders_are_sound`, `signed_remainders_are_sound`, `truncations_and_sign_extensions_are_sound` | The same for remainders, truncation and sign extension. |
| `decided_comparisons_hold_for_every_member` | A comparison the facts decide has that outcome for every member. |
| `*_refines_soundly` (eleven harnesses) | Refining a fact by a condition keeps every member that satisfies it. |
| `swapped_and_inverted_comparisons_agree` | Swapping operands or inverting a condition keeps the outcome. |
| `constrained_reads_keep_every_member` | A constrained read keeps every value that meets the constraint. |

Products, quotients and high products have no harness, because the solver did not finish on
64-bit multipliers and dividers. The test `every_operation_keeps_the_values_it_can_produce`
checks them on sampled facts instead.

### Fuzz targets

[fuzz/](../fuzz/) has the `elf`, `pe` and `macho` opening targets, plus `functions`, `decompile`,
`script_request` and `mcp_request`. Opening targets use the real loader, and the listing and
decompilation targets use `service::Binary`; decompilation selects one function with a 100 ms
deadline. The request targets exercise the real script-request type and MCP dispatch, with
supplied JavaScript replaced by an empty script and paths removed.

```sh
UV_CACHE_DIR=target/uv-cache uv run --no-project tests/scripts/fuzz.py --seed-only
UV_CACHE_DIR=target/uv-cache uv run --no-project tests/scripts/fuzz_runner_test.py
# Select one target, or omit its name for all seven:
sh tests/scripts/verify.sh fuzz elf --seconds 60 --quiet 120 --rounds 20
cargo +nightly fuzz build --target-dir target/fuzz
```

Seeds come from ELF, PE and Mach-O fixtures of at most 65536 bytes, plus JSON request examples.
Each target runs in 60-second rounds with a 10-second input timeout, a 2048 MiB memory limit,
AddressSanitizer, debug assertions and overflow checks. The runner stops after 120 seconds of
rounds without new coverage, then minimizes the corpus; reaching 20 rounds without that fails the
run. Per-round coverage is recorded under `target/verification/fuzz/`. Inputs that crash or time
out stay in `fuzz/artifacts/`; replay one with `cargo +nightly fuzz run TARGET ARTIFACT` and add a
normal regression test before fixing the cause.

### Unsafe blocks and Miri

Explicit unsafe blocks are in [src/main.rs](../src/main.rs) (`exit_on_closed_pipe`),
[crates/analysis/src/lift/hardware/aarch64.rs](../crates/analysis/src/lift/hardware/aarch64.rs)
(signal handling, executable pages and inline assembly for the instruction tests, built only on
macOS AArch64), [crates/loader/src/loader/packed.rs](../crates/loader/src/loader/packed.rs)
(resource limits and memory queries for the external decoder process) and
[crates/loader/src/loader/bytes.rs](../crates/loader/src/loader/bytes.rs) (mapping a sealed
snapshot of the input).

Miri cannot run generated native code, inline assembly or the `signal` foreign function. The
runner runs the instruction-word, LEB128-overflow and CodeView-record unit tests under Miri, and
reports the unsupported-operation result of the closed-pipe signal test. Passing these tests does
not verify the unsafe blocks above or foreign code in dependencies.
