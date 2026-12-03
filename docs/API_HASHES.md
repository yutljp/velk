# API hashes

An indirect call can use an address returned by a function that walks a table of names and
compares their hashes with a constant. velk follows the call result and comparison operands
through the IR and evaluates the recovered hash routine on a small bundled list of Windows and C
library export names. It does not identify hash routines by instruction bytes or substitute a
built-in hash formula.

Results appear in `apiHashes` in function summaries: CLI `--summary`, JavaScript
`f.summary()`, MCP `velk_run_script`, and scripts sent to `--serve`. Each entry contains:

| Field | Meaning |
| --- | --- |
| `block`, `statement` | The call's position in the optimized IR, not an instruction address. |
| `resolver` | The function that returns the address. |
| `routine` | The hash function for a separate hash call, or the resolver itself when velk emulates the whole lookup. |
| `hash` | The constant compared with. |
| `candidates` | Matching names: none when no name matched, several on a collision. |
| `complete` | `false` when other names may match or a budget stopped the evaluation. |
| `indirectCall` | Whether the result is invoked, rather than returned as on i386. |

Matching names also appear in C comments; the indirect call itself stays unchanged and gets no
inferred prototype. A match identifies the export selected in velk's model of the process; it
does not establish which module a real process loads, whether an export is forwarded, or
whether the table contains that export.

## Supported lookups

The analysis needs a direct resolver call with constant arguments and an indirect call through
its result, or, on i386, a returned lookup result. For a separate hash function, velk evaluates
the function on each name in [src/api_hashes/exports.txt](../src/api_hashes/exports.txt), as a
zero-terminated byte string, or as UTF-16 when the routine reads 16-bit characters, with
constant integer arguments.

When the hash calculation is inlined, velk emulates the whole resolver and reads the name
associated with its returned address. This also handles a resolver that walks an ELF dynamic
symbol table, and, for Windows images, one that walks the emulated process's loader list and
module export tables; see [Windows processes](EMULATION.md#windows-processes). In this case
`candidates` holds the returned name and collisions are not enumerated. Constant stack
arguments are recovered from the call site.

Supported architectures are x86-64, i386 and AArch64 for ELF, and x86-64 and i386 for Windows
resolver emulation. Go images are skipped. On i386, an indirect call with an unknown argument
count fails decompilation, so the i386 fixtures return the lookup result instead.

Each scan allows 2,000,000 IR statements and name evaluations in total. A whole-resolver
evaluation allows at most 200,000 IR steps and 100 ms within the caller's deadline, and a
separate hash-name evaluation 10,000 IR statements. No host API or system call runs.

## Examples

Build the source fixtures before running these examples:

```sh
sh tests/scripts/make_api_hash_fixtures.sh
velk --summary target/api-hash-fixtures/x86_64.O2.elf case_ror13
velk -D target/api-hash-fixtures/x86_64.O2.elf case_ror13
```

```js
const b = velk.open("target/api-hash-fixtures/x86_64.O2.elf");
b.getFunction("case_ror13").summary().apiHashes;
```

For MCP, pass that JavaScript as `code` to `velk_run_script`. The fixtures cover ROR13, djb2,
FNV-1a, seeded and UTF-16 FNV-1a, CRC32, a custom hash, collisions, unknown hashes, PE export
directories, PEB walks, inlined hashes and ELF dynamic symbols, compiled as position-independent
code for x86-64, i386 and AArch64.
