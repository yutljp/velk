# Symbolic execution

Symbolic execution treats selected inputs as bit vectors and asks an SMT solver for values
that reach an address, produce a return value, or take a branch. It supports little-endian
i386, x86-64 and AArch64. Install `z3` or `bitwuzla` on PATH, or set `VELK_SOLVER` to a
command line such as `z3 -in` (arguments may be quoted; no shell is invoked). Other
operations never start a solver.

## Reaching an address

Choose virtual addresses from the function list and disassembly, then run:

```sh
velk --explore check --find 0x401100 --avoid 0x401120 --stdin 8 app.elf
velk --explore check --find 0x401100 --stdin 8 --json app.elf
velk --api-docs symbolic
```

A find address is checked before its instruction executes, and an avoid address wins if it
is also a find address. A successful report gives concrete stdin bytes, argv byte arrays,
scalar arguments, memory bytes and registers, and the visited addresses. The text report
shows inputs as escaped strings and hexadecimal bytes and summarizes the path; `--json` keeps
the complete lists. A failed search is bounded and does not prove unreachability.
Diagnostics name unsupported operations and incomplete address enumeration.
`velk --api-docs symbolic` documents every option and state method.

## Searching for a return value

`b.solve("check", {arguments: [0], returns: {eq: 1}})` searches for a satisfying outermost
return; the CLI form is `velk --solve check --returns eq:1 --stdin 8 app.elf`, and Rust has
`symbolic::solve`. Pass scalar inputs and other options with
`--symbolic-options '{"arguments":[0]}'`. Conditions are `eq`, `ne`, `lt` and `gt` against a
number or 64-bit string. `lt` and `gt` compare signed 64-bit values; equality compares all
return-register bits, so a negative 32-bit C return may appear zero-extended.

## Branch feasibility

`b.branchFeasibility("check", {arguments: [0]})`, `symbolic::branch_feasibility` and
`velk --opaque check --symbolic-options '{"arguments":[0]}' app.elf` explore reachable
contexts. A branch side is `unsat` only if no context admits it and exploration finished.
Limits, solver failures and unsupported operations make the result incomplete; sides
without a witness are then `unknown` with a reason. An unvisited conditional instruction
has both sides reported unreachable after complete exploration. Branches with witnesses on
both sides are omitted. Find, avoid and return conditions are rejected; add assumptions with
concrete argument values, bounded symbolic memory, or Rust state constraints.

## JavaScript state

```js
const b = velk.open("app.elf");
const s = b.symbolic("check", {arguments: [0]});
const x = s.readRegister(7); // rdi, the first x86-64 System V argument
s.constrain(x, "eq", s.constant(42));
s.evaluate(x); // ["0x2a"]
```

A `Symbolic` state reads and writes register and memory terms, adds comparisons, checks
satisfiability, enumerates unsigned values, computes unsigned minimum and maximum, clones
with `fork()`, and steps to a branch or address; at a branch, `step()` returns separately
constrained successors. Terms belong to their solver session, which forks share. Call
`dispose()` when finished. Rust exposes `velk::symbolic::{State, Term, Step, Options,
explore}`. MCP provides `velk_explore`, `velk_solve` and `velk_branch_feasibility` with
`path`, `start` and `options`.

## Inputs and initial state

`arguments` selects symbolic scalar argument indices and `argumentValues` sets the others;
i386 cdecl, System V x86-64 and AAPCS64 accept stack arguments. `argv` gives symbolic string
lengths including `argv[0]`; their bytes are nonzero and terminators concrete. `memory`
selects writable mapped byte ranges, whose addresses can be strings to keep all 64 bits.
`registers` and `registerValues` use physical register indices. `stdin` sets the number of
symbolic stdin bytes, and `files` is described [below](#file-inputs).

Registers, the thread-local mapping and the stack guard start as in
[emulation](EMULATION.md#initial-state), with the same `tlsBase` and `canary` options. Calls to
`__stack_chk_fail` or `__stack_chk_fail_local` stop with `stack check failed`, reported in
diagnostics.

## Search order and limits

`stepLimit` defaults to 100000 IR statements per path, `pathLimit` to 256 visited states,
and `addressLimit` to eight values per symbolic address. Models, loops and recursion all
charge the step budget. There is no wall-time budget, so an unresponsive solver can block.
Branches are searched depth first, taken side first. Address values are enumerated in
increasing unsigned order, each with its own successor, and a diagnostic reports when more
exist. Concrete inputs are successive unsigned minima under the full path constraints, so
they are consistent with each other.

## Supported code

Scalar arithmetic, memory, conditional branches, internal calls and tail calls to function
entries, and bounded jump-table indexes are supported; switches fork on each case and the
default. A constant-table load keeps one path when its address range spans at most 256 bytes
in one read-only section; other loads use bounded address enumeration. SIMD covers
interleaving, widening, lane sums, lane addition, logical lane right shifts, narrowing,
saturating packing and leading-zero counts; other SIMD operations stop with a diagnostic.

Linux ELF `read`, `write`, `exit` and `exit_group` system calls use symbolic stdin and
captured stdout; unknown numbers stop with a diagnostic.

## Library models

The C library models share emulation's import table. A linked-in function can also use a
model when [signature matching](LIBRARY_SIGNATURES.md) finds exactly one library name with
confirmed call destinations; ambiguous and unconfirmed matches run lifted code. Diagnostics
name the import symbol, or the address, name and signature set behind each static model.

- Input: `getchar`, `read`, `fgets`, `gets`, `getline`, `scanf`, `fscanf` and `sscanf`, with
  `%d`, `%u`, `%x`, `%s`, `%c`, decimal widths and assignment suppression. Scanning and
  `getline` read only stdin; `read` also accepts `stdinDescriptors`. `fgets` branches on
  symbolic newlines.
- Strings and memory: `strlen`, `strnlen`, `strcmp`, `strncmp`, `strcasecmp`,
  `strncasecmp`, `memcmp`, `memcpy`, `memmove`, `memset`, `strcpy`, `strncpy`, `strchr`,
  `strrchr`, `strstr`, `memchr`, `memrchr`, `strdup` and `strndup`. Comparisons return the
  byte difference.
- `malloc`, `calloc`, `realloc` and `free` with concrete sizes.
- `atoi`, `atol`, `strtol`, `strtoll`, `strtoul` and `strtoull` on bounded strings; `strto*`
  supports bases 0 to 36, end pointers and symbolic `ERANGE`.
- `puts` and `printf` with concrete or symbolic `%d`, `%u`, `%x`, `%s`, `%c` and `%%`; the
  output is in `inputs.stdout`.
- C++ streams, as in [emulation](EMULATION.md#input-and-output): word and line input keep
  symbolic bytes, decimal input uses bounded accumulation, and output goes to `inputs.stdout`.
- `rand`, `srand`, `time`, `signal` and `alarm` behave as in
  [emulation](EMULATION.md#time-randomness-and-anti-analysis), except that a seed that is not
  fixed gives symbolic random state, and no clock advances or signal arrives.
- `antiAnalysis` answers imported `getppid`, `IsDebuggerPresent`, `ptrace(PTRACE_TRACEME)`
  and `prctl(PR_SET_DUMPABLE)`, also through `syscall()`. The first traced request succeeds by
  default; later ones fail.
- `exit` flushes virtual files and stops. A call to an exit-handler registration function
  stops with a diagnostic. `_exit` is not modeled.

## File inputs

`files` takes emulation's virtual paths and byte arrays. Each byte becomes an independent
symbolic byte: the array fixes the length, not the values. For a function that checks five
bytes read from `input`:

```sh
velk --solve solve_file --returns eq:1 app.elf --symbolic-options '{"files":{"input":[0,0,0,0,0]}}' --json
```

JavaScript uses `b.solve("solve_file", {files: {input: [0,0,0,0,0]}, returns: {eq: 1}})`;
MCP uses `velk_solve` with the same `options`; `explore` and the state API accept `files`
too. Reopened files share their initial bytes, reads consume them in order, and writes
replace terms. Streams follow [emulation](EMULATION.md#file-streams), except that one
symbolic transfer is limited to 65536 bytes. `inputs.files` holds the concrete initial bytes,
ready to pass as emulation's `files` for replay; `inputs.fileOutputs` holds committed contents
under the same assignment.

## Limits

Symbolic byte inputs, files included, total at most 65536 bytes; code ranges are limited to
64 KiB. Model memory operations are limited to 65536 bytes, and string scans to a bound
between 4096 and 65536 bytes derived from the input sizes; exceeding it stops the path.
Variadic AArch64 I/O requires ELF. Unmodeled imports, unsupported formats, IR operations with
symbolic operands and no symbolic model, machine operations and flag-only branches are
reported as diagnostics. Possible division by zero stops the path. Stops at imported addresses
are rejected; use the call-site address.

## Crackme evaluation

The C programs in `tests/data/crackmes/` cover input handling, comparisons, transforms,
table lookups, a virtual machine, state transitions, checksums and internal calls. From the
repository root:

```sh
bash tests/scripts/make_crackme_fixtures.sh target/crackmes
uv run --no-project tests/scripts/crackmes.py --cases table sum --variants elf > target/crackmes.jsonl
```

Omit `--cases` and `--variants` to run everything. The builder makes x86-64 and AArch64 ELF
files at `-O0` and `-O2`, plus stack-protected examples. The evaluation records exploration
and return searches separately, with elapsed seconds, diagnostics, inputs and native replay.
Each search has a 60-second timeout. Replay must exit with status zero and print exactly
`success` and a newline; a rejected input is `wrong` and a missing replay binary `unverified`.
