# Symbolic execution

English | [日本語](SYMBOLIC.ja.md)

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
shows inputs as escaped strings and hexadecimal bytes and summarizes the path by length and
first and last address; `--json` keeps the complete lists. A failed search is bounded and
does not prove unreachability. Diagnostics name unsupported operations and incomplete
address enumeration. `velk --api-docs symbolic` documents every option and state method.

## Searching for a return value

`b.solve("check", {arguments: [0], returns: {eq: 1}})` searches for a satisfying outermost
return; the CLI form is `velk --solve check --returns eq:1 --stdin 8 app.elf`, and Rust has
`symbolic::solve`. Pass scalar inputs and other options with
`--symbolic-options '{"arguments":[0]}'`. Conditions are `eq`, `ne`, `lt` and `gt` against a
number or 64-bit string. `lt` and `gt` compare signed 64-bit values; equality compares all
return-register bits, and a negative 32-bit C return may be zero-extended there.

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

Registers start at zero except the stack and thread pointers, as in emulation. Each run gets
its own 4 KiB thread-local mapping, which the x86-64 FS base, i386 GS base and AArch64
`tpidr_el0` point to; `tlsBase` overrides its base, rejecting overlapping or overflowing
ranges. The stack guard `0x6a09e667bb67ae00` (low 32 bits on i386), overridden by `canary`,
sits at FS + `0x28`, GS + `0x14`, and TP + `0x28` for AArch64 sysreg builds using that
offset. AArch64 glibc uses the global guard, and defined `__stack_chk_guard` symbols are set
too. Other TLS bytes are zero except x86 self pointers; this is not a TLS loader. Explicit
register and memory inputs take precedence. Calls to `__stack_chk_fail` or
`__stack_chk_fail_local` stop with `stack check failed`, reported in diagnostics.

## Search order and limits

`stepLimit` defaults to 100000 IR statements per path, `pathLimit` to 256 visited states,
and `addressLimit` to eight values per symbolic address. Models, loops and recursion all
charge the step budget. There is no wall-time budget, so an unresponsive solver can block.
Branches are searched depth first, taken side first. Address values are enumerated in
increasing unsigned order, each with its own successor, and a diagnostic reports when more
exist. Concrete inputs are successive unsigned minima under the full path constraints, so
they are consistent with each other. Assertions are reset between queries, so other paths
do not restrict them. Unsigned bound queries use known widths of zero-extended values,
booleans and bounded digit accumulations; other arithmetic is searched over 64 bits.

## Supported code

Scalar arithmetic, memory, conditional branches, internal calls and tail calls to function
entries, and bounded jump-table indexes are supported; switches fork on each case and the
default. A constant-table load keeps one path when its unsigned address range spans at most
256 bytes in one read-only section, with little-endian packing and sign extension for one to
eight bytes; other loads use bounded address enumeration. SIMD covers low/high interleaving
and widening at 8/16/32 bits, lane sums, lane addition and logical lane right shifts at
8/16/32/64 bits, narrowing and saturating packing from 16/32/64-bit lanes, and leading-zero
counts at 8/16/32/64 bits; other SIMD operations stop with a diagnostic.

Linux ELF `read`, `write`, `exit` and `exit_group` system calls use symbolic stdin and
captured stdout; unknown numbers stop with a diagnostic. On i386, the models and argv use
4-byte cdecl stack arguments and pointers; the argv count is concrete and its pointer table
ends with null.

## Library models

The libc models share emulation's import table. A linked-in function can also use a model
when signature matching finds exactly one library name with confirmed call destinations;
ambiguous and unconfirmed matches run lifted code. Diagnostics name the import symbol, or
the address, name and signature set behind each static model.

- Input: `getchar`, `read`, `fgets`, `gets`, `getline`, `scanf`, `fscanf` and `sscanf`, with
  `%d`, `%u`, `%x`, `%s`, `%c`, decimal widths and assignment suppression. Scanning and
  `getline` read only stdin; `read` also accepts `stdinDescriptors`. `fgets` branches on
  symbolic newlines.
- Strings and memory: `strlen`, `strnlen`, `strcmp`, `strncmp`, `strcasecmp`,
  `strncasecmp`, `memcmp`, `memcpy`, `memmove`, `memset`, `strcpy`, `strncpy`, `strchr`,
  `strrchr`, `strstr`, `memchr`, `memrchr`, `strdup` and `strndup`, with ASCII case
  conversion. Comparisons return the byte difference.
- `malloc`, `calloc`, `realloc` and `free` with concrete sizes.
- `atoi`, `atol`, `strtol`, `strtoll`, `strtoul` and `strtoull` on bounded strings; `strto*`
  supports bases 0 to 36, end pointers and symbolic `ERANGE`.
- `puts` and `printf` with concrete or symbolic `%d`, `%u`, `%x`, `%s`, `%c` and `%%`; the
  output is in `inputs.stdout`.
- C++ streams, as in [emulation](EMULATION.md): word and line input keep symbolic bytes,
  decimal input uses bounded accumulation, output goes to `inputs.stdout`. Unsupported
  imports, input failure, overflow and formatting changes stop the path.
- `rand` and `srand` follow glibc's default sequence seeded with 1, per run. A concrete or
  uniquely constrained seed keeps concrete state; other seeds use bit-vector state copied on
  forks. `time` returns a fixed time (0, or the `time` option), also stored through a
  non-null argument. `signal` records Linux handlers and returns the previous one; `alarm`
  replaces a pending timer and returns its duration, but no clock advances or signal
  arrives. `setbuf` accepts only a null buffer.
- `antiAnalysis` answers imported `getppid`, `IsDebuggerPresent`, `ptrace(PTRACE_TRACEME)`
  and `prctl(PR_SET_DUMPABLE)`, also through `syscall()`, using `ptraceTracemeSucceeds`,
  `debuggerPresent`, `parentProcessId` and `dumpable`. The first traced request succeeds by
  default; later ones fail.
- `exit` flushes virtual files and stops. A call to an exit-handler registration function
  stops with a diagnostic. `_exit` is not modeled.

Allocation capacities and successful `puts` results are model choices.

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
symbolic transfer is limited to 65536 bytes. Read-only Linux ELF `open`, `read` and `close`
also use these files. `inputs.files` holds the concrete initial bytes, ready to pass as
emulation's `files` for replay; `inputs.fileOutputs` holds committed contents under the same
assignment.

## Limits

Symbolic byte inputs, files included, total at most 65536 bytes; code ranges are limited to
64 KiB. Model memory operations are limited to 65536 bytes, and string scans to a bound from
the input sizes between 4096 and 65536 bytes; exceeding it stops the path. Variadic AArch64
I/O requires ELF. Unmodeled imports, unsupported formats, IR operations with symbolic
operands and no symbolic model, machine operations and flag-only branches are reported as
diagnostics. Possible division by zero stops the path. Stops at imported addresses are
rejected; use the call-site address.

## Crackme evaluation

The 22 C programs in `tests/data/crackmes/` cover input handling, comparisons, transforms,
table lookups, a VM, state transitions, checksums and internal calls. From the repository
root:

```sh
bash tests/scripts/make_crackme_fixtures.sh target/crackmes
uv run --no-project tests/scripts/crackmes.py --cases table sum --variants elf > target/crackmes.jsonl
```

Omit `--cases` and `--variants` to run everything. The builder makes freestanding x86-64
and AArch64 ELF files at `-O0` and `-O2` without stack protection or sibling-call
optimization, plus dynamic and static libc executables on Linux when a compiler is
available, stack-protected byte-sum and table examples (an i386 byte-sum too, and AArch64
global and TP + `0x28` guards). Regression tests replay solved inputs on host executables
built with stack protection.

The evaluation records exploration and return searches separately, with elapsed seconds,
diagnostics, inputs and native replay. Each search has a 60-second external timeout,
separate from the deterministic limits. Replay must exit with status zero and print exactly
`success` and a newline; a rejected input is `wrong` and a missing replay binary
`unverified`. Other architectures replay under QEMU when available, otherwise on the same C
program built for the host. Freestanding input stubs are never used for native validation.
