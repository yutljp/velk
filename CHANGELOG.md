# Changelog

This changelog follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- The whole-function check drops most failing invariant candidates using states found with guessed
  inputs, before asking the solver about the candidates together. On a sample of 113 rewrites of one
  test program, the check proved 84 instead of 80, and took 15% less time on the 80 proved before.
- The whole-function check asks the Bitwuzla SMT solver first when it is installed, and asks about
  the rest of a group of invariant candidates again as soon as a model drops some of them. On the
  same sample, the check proved 91, 79 of the 80 proved before among them, and took 36% less time
  on those 80 than before either change.
- The whole-function check asks the Horn engine only with a private frame's bytes kept across
  calls, where it has that model too, and no longer first without them. On 113 rewrites of an
  AArch64 test program, it proved 97 instead of 92, all 92 among them, in 17% less time on those.
- The whole-function check first asks a query with floating-point computations, products of two
  variables or division by a variable as one with each such computation an unknown function of its
  bit-vector operands. A model of that query whose values do not satisfy the query itself only
  guesses which invariant candidates to drop, and a check that guessed is made again without
  guesses before it reports a counterexample. On 113 rewrites of an AArch64 test program it proves
  99 where the check without products and divisions abstracted proves 94, in 16% less time.

### Fixed

- The pass validation treated a division by zero as undefined on every architecture, so on AArch64,
  ARM, RISC-V and MIPS it said nothing of what a function does after one. It now gives such a
  division the value the architecture computes, or any value on MIPS.
- The pass validation checks big-endian MIPS functions, which it skipped before.

## [0.3.0] - 2026-12-04

### Added

- 64-bit RISC-V (RV64GC) in little-endian ELF executables, shared objects, relocatable objects and
  raw code (`--raw-arch riscv64`): decompilation, disassembly with comments, cross-references,
  constant search and function emulation. Functions are found in images without symbols, and
  linkage stubs carry the names of the functions they import. `docs/ARCHITECTURE.md` lists what is
  not lifted yet.
- 32-bit MIPS (MIPS32 release 2), little-endian and big-endian, in ELF executables and shared objects and in raw
  code (`--raw-arch mips32`): delay slots, the o32 convention with 64-bit values in two words,
  calls and jump tables through the global offset table, import names, function discovery and
  constant search, and the float instructions with the o32 rules for float arguments.
  Object files are read too: the loader builds the global offset table their code refers to.
- Atomic minimum and maximum operations, printed with `__atomic_fetch_min` and `__atomic_fetch_max`.

### Changed

- The project, its crates and the command are now named vlk. Environment variables start with
  `VLK_`, the script object is `vlk`, MCP tools start with `vlk_`, and saved analysis files end
  in `.vlk-cache`.

### Fixed

- A jump table whose bounds check holds its limit in a register, or compares from the other side
  (`limit < x`), is sized by that check instead of by scanning its entries.
- A jump table index that is zero-extended and scaled by a shift up and a shorter shift down
  counts entries; it had been read as a byte offset, which gave wrong cases.
- A call to a function of the image that returns a float takes its value from the call; it had
  been printed as the value the float register held before the call.
- The float arguments of such a call are printed as floats, in the order the callee declares its
  parameters; they had been printed from their bits, integers first.
- Without debug information, a function that pushes and pops the integer return register to
  align the stack is still seen to return the float it computes.
- A system call whose number is known reads the arguments that call takes, so a function that
  only makes one takes those arguments and its callers pass them; it had been taken to have no
  parameters. A function that sets no number passes on every argument register.
- A function that passes argument registers it was given on to a call whose arguments are not
  known, as one through a pointer, takes them as parameters; they had been printed as unset
  variables.
- A call to a function whose parameters no declaration fixes no longer prints the last argument
  registers the caller left unset; they had been printed as undefined arguments.
- A call through a register that is found to go to one function ends the code there when that
  function does not return, as a direct call to it does.
- MIPS: a call through t9 whose address is set in two instructions with a branch target between
  them names its callee, and ends the code there when the callee does not return.
- MIPS: a branch to the second of two adjacent instructions that make one unaligned load or store
  has a place to go to; the two had been read as one, and the branch was left without a target.
- MIPS: an argument or temporary register the code reads after a call, before writing it, is
  taken to be one the call leaves alone, as the compiler found of the callee. Such a read had
  been printed as an undefined value.
- A futex system call takes the arguments its operation takes, three to wake and four to wait,
  where the operation is a constant the code sets. A wake had passed on whatever the fourth
  argument register held, and the function making it gained a parameter that every caller then
  had to fill.
- MIPS: a read or write of the float control register is printed as inline assembly, and a
  conversion to a word after a write whose rounding bits are known rounds as they say. Code
  compiled for processors without a truncating conversion sets the register around every
  conversion; all of it had been printed as `unsupported`, and a function containing it was
  taken to read every argument register.
- MIPS: a jump to a function that takes a format passes the arguments the format asks for, as a
  call does. It had passed every argument register, so the function making it gained
  parameters its callers do not set.
- MIPS: system calls are named by their O32 numbers and take the arguments their kind takes; one
  whose count is not known takes all four registers. A function that only makes a system call
  had been printed without parameters, and its callers passed it nothing.
- MIPS: an argument register the callee does not read keeps its place in the call, as zero; the
  call had left it out, so that later arguments stood where the declaration has others.
- AArch64: in an object file, a call whose target the linker fills in no longer starts a block of
  its own; the registers set before it were not taken for its arguments.
- In an object file, a direct call to a function another module defines is named by the symbol of
  its relocation on x86-64, x86, 32-bit ARM, AArch64 and RISC-V; it had been printed as a call
  to the address the unrelocated instruction holds.
- MIPS: in an object file whose code is not position-independent, a call to a function another
  module defines is named; it had been printed as a call to address zero.
- MIPS: the arguments a format asks for count a `long` as one word; a call with `%lu` had lost
  its argument. The count is also made where the format's address is set in two instructions
  with a branch target between them.
- MIPS: a call to a function of the program that takes further arguments passes what its format
  asks for, where the code sets the format just before the call: no unset registers after a
  format without conversions, the arguments on the stack past the fourth word, and no word for
  the gap before a 64-bit value. A function that only passes a message on no longer gains
  parameters from it.
- A 64-bit float register that code for a 32-bit machine saves and restores as two words is seen
  as kept by the function. MIPS code does so for f20 to f30, and every call to such a function
  had left the caller's doubles in those registers undefined.
- MIPS: a function that writes v0 after setting its float result is still seen to return the
  float when a caller reads the float return register after the call.
- MIPS: a table address kept in a frame slot is also read where the store is in a case of an
  earlier switch of the same function, once that switch's own cases are known.
- MIPS: a switch has as many cases as its bounds check allows. The check was not read, and the
  table was taken to run on while its entries named code of the function: where another table
  follows it, that table's entries were printed as further cases.
- MIPS: a switch is recovered where the table's address plus the index is computed some blocks
  before the jump, as before a loop that jumps through the same entry each time round.
- MIPS: a switch whose table address the code keeps in a slot of its frame, stored once and
  loaded before each jump, is recovered. So is one in a function that closes its frame just
  before a block that only returns.
- MIPS: a jump through t9 to an address the code sets is a call that does not return here; it
  had been left as a jump with no target when no function was known at the address.
- MIPS: in code without symbols, code past a return that only later code of its own jumps back
  to is a function, and so is code that opens a frame and then sets gp where the function before
  jumps to it.
- MIPS: in code without symbols, a function that sets gp from a constant is found where it
  follows a call that does not return, or a jump to it from the function before.
- MIPS: in code without symbols, a loop entered by a jump to its test is no longer split off as a
  function of its own at the loop's first instruction.
- MIPS: a local of unoptimized code that is given a constant once and whose address is then
  passed on is read from the frame; it had been printed as that constant after the call that
  may have written it.
- A function that takes a block of a size computed as it runs from its stack is still seen to
  restore the registers it saves; every call it made after that had hidden the saves, and its
  callers lost the registers it preserves.

## [0.2.1] - 2026-11-18

### Changed

- Expressions that follow several pointers print far faster: what a load or a sum prints is kept
  while a function body is rendered instead of being printed again at every level.

### Fixed

- A Go binary opened from a saved analysis prints the same as without one. The argument sizes
  read from Go's function table were not saved, so calls and parameters lost their cap when the
  analysis had been saved before the functions were analysed, as after listing them.
- `tests/scripts/throughput.py` reads its summary again.

## [0.2.0] - 2026-11-18

### Added

#### Execution

- Function execution through the IR interpreter (`--emulate`, `b.emulate`, `vlk_emulate`),
  with arguments, memory, standard input, `argv`, captured output and step, time and memory limits.
- Emulation models for C library calls, C file streams, file descriptors, sockets, callbacks,
  `rand`, `time` and `alarm`, C++ standard streams and strings for both libstdc++ ABIs,
  thread-local storage, stack canaries and raw Linux system calls.
- Debugger and environment checks in emulation and symbolic execution are answered as for a
  process that is not being debugged, and each answer is listed in the report.
- Windows PE emulation with a minimal process environment: strings, files, the registry,
  C runtime shutdown, SEH and threads.
- Symbolic execution with a reach search and a state API (`--explore`, `b.explore`, `b.symbolic`,
  `vlk_explore`), return conditions (`--solve`, `b.solve`) and branch feasibility (`--opaque`,
  `b.branchFeasibility`), using an external Z3 or Bitwuzla process.

#### Input

- Raw byte images with an explicit instruction set, load address and entries (`--raw-arch`,
  `--load-address`).
- A built-in UPX decoder for ELF and PE, with `upx -d` as a fallback for unsupported
  variants, and `--save-unpacked`.
- Unpacking of self-modifying Linux ELF programs by emulation (`--unpack`, `--unpack-at`).
- Discovery of startup entries and stripped `main`, and ELF segment mapping.

#### Recovery

- Decoded strings from decoder calls with known inputs and from strings built on the stack,
  including AArch64 vector loads; `decodedStrings` in `--strings`; `--no-string-decoding`.
- API-name candidates for export-name hash routines, including seeded, UTF-16, inlined,
  PEB-walking and dynamic-table forms (`apiHashes` in function summaries).
- Indicator extraction from static and recovered strings (`--iocs`, `binary.iocs()`).
- Library function names in stripped binaries from embedded signatures, applied by default,
  and Go runtime signatures with exact arity and returns.
- Structure layouts in stripped code, shared through field loads, stores and copies.
- COM interface types and IID and CLSID names.
- Mach-O chained fixups and 32-bit C++ classes.
- Call-site declarations matched against standard headers.

#### Output and simplification

- Proven opaque predicates are folded and flattened control flow is rebuilt.
- Mixed boolean-arithmetic expressions are simplified.
- Inlined memory fills, copies and string functions are printed as standard calls.
- Instruction addresses in decompiled output (`--addresses`, and a line-to-address map with `--json`).
- Disassembly comments for strings, names and data.
- Function similarity search across binaries (`--similar`, `f.similar`).

#### Interfaces

- Saved analysis next to the input (`<binary>.vlk-cache`, `--cache`, `VLK_CACHE`).
- `vlk --serve` for newline-delimited JSON requests, keeping one script context per process.
- `vlk --api-docs` prints the embedded API topics.

#### Verification

- An optional check of every rewrite the passes apply to the fixtures, with Z3
  (`cargo test --release --features validate --test validate`).

### Changed

- Test and fixture scripts moved from `tests/` and `tools/` to `tests/scripts/`.
- Whole-binary work uses all cores and maps input files.
- Decompiling a single function skips analyses and library signatures it cannot use.

### Fixed

- A stored value is no longer forwarded past a call that may change it.
- Go on AArch64: assembly functions take the stack convention and Go functions their own
  register convention, the goroutine and frame pointer registers are kept across calls of
  assembly functions, and argument counts are capped by the function table's argument bytes.
- Realigned stacks are settled from what the entry stack pointer is known to be.
- i386 jump tables of 4-byte addresses are recovered, and cases behind at-or-above bounds
  checks are counted.
- Stores to stack memory the caller owns are kept.
- Omitted call arguments are recovered, parameters are no longer invented or dropped, and
  indirect call targets are typed.
- 64-bit stack parameters and results on 32-bit targets are joined from caller evidence.
- Go function tables whose offsets wrap or leave the image, and cyclic Mach-O export tries,
  are rejected instead of stopping the load.
- C++ programs built for macOS: strings, streams and locale calls are modelled, and the
  `LC_MAIN` entry is named `main`.
- API hash and string recovery are bounded by work instead of wall time, so results do not
  depend on machine load.

## [0.1.0] - 2026-10-26

### Added

#### Input formats

- ELF, PE/COFF and Mach-O binary loading, including ELF32 and PE32.
- Relocatable object files (`.o`, `.obj`) with section layout and relocation handling.
- Universal Mach-O slice selection for the host or an explicit `--arch` value.
- Function discovery from symbols, exports, debug information, Go function tables,
  unwind tables and code analysis.

#### Architectures

- x86-64 and AArch64 instruction lifting, including supported SIMD and atomic operations.
- x86-32 ELF and PE lifting with cdecl, stdcall, fastcall and thiscall integer arguments.
- ARM32 A32/T32 lifting for little-endian ELF32, with conditional execution and AAPCS
  register and stack arguments; floating-point, SIMD, system instructions and declared
  64-bit or aggregate arguments and results remain unsupported.
- arm64e pointer-authentication instruction lifting under the assumption that
  authentication succeeds.

#### Analysis and output

- Function argument, return-value and non-returning-call analysis over the call graph.
- Cross references, call graphs, string and constant searches, and function summaries.
- Jump-table recovery and structured C output with conditionals, loops and switches.
- C++ class recovery from RTTI (Itanium and MSVC, 64-bit): class names, bases at their offsets,
  virtual tables and adjustment thunks, used in virtual calls (`--classes`); try regions and catch
  types printed as comments.
- Byte-pattern, text and integer search, typed memory reads, and detection of well-known constant
  tables (AES, hash initial values, CRC, base64 and others) that names the matching globals.
- Comparison of two binaries (`--compare`): function matching by name, shape, call-graph
  neighbours and referenced data, a diff of the printed C, and copying annotations to the newer
  binary (`--carry-annotations`).
- Constant folding, copy propagation, common subexpression elimination and dead code elimination.
- Stack-frame recovery and promotion of non-escaping stack slots to local variables.
- Integer width, signedness, pointer and structure recovery, with stack arrays and unions.
- Variable naming from debug information and value roles, and separate variables for
  unrelated register values.
- C helper definitions and declarations emitted once per output file, with `unsupported`
  markers for instructions that cannot be translated.

#### Type information and signatures

- DWARF and CodeView/PDB names and types for functions, parameters, locals and structure fields.
- Rust and C++ symbol demangling, Go type descriptors and Objective-C class and method metadata.
- Compiler-checked C API type libraries for macOS SDKs, Windows APIs and the C runtime,
  and Linux glibc, with target-specific layouts.
- Callee prototypes from debug information and known library functions, with recovered
  variadic argument access rendered as `va_start` and `va_arg`.
- Byte signatures for identifying stripped library functions.

#### Interfaces

- CLI function listing and single-function or whole-binary C output through
  `--functions` and `--decompile`.
- CLI disassembly, IR, cross-reference, string and summary output through `--disasm`,
  `--ir`, `--xrefs`, `--strings` and `--summary`.
- JavaScript analysis API available from scripts through `--run`.
- Stdio MCP server through `--mcp`, with `vlk_read_api` documentation and
  `vlk_run_script` for JavaScript queries.
- Size-limited MCP replies and script execution timeouts.

#### Project files

- Binary-bound JSON project files for persistent names, types and comments, with
  type annotations requiring a 64-bit target layout.
- Project selection and annotation editing through `--project`, `--annotate` and
  the JavaScript API.
- Project import and export, with saved annotations applied to analysis and C output.

#### Verification

- SMT-solver checks of expression rewrite rules against the real rewrites, run in the test suite
  when the solver is installed.
- Instruction tests comparing CPU execution with the IR interpreter, with Docker-based
  ARM32 and x86-32 integer checks when the required platforms are available.
- Before-and-after optimization checks using the IR interpreter.
- Printed C compilation and execution checks for return values and memory effects.
- Golden output and readability metrics, plus an optional exhaustive fixture compilation check.
- CLI and MCP smoke tests, function-level regression checks and checked-in binary fixtures
  with regeneration scripts.
