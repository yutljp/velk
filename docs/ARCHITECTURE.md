# Architecture

This page describes how velk turns a binary into C, stage by stage, and which module is
responsible for each stage.

```
binary
  │  loader    parse the file format, map sections, apply relocations, find functions and names
  ▼
Image          sections, functions, symbols, imports, debug information
  │  lift      decode instructions into IR statements, split into basic blocks
  ▼
FunctionIr     basic blocks of statements and expressions
  │  analysis  arguments and return values, jump tables, calling conventions
  │  passes    simplification, copy propagation, dead code elimination, stack frame recovery
  │  ssa       SSA form, constant propagation, splitting variables
  │  typing    integer widths and signedness, structures, debug-information types
  ▼
optimized FunctionIr
  │  render    structuring (if / loops / switch), naming, types, C output
  ▼
C · disassembly · IR · function summary (JSON)
```

## Crates

The repository is a Cargo workspace. Each crate depends only on the crates listed before it.

| Crate | Modules | Contents |
| --- | --- | --- |
| `velk-base` | `addr`, `error`, `deadline`, `timing`, `parallel`, `target` | addresses, errors, time limits, instruction sets and file formats |
| `velk-types` | `types` | C types, calling conventions, ABI layouts |
| `velk-arch` | `arch` | register numbers and names of each instruction set |
| `velk-ir` | `ir` | the intermediate representation and its semantics |
| `velk-loader` | `loader`, `memory`, `tables` | file formats, debug information, the `Image` |
| `velk-program` | `program` | an `Image` together with the results cached while analysing it |
| `velk-prototypes` | `prototypes` | prototypes of library functions and system calls |
| `velk-analysis` | `lift`, `analysis`, `passes`, `ssa` | lifting, analyses and optimization passes |
| `velk-render` | `render` | structuring and C output |
| `velk-smt` | `smt` | translation of the IR to bit-vector formulas |
| `velk-eval` | `eval`, `emulation`, `symbolic`, `unpack` | interpretation, emulation and symbolic evaluation |
| `velk-sigs` | `sigs` | signatures of library functions |
| `velk` | `service`, `xrefs`, `script`, `mcp`, `serve`, the command line, … | the public library and the `velk` binary; re-exports the modules above |

## Loader ([crates/loader/src/loader/](../crates/loader/src/loader/))

The loader reads ELF (including ELF32), PE / COFF (including PE32) and Mach-O files and builds
an `Image`: the sections, the functions with their names and sizes, data symbols, and imports.

- Relocatable object files (`.o`, `.obj`) are laid out the way a linker would and their
  relocations are applied, so calls and data references point at real addresses.
- Functions are found from the symbol table and exports, debug information (DWARF, CodeView /
  PDB), the Go function table, unwind tables (which also give exact function sizes), and finally
  the calls and code patterns found while lifting.
- Language metadata gives better names: Rust and C++ symbol demangling, Go type descriptors,
  Objective-C class and method lists, and Windows exception (SEH) tables.
- Debug information also provides the names and types of parameters, local variables and
  structure fields.

## Lifting ([crates/analysis/src/lift/](../crates/analysis/src/lift/))

The lifters for x86-32, x86-64, AArch64, ARM32, 64-bit RISC-V and 32-bit MIPS translate each
instruction into IR statements. Supported instructions are translated exactly, including flags,
partial register writes, vector (SIMD) operations and atomic operations. Instructions that read
machine state C cannot express (for example `cpuid` or `rdtsc`) are printed as compiler
intrinsics such as `__rdtsc()`. An instruction velk cannot translate is printed as
`unsupported`. arm64e pointer-authentication instructions are lifted as if authentication
succeeds: signing and authentication keep the address.

A lifter translates one instruction at a time into the block being built, and keeps little state
from one instruction to the next. The block ([lift/machine.rs](../crates/analysis/src/lift/machine.rs))
holds the statements so far and the pending condition flags. The block builder
([lift/build.rs](../crates/analysis/src/lift/build.rs)) does the work that spans instructions: it
completes each call from its callee's summary ([lift/calls.rs](../crates/analysis/src/lift/calls.rs)),
follows constants in registers and frame slots ([lift/constants.rs](../crates/analysis/src/lift/constants.rs)),
carries flags between blocks ([lift/carry.rs](../crates/analysis/src/lift/carry.rs)), and records
each statement's instruction address. Differences between instruction sets in that work, such as
which registers a function saves, are given as data. What loading a file needs from an
instruction set, such as where functions start in code without symbols, is in
[lift/scan.rs](../crates/analysis/src/lift/scan.rs).

### Instruction set notes

- **x86-32** handles ELF and PE, four-byte stack slots, and cdecl, stdcall, fastcall and thiscall
  integer arguments; calls with unknown argument counts are rejected.
- **ARM32** handles A32 and T32, conditional execution, and AAPCS register and stack arguments.
  Function address bits, `bx` / `blx`, and `$a` / `$t` / `$d` mapping symbols select code modes
  and data. Floating-point, SIMD and system instructions, and declared 64-bit or aggregate
  arguments and results, are unsupported.
- **RISC-V** handles RV64GC (the base integer instructions with the M, A, F, D and C extensions)
  in ELF executables, shared objects, relocatable objects and raw code. Calls follow the LP64D
  convention: integers in `a0` to `a7`, floats in `fa0` to `fa7`, further arguments on the stack.
  `auipc` and `jalr` pairs resolve to the address they name, linkage stubs carry the names of
  their imports, and `gp` reads as the address of `__global_pointer$`. Accesses to control and
  status registers, and float arithmetic with a rounding mode other than to nearest, are printed
  as inline assembly. Other extensions (bit manipulation, vectors) do not decode. Division by
  zero is left undefined as in C. Go's own calling convention, aggregates passed by value and the
  register saves of variadic functions are not modeled, and no library signatures are bundled.
- **MIPS** handles MIPS32 release 2 integer and floating-point instructions in little- and
  big-endian ELF executables, shared objects, relocatable objects and raw code. A branch and its
  delay slot are lifted together, the slot first. The two halves of an unaligned word access
  become one load or store. Calls follow the o32 convention: four integer arguments in `a0` to
  `a3`, the rest on the stack past the sixteen bytes kept for those four, and 64-bit values in two
  registers or stack words. Float arguments go in `f12` and `f14` while every argument before them
  is a float, otherwise in general registers or on the stack, where a float is printed as its
  bits; the result is in `f0`. In position-independent code, calls and jump tables through the
  global offset table are resolved to the functions or imports its entries name; for an object
  file, the loader builds that table from the relocations and lays the object out from 0x10000.
  The float control register is taken to hold its default, rounding to nearest, and reads or
  writes of it are printed as inline assembly. Other coprocessors' instructions are printed as
  `unsupported`, conditional traps are left out, and additions that trap on overflow are treated
  as wrapping. The solver's memory model is little-endian only.

In images without symbols, RISC-V and MIPS functions start at call targets and after returns,
jumps and traps.

The instruction semantics are checked against the real processor
([crates/analysis/src/lift/hardware/](../crates/analysis/src/lift/hardware/)): the same
instruction runs on the processor and through the IR interpreter with many inputs, and the
results must match. ARM32, x86-32, RISC-V and MIPS results are compared with Linux execution in
containers; see [TESTING.md](TESTING.md).

## Intermediate representation ([crates/ir/src/ir/](../crates/ir/src/ir/))

A function is a list of basic blocks. A block holds statements (assignments, loads, stores,
calls, branches, returns) over expressions (registers, constants, arithmetic, comparisons, loads,
conversions). Calls record the calling convention and, when known, the callee's declared
parameters.

[crates/eval/src/eval.rs](../crates/eval/src/eval.rs) interprets the IR. Tests use it to check
that every transformation keeps the behaviour of the function, and that the printed C computes
the same results.

## Analysis ([crates/analysis/src/analysis/](../crates/analysis/src/analysis/))

- **Function summaries**: which registers and stack slots a function reads as arguments, what it
  returns, and whether it returns at all. Summaries are computed over the call graph so that
  callers see accurate callees.
- **Jump tables**: indirect jumps through a table become `switch` statements.
- **Indirect calls**: recovered C++ vtable information narrows the targets of virtual calls.
- **Typing**: integer widths and signedness, pointers, recovered structures and the types from
  debug information.

The C API type library loads compiler-checked declarations and layouts from the system headers of
each platform on demand: Mach-O, PE/COFF (with DLL-qualified imports) and ELF each have their own
target layouts.

## Optimization passes ([crates/analysis/src/passes/](../crates/analysis/src/passes/), [crates/analysis/src/ssa/](../crates/analysis/src/ssa/))

The passes simplify the IR without changing what it computes:

- constant folding and algebraic simplification, common subexpression elimination, copy
  propagation and dead code elimination;
- recovering divisions and remainders that compilers turned into multiplications by a constant
  (only when the replacement is exact for every input);
- removing the stack frame setup, and turning stack slots whose address never escapes into
  ordinary variables;
- SSA construction for constant propagation and for splitting a register into separate variables.

Memory accesses are only reordered or removed when the analysis proves no other access can
observe the difference; atomic operations keep their ordering.

## Rendering C ([crates/render/src/render/](../crates/render/src/render/))

- **Structuring**: the control-flow graph becomes `if`, `while`, `do`/`while`, `for` and `switch`
  statements, with `break`, `continue` and early `return`. `goto` is used only where the graph
  cannot be structured.
- **Variables**: each value gets a name and the C type its uses need. Names come from debug
  information when present, otherwise from the role of the value (`i` for a loop counter,
  `result` for the returned value) or `vN`.
- **Copies**: a variable that only copies another is replaced by its source when that is safe and
  casts, lines and gotos do not increase.
- **Memory**: stack objects are declared as structures, unions or arrays; pointers get element
  types so accesses print as `p->field` or `p[i]`. Array bounds are only assumed when they are
  proven.
- **Calls**: callee prototypes come from debug information or a built-in table of common library
  functions; variadic functions use `va_start` / `va_arg`.
- **Output**: helper definitions and declarations the code needs are printed once, at the top of
  the file, so the output compiles on its own.

## Executing lifted code ([crates/eval/src/eval/](../crates/eval/src/eval/))

- [crates/eval/src/eval/emulation.rs](../crates/eval/src/eval/emulation.rs) executes lifted code.
  Memory comes from the loaded sections plus zero-filled areas
  ([crates/eval/src/emulation/memory.rs](../crates/eval/src/emulation/memory.rs)). Imported C
  library calls are selected by symbol name in
  [hooks.rs](../crates/eval/src/eval/emulation/hooks.rs). Standard streams and Linux system calls
  are in [stdio.rs](../crates/eval/src/eval/stdio.rs) and
  [syscalls.rs](../crates/eval/src/eval/syscalls.rs), C++ streams and strings in
  [cxx.rs](../crates/eval/src/eval/cxx.rs), and the Windows process in
  [emulation/windows/](../crates/eval/src/eval/emulation/windows/).
- [crates/eval/src/eval/symbolic.rs](../crates/eval/src/eval/symbolic.rs) evaluates the IR
  symbolically with the bit-vector translation in [crates/smt/src/smt.rs](../crates/smt/src/smt.rs),
  which the equivalence checks also use, and an external solver process.
- [crates/eval/src/emulation.rs](../crates/eval/src/emulation.rs) and
  [crates/eval/src/symbolic.rs](../crates/eval/src/symbolic.rs) are the public interfaces to these
  two engines; their limits are listed in [EMULATION.md](EMULATION.md) and [SYMBOLIC.md](SYMBOLIC.md).

These features use emulation:

- [crates/eval/src/unpack.rs](../crates/eval/src/unpack.rs) runs a packed program from its entry
  point until it reaches bytes written during the run, then analyzes the resulting image.
- [src/string_decoding.rs](../src/string_decoding.rs) runs decoder calls with known buffers,
  lengths and keys and records the resulting strings.
- [src/api_hashes.rs](../src/api_hashes.rs) runs the hash routines used in export-name lookups
  and compares the results with export names.
- [src/iocs.rs](../src/iocs.rs) extracts URLs, addresses, paths and similar values from static and
  recovered strings.

## Outer layers

- [src/service.rs](../src/service.rs) opens binaries and caches the analysis of each function. The
  CLI, the scripting API and the MCP server all go through it.
- [src/main.rs](../src/main.rs) is the command line; [src/script/](../src/script/) runs JavaScript
  against the scripting API; [src/mcp.rs](../src/mcp.rs) is the MCP server that exposes that API to
  agents; [src/serve.rs](../src/serve.rs) serves the same API as newline-delimited JSON.
- [src/xrefs.rs](../src/xrefs.rs) indexes cross references and the call graph, and provides string
  and constant queries and function summaries.
- [crates/loader/src/memory.rs](../crates/loader/src/memory.rs) searches bytes and reads typed
  values from sections; [crates/loader/src/tables.rs](../crates/loader/src/tables.rs) recognizes
  standard constant tables.
- [crates/sigs/src/sigs/bytes.rs](../crates/sigs/src/sigs/bytes.rs) matches byte signatures to
  identify stripped library functions.
- [src/compare.rs](../src/compare.rs) matches functions between program versions;
  [src/similar.rs](../src/similar.rs) ranks similar functions.
- [src/project/](../src/project/) keeps names, types and comments bound to a binary as JSON and
  applies them to analysis and output.

## How correctness is checked

See [TESTING.md](TESTING.md). In short: instruction semantics are compared with the processor,
every pass is checked with the IR interpreter, and the printed C is compiled and run against the
IR. Every function of every test binary must compile.
