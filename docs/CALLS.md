# Function signatures

English | [日本語](CALLS.ja.md)

velk recovers each function's C signature and its calls. Read them with
`velk --summary BIN FUNCTION`, with `f.signature()` and `f.summary()` in JavaScript, or by
passing the same script to `velk_run_script` in MCP:

```js
const f = velk.open("tests/fixtures/metrics/calls.x86_64.O0.debug.elf").getFunction("sum_varargs");
({signature: f.signature(), summary: f.summary()});
```

## Signature fields

| Field | Meaning |
| --- | --- |
| `return` | Recovered C return type. |
| `params` | Named parameters in order, including stack parameters, each with `name` and `type`. |
| `parameterCount` | Number of entries in `params`. |
| `callingConvention` | Convention the analysis uses, such as `SysV`, `Win64`, `Aapcs64`, `Aapcs32` or `Cdecl`. |
| `variadic` | Whether the declaration takes further arguments. |

## Call fields

The summary's `calls` array lists calls remaining after analysis.

| Field | Meaning |
| --- | --- |
| `block`, `statement` | Block address and the call's index in it (not an instruction address). |
| `target` | Callee address, or null. |
| `indirect` | Whether the call goes through an unresolved pointer. |
| `callingConvention` | Convention of the call. |
| `argumentCount` | Number of arguments, or null when unknown. |
| `candidates` | Functions the call may reach. An empty list does not prove there is none. |
| `signature` | The callee's declaration or recovered signature, or null. |

## Where types come from

Calls to C library and system functions use declarations and type layouts from headers: the
macOS SDK for Mach-O, mingw-w64 and the C runtime for PE/COFF, and glibc for ELF. Other
functions take types from debug information, or else from the machine code. Variadic
declarations come from debug information or recognized register saves; they do not
determine the arguments of every call to an arbitrary variadic function.

## Parameter recovery

On x86 and ARM32, parameters of calls to internal functions are recovered from the
registers the callee may change. A register the callee preserves can still hold an argument
read after the call. Constant boolean assignments can tell paths apart at a join when a
later condition guards a register read; this analysis has a state budget, and on exhaustion
velk keeps the conservative estimate.

For AArch64 and Go, every call counts as writing all registers the convention lets it
change, so save and restore code does not add parameters. Go lists, for tracebacks, the
registers that pass each function's arguments; where that list is complete, a later
register is neither a parameter nor a call argument. A direct call to a Go function with
floating-point register arguments passes them last, and a value the caller computed as a
number is passed as that number.

## Several return values

A Go function that returns several values in registers is printed as returning
`struct velk_resultsN`, with one `int64_t` member per value (`r0`, `r1`, ...). A direct
call reads the members it uses, and a function that returns its callee's results returns
the call. The summary's `return` is the type of the first value. The number of values is:

- for a method whose results all fit integer registers, the count from its type's method
  table (a string counts two, a slice three, a structure its fields);
- otherwise, up to the furthest result register that some path after a direct call reads
  before anything writes it. A register counts only if the function writes it on every
  path to a return or takes it as an argument. A caller that returns with it unread passes
  on its own count, through at most two callers;
- one, for any other function without a direct caller;
- for a call through a pointer, the number of values read after it, each past the first
  only if the one before is read too.

Arguments of a later call count as reads only where Go lists that callee's arguments. A
register read past the count is assigned after the call with the comment
`/* also returned by the call */`. Functions of Go's assembly convention return on the
stack and keep `/* also returns ... */`.

Under System V and AArch64, a two-word value such as a Rust slice comes back in two
registers; a function without a declared return type is then printed as returning
`struct velk_results2`. The second register counts when a direct caller reads it after the
call before anything writes it; a caller that returns with it unread passes on its own
count only if the function sets it on every path to a return. A return type from debug
information or a library prototype is kept. Debug information with line numbers only holds
no types, so it does not make a function return nothing.

## Calls through pointers

velk follows function addresses stored in memory and constant data words of the target's
pointer width. A resolved call gets a `target` and is not `indirect`. Overlapping writes
discard stored values, and unknown pointers or disagreeing paths can prevent resolution.

## Limits

Without a usable declaration, counts and types are estimates, and unused source parameters
may not be recoverable. Convention names describe the analysis's model, not a guarantee
that every function follows the platform's default ABI.
