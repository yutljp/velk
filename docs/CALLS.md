# Function signatures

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

Calls to C library and system functions use declarations and type layouts from each platform's
system headers. Other functions take types from debug information, or else from the machine
code. Variadic declarations come from debug information or recognized register saves; they do
not determine the arguments of every call to an arbitrary variadic function.

## Parameter recovery

On x86 and ARM32, parameters of calls to internal functions are recovered from the registers
the callee may change; a register the callee preserves can still hold an argument read after
the call. When the analysis that tells paths apart at a join runs out of its state budget, velk
keeps the conservative estimate.

For AArch64 and Go, every call counts as writing all registers the convention lets it change,
so save and restore code does not add parameters. Go lists, for tracebacks, the registers that
pass each function's arguments; where that list is complete, a later register is neither a
parameter nor a call argument.

## Several return values

A Go function that returns several values in registers is printed as returning
`struct velk_resultsN`, with one `int64_t` member per value (`r0`, `r1`, ...). A direct call
reads the members it uses, and a function that returns its callee's results returns the call.
The summary's `return` is the type of the first value. The number of values is:

- for a method whose results all fit integer registers, the count from its type's method table
  (a string counts two, a slice three, a structure its fields);
- otherwise, up to the furthest result register that some direct caller reads after the call
  before writing it, counting only registers the function writes on every path to a return or
  takes as an argument;
- one, for any other function without a direct caller;
- for a call through a pointer, the number of values read after it.

A register read past the count is assigned after the call with the comment
`/* also returned by the call */`. Functions of Go's assembly convention return on the stack
and keep `/* also returns ... */`.

Under System V and AArch64, a two-word value such as a Rust slice comes back in two registers;
a function without a declared return type is then printed as returning `struct velk_results2`
when a direct caller reads the second register after the call. A return type from debug
information or a library prototype is kept.

## Calls through pointers

velk follows function addresses stored in memory and constant data words of the target's
pointer width. A resolved call gets a `target` and is not `indirect`. Overlapping writes
discard stored values, and unknown pointers or disagreeing paths can prevent resolution.

## Limits

Without a usable declaration, counts and types are estimates, and unused source parameters
may not be recoverable. Convention names describe the analysis's model, not a guarantee
that every function follows the platform's default ABI.
