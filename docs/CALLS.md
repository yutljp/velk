# Function signatures

English | [日本語](CALLS.ja.md)

Calls to C library and system functions use declarations and type layouts taken from
headers: the macOS SDK for Mach-O, mingw-w64 and the C runtime for PE/COFF, and glibc
for ELF. Other functions take their types from debug information where it has them,
and otherwise from the machine code.

`velk --summary BIN FUNCTION` returns a JSON object. Its `signature` contains:

| Field | Meaning |
| --- | --- |
| `return` | Recovered C return type. |
| `params` | Named parameters in order, including stack parameters, with `name` and `type`. |
| `parameterCount` | Number of named parameters in `params`. |
| `callingConvention` | Convention used by the analysis, such as `SysV`, `Win64`, `Aapcs64`, `Aapcs32` or `Cdecl`. |
| `variadic` | Whether the recovered declaration takes further arguments. |

JavaScript `f.signature()` returns these fields too. JavaScript and MCP can read
the summary with this script (pass it to `velk_run_script` for MCP):

```js
const f = velk.open("tests/fixtures/metrics/calls.x86_64.O0.debug.elf").getFunction("sum_varargs");
({signature: f.signature(), summary: f.summary()});
```

The summary's `calls` array describes calls remaining after analysis. Each entry
has `block` (a block address), `statement` (an index within that block), `target`
(an address or null), `indirect`, `callingConvention`, `argumentCount` (a number
or null), `candidates` (possible function addresses), and `signature` (a usable
callee declaration or recovered signature with the fields above, or null). Statement indices are
not instruction addresses. A resolved pointer call has a target and is no longer
indirect. An empty candidate list does not prove that no target exists.

On x86 and ARM32, parameter recovery for internal calls uses the registers the callee may change.
A register preserved by the callee can hold an argument read after the call.
Constant boolean assignments can distinguish paths through a join when a later
condition guards a register read. This analysis has a state budget; on exhaustion
it retains the conservative parameter estimate.
For AArch64 and Go, parameter recovery treats calls as writes to every register
the convention allows them to change; save/restore reads can otherwise introduce
extra parameters. Go lists, for printing a traceback, each register that passes an
argument of a function; where the list is whole, a register past it is no parameter of
the function and no argument of a call to it. A direct call to a Go function that takes
arguments in floating-point registers passes them last, and a value the caller computed
as a number is passed as that number.

A Go function that returns several values in registers is printed as returning
`struct velk_resultsN`, with one `int64_t` member, `r0` onwards, for each value. A direct
call reads the members it uses, and a function that returns what its callee returned
returns the call. The number of values is the furthest result register some path
from a direct call reads before anything writes it. A caller that returns with such
a register unread passes on its own number, through at most two callers. A register
counts only if the function writes it on every path to a return or takes it as an
argument. A method takes its number from the
method table of its type instead, where every result fits the integer registers: a
string counts two, a slice three, a structure its fields. Another function with no
direct caller is printed with one result. A call through a pointer has no callee
to count for, and returns as many values as are read after it, each value past the first
only when the one before it is read too. What a later call takes as arguments is counted
as read, for a direct call and a call through a pointer alike, only where Go lists the
arguments of the callee. A register past the number keeps the comment
`/* also returned by the call */`. A function of
Go's assembly convention returns on the stack and keeps `/* also returns ... */`.
The summary's `return` stays the type of the first value.

Under the System V and AArch64 conventions a value of two words, such as a Rust slice,
comes back in two registers, and a function without a declared return type is printed
the same way with `struct velk_results2`. The second register counts when a direct
caller reads it after the call before anything writes it. A caller that returns with it
unread passes on its own number only when the function sets the register on every path
to a return. A function whose return type debug information or a library prototype
gives keeps that type. Debug information made for line numbers alone holds no types, and
a function it describes is not taken to return nothing.

Pointer tracking follows stored function addresses and constant data words at the
target's pointer width. Overlapping writes invalidate stored values. Unknown
pointers and incompatible paths can prevent resolution.

Counts and types are estimates when no usable declaration exists. Unused source
parameters cannot always be recovered from machine code. Variadic declarations
can come from debug information or recognized register saves; this does not
determine the arguments at every call to an arbitrary variadic function. An
unknown call count remains null. Convention names describe the analysis's model,
not a guarantee that every function follows the platform's default ABI.
