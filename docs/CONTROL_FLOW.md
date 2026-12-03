# Control-flow simplification

English | [日本語](CONTROL_FLOW.ja.md)

The default analysis removes conditional branches whose outcome it proves and undoes
control-flow flattening. The `simplification` object in the CLI's `--card` and `--summary`
output, and in JavaScript's `f.card()` and `f.summary()` (including scripts run through
MCP), reports the result:

| Field | Meaning |
| --- | --- |
| `simplified` | Whether an expression, predicate or dispatcher was simplified. |
| `predicatesRemoved` | Conditional branches proved constant. |
| `dispatcherStatesRemoved` | Distinct incoming constant states whose dispatcher tests were bypassed. |
| `mbaExpressionsSimplified` | Mixed bitwise/arithmetic expressions replaced; see [expression simplification](MBA.md). |

## Constant conditions

Besides constant propagation and range analysis over tracked values, including private
frame slots whose stored values the memory analysis can safely forward, velk recognizes
these identities: the even low bit of `x * (x + odd)` and `x * (x - odd)`, the unsigned
remainder by two of those products, subtraction or exclusive-or of an integer with itself,
and an integer combined with its bitwise complement. They use the IR's integer widths and
wrapping arithmetic, and exclude expressions that read memory or may fault.

## Dispatcher recovery

A dispatcher is a comparison chain or switch that tests only one state variable. Each
incoming edge must set a constant state or choose between two constants. velk follows the
tests for those constants, replaces the incoming edges with direct branches, and removes
the decision blocks once they are proved unreachable. Unknown state assignments,
unresolved edges and exception handlers prevent recovery; headers that do other work stay
unchanged.

## Examples in Go and Rust code

| Fixture | Function | Address |
|---|---|---|
| `go_probe`, `go_stripped` | `runtime.mapaccess2` | `0x45c120` |
| `rust_demo`, `rust_probe`, `rust_probe_stripped` | `rustc_demangle::demangle` | `0x46024` |
| `rust_demo_arm64`, `rust_probe_arm64`, `rust_probe_arm64_stripped` | `gimli::read::rnglists::RngListIter::next` | `0x100014670` |

- `runtime.mapaccess2` (x86-64): inside `v24 != 0`, the nested `v24 == 0` branch cannot
  run; no assignment or call lies between the tests. The preceding call may return any
  value.
- `rustc_demangle::demangle` (x86-64): every path to `0x463fa` has a length of at least
  two (the two-, three- and four-byte prefix paths keep at least two, three and four), and
  all paths to `0x46675` come from there unchanged. The edge to `0x46695` admits at most
  two, so the length is exactly two and the branch to `0x466bf` is impossible. Removing it
  also changes the printed nesting of the following code.
- `gimli::read::rnglists::RngListIter::next` (AArch64, little-endian `EndianSlice`): under
  `v11 <= 1` and `v11 != 1`, the unsigned byte `v11` is zero, so the nested `v11 != 0`
  branch cannot run. No assignment or call separates the tests.

## Tests

`tests/cases/control_flow/` holds flattened and original straight-line, branching and
looping functions, integer predicates, and a variable transition that must keep its
dispatcher. `tests/scripts/make_control_flow_fixtures.sh` builds freestanding x86-64 and
AArch64 objects at `-O0` and `-O2` with Clang. The integration test compiles the printed C
and compares its return values with independent unsigned formulas. Unit tests use Z3 to
verify the identities; the analysis never runs a solver.
`existing_dominating_checks_exclude_the_removed_paths` proves the three example guard
combinations unsatisfiable with Z3 at 8, 16, 32 and 64 bits.
`reduced_existing_checks_preserve_calls_and_memory` compiles reduced C versions of the three
checks at `-O0` and `-O2` with undefined-behavior checking, and compares results, call
counts and modified memory for 131,072 inputs per check, including every byte value and
unsigned 64-bit boundary values. It does not run the complete Go or Rust functions.
