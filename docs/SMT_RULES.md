# SMT checks

vlk uses the Z3 SMT solver to check that its rewrites preserve meaning. There are two kinds of
check. Rule checks are unit tests that take rewrite rules from the
[inventory](../tests/smt_inventory.tsv), apply the real Rust code to chosen expressions, and prove
the result equal to the input for every value of the symbolic registers. A separate, much slower
test checks every rewrite the passes apply while decompiling the test binaries, inside the
function where it happens.

## Running the checks

Z3 must be on `PATH`; without it, the tests print a skip message and pass. The checks of printed C
also need Clang and uv; their script, [tests/scripts/smt_c.py](../tests/scripts/smt_c.py), runs as
`uv run --no-project tests/scripts/smt_c.py` and uses only the Python standard library. None of
this is needed to run vlk.

The rule checks are unit tests in the workspace crates, mostly `vlk-smt`, `vlk-analysis`,
`vlk-render` and `vlk-eval`, so the unit suite runs them:

```sh
cargo test --release --workspace --lib -- --test-threads 3
```

The checks in `vlk-smt` alone, and the integer predicate and dominating-guard checks, run with:

```sh
cargo test --release -p vlk-smt --lib -- --test-threads 3 --nocapture
cargo test --release -p vlk-analysis --lib passes::deobfuscation -- --test-threads 3
```

Checking every applied rewrite needs the `validate` feature and takes hours; see
[Checking every applied rewrite](#checking-every-applied-rewrite).

## The rule inventory

The inventory groups rewrites into families. Each row records the source location (`site`), the
rewrite, its side conditions, the widths it applies to and its coverage. The coverage column
separates symbolic template checks and instance checks from open or partial coverage, and marks
rewrites checked as nondeterministic refinement rather than equality. A row is a family, not a
single match arm, and a covered row is not a proof for every input of the rule. The inventory is
not a complete list of every expression transformation in the repository, and it holds the
current coverage figures, so this page does not repeat them.

Each row names an `anchor`, a literal string that must occur exactly once in the row's source
file. The inventory test parses the Rust source and takes the smallest function or match arm that
encloses the anchor, and rejects anchors outside such constructs. It hashes that span's source
with SHA-256, from its first to its last token, including attributes, comments and internal
whitespace. The [source digests](../tests/smt_sources.sha256) hold one entry per source path and
anchor. Line numbers are not part of the key, so moving an unchanged span only needs its location
regenerated, and edits outside the span leave its review valid.

The `site` line numbers and the digest list are generated in bless mode:

```sh
VLK_BLESS=1 cargo test --release -p vlk-smt --lib inventory -- --test-threads 3
```

The other fields (`rewrite`, `side_conditions`, `widths`, `coverage`, `anchor` and
`reviewed_sha256`) are written by hand, and blessing never changes them. When the source of a span
changes, review the rewrite and its tests, update the coverage and conditions, and copy the new
digest for that path and anchor into the affected rows' `reviewed_sha256`. Until then the test
fails, even in bless mode, so repeated blessing cannot approve a source change. Run the test again
without blessing to check all fields and to detect duplicate, unsorted or stale rows. The digest
covers only the selected span; changes to helpers it calls or to other code outside it still need
review.

Git merges the inventory and digest files with the union driver, which keeps both sides' lines
([.gitattributes](../.gitattributes)). After a merge or rebase, run the bless command to sort the
rows and remove duplicates. When duplicate rows have different reviewed digests, blessing keeps
the one that matches the current source; when none matches, it keeps the rows and fails so that
they can be reviewed. Conflicting rows with the same matching digest must be resolved by hand.

## How the rule checks work

A rule check builds the input expression tree without the simplifying constructor, calls the real
Rust constructor or pass on it, and translates both trees to SMT. The expected output is therefore
computed by the implementation on every run. Register inputs stay symbolic.

A rewrite that keeps both the value and the inferred width of an expression preserves equality in
any enclosing scalar expression. A rewrite that changes the width does not, because comparisons
and signed operations take their meaning from the operand widths, so such rewrites are also
checked inside enclosing comparisons and signed operations through the actual pass.

Rewrites of statements rather than single expressions are checked by symbolic execution.
Straight-line tests execute assignments, including destination truncation, before and after eight
real optimization passes. A second executor handles acyclic branches, switches, traps and byte
stores, and compares return values, definedness and final memory. Tests of a private frame compare
only the return value and definedness, so writes to frame slots that do not escape may disappear.

The printed C is checked as well, because the renderer can introduce its own errors. For scalar
functions, the real renderer generates the C, and Clang parses it into a typed AST that includes
implicit integer promotions and casts. The test script symbolically executes that AST as bit
vectors, with validity conditions for signed overflow, shifts and division. The result must agree
with the IR, and the C must be defined wherever the IR is defined. A separate regression compiles
with UndefinedBehaviorSanitizer enabled and runs a masked sum, a negation, negative pointer
indexes, and quotient and remainder functions with a variable divisor.

The main entry points are the `rewrite_tests` and `program` modules of `vlk-smt`, the
`division::smt_tests` and `division::proof::smt_tests` modules, the SMT tests of the architecture
lowering, and `compiled_assignments_and_return_conversions_are_equivalent`. All of them collect
obligations in `Proofs`. An equality must be UNSAT. `Proofs::counterexample` states a deliberately
wrong equality and requires SAT; it is a negative control showing that the check can fail, though
not every check has one. An unexpected SAT or UNSAT result, or an exhausted solver limit, fails the
test and saves the SMT query under `target/`. Every test must submit at least one nontrivial
obligation, and an unsupported operation or AST node fails the test instead of being skipped.

## What the model covers

IR arithmetic uses 64-bit modular values, and narrow registers are zero-extended reads. Signed
shifts, division, remainder and comparisons use the real operand-width calculation. Shift counts
use their low six bits. A select evaluates only the chosen alternative. Division by zero is
undefined, and a rewrite may not discard an evaluation that could fault. That is the x86 behavior.
On AArch64, ARM, RISC-V and MIPS a zero divisor gives a value instead, and the pass validation
gives it to both sides of each rewrite: a quotient of zero on AArch64 and ARM and of all ones on
RISC-V, the dividend as the remainder on those three, and any value on MIPS.

Memory is a total byte array, holding a value's least significant byte first, or its most
significant byte first in the pass validation of big-endian code. It models the values loaded, not
page faults, volatile accesses, lifetimes or C pointer provenance. The rule checks do not model calls, atomics, arbitrary
control-flow graphs or ABI object transformations.

Single- and double-precision constant folding uses SMT floating-point operations with
round-to-nearest-even arithmetic and explicit rounding modes for conversions. Integer conversions
include invalid and saturating results, and comparison flags are checked for arbitrary bit
patterns, including NaNs. Floating-point exception flags, dynamic rounding modes and
processor-specific NaN payloads are not modeled, so folds that would produce a NaN are not
performed.

The constants and expression shapes in the templates form a finite corpus. An accepted obligation
holds for all values of the symbolic registers, not for every constant, tree shape, surrounding
program or renderer context. Each query is limited to 10,000,000 Z3 resource units rather than a
wall-clock time, so a busy CPU does not shrink its proof budget. These checks do not verify every
rule in the repository; [Open gaps and review order](#open-gaps-and-review-order) lists what
remains.

## Checking every applied rewrite

To cover the rewrites that actually occur, [tests/validate.rs](../tests/validate.rs) checks every
rewrite the passes make while decompiling each test binary, inside the function where it occurs.
It needs Z3 and the `validate` feature. When the Bitwuzla SMT solver is on `PATH` as well, it is
asked first, as described under [Checks by area](#checks-by-area):

```sh
cargo test --release --features validate --test validate -- --nocapture
```

A full run takes hours, most of it on the Go and Rust binaries. These environment variables
control it:

| Variable | Effect |
| --- | --- |
| `VLK_VALIDATE_FIXTURES` | Checks only test binaries whose paths contain one of its comma-separated parts. |
| `VLK_VALIDATE_WORKERS` | How many checks run at once; one per processor by default. |
| `VLK_VALIDATE_SECONDS` | Elapsed time the check of one application may take; 60 by default, `0` for no bound. |
| `VLK_VALIDATE_APPLICATIONS` | Checks only the listed application numbers, which a run prints, and reuses no saved answers. |

Answers are kept in `target/validate-kept/` and reused by later runs, so after a change to the
passes a run repeats only the checks whose queries changed. They are filed under a digest of the
checker's and the IR's source, the Z3 and Bitwuzla versions and the solver limits, and a change to any of these
discards them. A proved application is reused; an undecided one only when the run allows no more
time than the one that left it undecided; an application not proved is always checked again.

An application that runs out of time is reported as undecided with the reason `time limit`, never
as wrong. Because the time depends on the machine and its load, two runs can differ in which
applications are undecided. Two further bounds limit memory: an application whose number of
candidate equations times its number of blocks exceeds 300,000 is reported as not checked, and
the solver process of a time-bounded check may use 1 GB, beyond which the query is undecided.

### What is recorded

With the feature, each step of the pipeline that changes a function's IR runs through
`passes::checked`, which records the blocks before and after it. A unit test reads the pipeline's
source and fails when a step changes the IR outside it. The lifter, the renderer and the
evaluators are outside this check; the rule checks cover them.

### How an application is checked

Each changed statement is first compared with the original, given the statements before it in its
block. When that does not prove every change, or the changes cannot be compared one statement at
a time, the application is checked as a whole:

- The functions before and after the pass run side by side, block by block. Assignments are
  private to each side. Stores, branches, switches, returns, traps, calls and unmodeled
  instructions are paired in order. Each pair must agree wherever the original is defined, and the
  rewritten side must be defined there too.
- Each block is checked from entry states related by inferred invariants: equations between the
  two sides that every edge preserves. Candidates come from where paired statements differ, from
  registers joined by copies, masks or renaming, from values kept within a mask, and from bounds
  that branches place on compared registers. On an edge with many candidates, a few states of
  the edge's premises are found first, with the first side's inputs guessed, and the candidates
  false in them are dropped. The rest are tested together and then in halves, and those not
  proved are dropped; when a model drops some of a group, the rest of the group is tested again at
  once. The inference first runs with a tenth of the solver limits, and only an application left
  unproved is checked again with the full limits.
- When Bitwuzla is installed, each word-level query goes to it first, with half a second at the
  first limits and five seconds at the full ones. Its proofs are taken, and so are its models
  during the inference, where they only drop candidates. A model for an obligation is left to Z3,
  which then gives the counterexample. Z3's bit pattern of a float, which Bitwuzla does not
  have, becomes an unspecified function of the float there, so that only Bitwuzla's proofs of such
  a query are taken. After eight undecided replies in a row, Bitwuzla is not asked again about
  that application. Without Bitwuzla, the check uses Z3 alone.
- A query with computations the solvers reason about slowly is first asked with each of them made
  an unknown function of the bit-vectors it reads, the same function for the same form: floating-
  point arithmetic that yields a bit-vector or a truth value, products of two values that are not
  constants, and division by one. A proof of that query is one of the query itself. Its models only
  drop invariant candidates: a model whose constant values satisfy the query itself drops them as
  any model does. One that does not is a guess, which may drop a candidate the proof needs; when a
  check that guessed ends unproved, it is made again taking no guesses, and only that check can
  report a counterexample.
- A query that word-level reasoning leaves undecided is asked again over integers, where linear
  operations keep their exact meaning modulo the width and other operations become unknown
  functions. This decides, for example, quotients recovered from a multiplication by a reciprocal
  and addresses masked to 32 bits. Only proofs are taken from this phase.
- When the equations do not prove an application, it goes to Z3's Horn engine, which may find any
  invariant, including ranges, or report a path from the function's start on which an obligation
  fails. The engine runs in its own process, limited to 120 seconds and 2 GB; when it stops, the
  verdict of the equations stands. An application whose frame stays private is checked first
  with callees that may write any memory and then, unless that proves it, with the frame's bytes
  kept across calls; only the second check asks the Horn engine, as it assumes more.
- An undefined value, such as a register a call leaves without a value, may be any value, chosen
  independently at each place. When both sides assign one alike at the same place, it has the same
  value on both sides. Where the rewritten side has an undefined value in place of an expression
  of the original, the check accepts it only when that expression itself reads an undefined value
  or a register a call left without a value, so dropping a value the function computes is not
  proved.
- No code may rely on an undefined value. Bits that may be undefined in the original are tracked
  per register. Where the function hands a value on, as a returned value, a call argument or a
  register a call reads, the rewritten value may differ in those bits; branches, addresses, stored
  values and switch indexes are still compared whole.
- An operation without an SMT model is one unknown function of its arguments, the same on both
  sides.
- Where only constants move a side's stack pointer, the check computes its distance from the entry
  value at the start of each block, which must be the same on every path.

### Assumptions

The whole-function check assumes the following:

- A callee changes what it changes as a function of what it reads: its arguments, the registers
  its convention reads, those its declaration names, and memory. A register a call changes and one
  of its outputs takes changes only in that output's destination. A callee whose summary finds it
  returning 32-bit values returns its result zero-extended, and one whose summary finds it taking
  no result address reads none in AArch64's x8. A call whose floating-point arguments are not named
  does not read vector data the function computes into one of their registers. A register a call
  reads besides its arguments, AArch64's x8 or SysV's al, does not hold a value the function also
  computes with.
- On a 32-bit architecture, the general registers enter the function with 32-bit values, and the
  stack pointer starts more than any frame away from address zero and from the top of the address
  space. A parameter passed in two registers is one variable holding both, the high register's
  value above the low one's.
- When the function before the pass never uses an address in its frame as a value, a callee writes
  nothing of the caller's frame at or above the end of its stack arguments: eight bytes for each
  argument, including those passed in registers, counted from where the convention places stack
  arguments. This applies only to loads from the stack pointer plus a constant, and only where the
  stack pointers of both sides place the byte past the arguments. A call with unknown arguments,
  or one using Go's stack convention, may write any memory.
- Between two functions of Go's register convention, the callee spills its register arguments to
  the bottom of the caller's frame, where the caller keeps nothing it reads after the call; only
  the arguments passed on the stack count toward the bytes the callee may write. The same holds
  between two functions of the AArch64 procedure call standard. A call with unknown arguments
  between two such functions writes only the stack arguments in the caller's frame.
- When, in addition, the function moves its stack pointer only by adding constants, an atomic or a
  barrier writes nothing below the stack pointer's entry value that a load from the stack pointer
  plus a constant reads. This is not assumed when two edges bring the stack pointer to a block at
  different distances, when the function unwinds, or when it has 32-bit addresses and moves the
  stack pointer.
- The stack pointer starts aligned as the function's calling convention promises, or to 16 bytes
  at an x86-64 ELF executable's entry point. Go's conventions and the system-call conventions
  promise nothing.
- A function's result is what its return type keeps: the low bits of an integer type, fewer when
  every return reads one register at a narrower width, and nothing for `void`. The return type is
  taken from signature recovery as given.

### What is not checked, and the results

The run counts unchecked applications by reason: applications that add, remove or reorder blocks,
or that add, remove or change the kind of statements other than assignments; functions that
exceptions unwind into; branches on flags, indirect branches and unsupported statements; and an
operation without an SMT model in a statement other than an assignment.

The test fails when an application is not proved. The IR before and after each such application is
saved under `target/validate/` as soon as it is checked. Each run also writes where the solver time
went, one line per application checked as a whole, to `target/validate-profile.tsv`, and lists the
statement checks that took five seconds or more in `target/validate-slow.tsv`.

## Checks by area

This section describes what the rule checks prove in each area of the decompiler, and what is left
to execution tests or not checked. "All four instruction sets" means i386, x86-64, AArch64 and
ARM32.

### Arithmetic, flags and division

Recovered flag predicates are compared with independent flag formulas. Condition flags packed for
control-flow joins are checked for addition and subtraction at 8, 16, 32 and 64 bits, including
x86 parity and adjust flags; the checks do not establish which paths reach a join.

ARM32 checks call the real lowering. ADC, SBC and RSC are checked for the 32-bit result and for
overflow, with all operands and the incoming carry symbolic. RRX is checked for its result, the
flag updates with and without the S suffix, and refusal when the incoming carry is unknown.
Shifted-immediate carry extraction and long multiplication with accumulation are also checked.
Negative controls omit the incoming carry, omit the truncation of the result, or invert each flag.
These templates use a destination distinct from every input register, so a destination that
aliases an input is not checked.

Rotations and byte reversals are compared, after the real lowering, with bit-vector rotation and
byte extraction. Variable rotation counts are split by their residue modulo the width, which
covers every 64-bit count.

Integer and vector constant folding covers lane arithmetic, comparisons, shifts, saturation,
counts, interleaving, widening, narrowing and saturating packs; cryptographic operations and wide
division remain open. Saturating and high-product lane models refuse widths above 32 bits rather
than approximate them.

Division by a constant is recognized in several steps, each checked against the real code:

- For every shift from 32 to 63, an integer proof shows that the condition `magic_divisor` accepts,
  `2^shift <= magic * d <= 2^shift + 2^(shift-32)`, makes `(x * magic) >> shift` equal `x / d` for
  every `x` below 2^32. This proves the arithmetic, not the matching in the simplifier.
- Reciprocal tests prove the quotient intervals of the divisors the code accepts over a finite
  corpus of multipliers, shifts and divisors. The emitted quotient and the integer certificate are
  checked separately; the link between a high product and that certificate is not proved.
- Full-width composition is proved only for powers of two.
- Remainder recognition is checked from a given quotient for signed and unsigned 32- and 64-bit
  dividends; the link to reciprocal recognition remains open.
- Chains of signed power-of-two division are compared through the real pass.

Integer predicates and conditions fixed by dominating guards are checked in `passes::deobfuscation`.

### Casts, widths and printed C

Integer cast removal is checked for signed and unsigned intermediate conversions at 8, 16, 32 and
64 bits: an assignment or outer cast may omit an intermediate cast at least as wide as the
destination. Cast removal on assignments excludes pointer conversions and unsigned byte
destinations, since the latter can be `_Bool`. Destinations of at most 32 bits on i386 and ARM32
keep their casts, because address locals may be declared as `uintptr_t`, which is wider on a
64-bit host. Recompiling the printed C checks integer returns on all four instruction sets.

Parameters of 32 or 64 bits used in wrapping addition, subtraction, multiplication or as the left
operand of a left shift are declared unsigned when no signed operation reads them. SMT checks
compare the unsigned operations with the machine result, and recompile tests exercise boundary
values. Return signedness is not inferred from callers.

Zero counts are printed with `__builtin_clzg` and `__builtin_ctzg`, whose second argument supplies
the result for zero. They are checked at 8, 16, 32 and 64 bits, including zero inputs and narrow
operands with high bits set.

### Mixed bitwise and arithmetic expressions

These checks exercise the real normalizer and replacement search at 8, 16, 32 and 64 bits. All 256
Boolean functions of three inputs are checked, and direct symbolic checks cover linear identities
over sums, XOR and OR, constant cancellation and scaling. They are bounded templates, not a proof
for every polynomial the implementation accepts. See [MBA.md](MBA.md) for the feature.

### Frames, stack and memory

Dead-store removal, spill forwarding and parameter spill folding are checked for final caller
memory at 8, 16, 32 and 64 bits on all four instruction sets, including stores that cross the
entry stack boundary. ABI spill checks cover the Windows x64 home space, Go's register spill area
on x86-64 and AArch64, and private slots under the C ABIs.

Word joining, nested frame offsets and frame alias subtraction have symbolic checks. Rounding the
stack pointer down moves the frame by a known amount only when the mask is no finer than the
entry alignment; otherwise the frame is unknown. Calls, ABI placement, reads of literals from the
image and general control flow remain open here.

Offsets in recovered frame objects and array layouts have symbolic address checks with symbolic
64-bit bases and indexes, and compiled array loops check the printed functions against the C
source. Structure size, field offsets and byte stores are checked by compiled C, since the SMT
model has no C object types. Interior array pointers are checked for preserved addresses,
including 64-bit wraparound and negative adjustments.

Repeated-byte fill intervals are checked on symbolic byte arrays for store widths of 1, 2, 4 and 8
bytes and each overlap. Constant-table selection is compared with SMT array reads for 1, 8, 16 and
32 entries; compiled tests cover loads of one to eight bytes and the fallback for writable memory
and section boundaries. Arbitrary address expressions, volatile accesses, faults and C object
provenance are not proved.

### Control flow and cleanup

Parameter recovery has an acyclic template that checks whether replacing an excluded entry
register changes the return value or memory; loops and calls are outside that proof.

Cleanup chains and handler layout are checked for returned values and memory on all four
instruction sets, and compiled C checks the order of cleanup calls and a resume through `longjmp`.
A nested forward exit may copy a skipped sequence of at most three statements to the paths that
run it, adding at most eight statements. General exception dispatch and calls remain outside
these checks.

### Indirect calls

Substitution of COM vtable loads and of C++ virtual targets is checked on the real renderer
preparation of the test binaries, with symbolic registers and memory. The method's ABI and
prototype compatibility are checked by compiled execution tests instead.

### Strings and library functions

Automatic string recovery checks the extraction of known bits into stored bytes for each byte
position. String effect checks prove affine state updates and byte comparison predicates, and
finite cases check every position of the first mismatch and of the terminator, and the acyclic
comparison code the compiler produces on both architectures. Arbitrary loops, vector scans,
memory validity and faults are not proved. Native x86-64 tests check string instructions, and the
printed C is compiled and compared with the assembly.

The symbolic libc model proves its Boolean predicates, ASCII case conversion, and integer overflow
detection for bases 10 and 16 at 16, 32 and 64 bits. Execution tests solve decimal arithmetic
relations on i386, x86-64 and AArch64 and replay the inputs through native libc on Linux.
Unsigned enumeration bounds, the symbolic random generator's state update and the element count of
file reads are also proved; stream state and memory effects are left to execution tests.

### Emulation

Emulated `printf` integer widths and the terminator room of UCRT `snprintf` are proved, and
execution tests compare the formatting with the host libc. Page rounding of Windows virtual memory
is proved, including overflow. The heap allocator and the state of the Windows API are not proved.

### Unpacking

UPX branch filters are proved to round-trip addresses at 24, 26 and 32 bits, and comparisons with
reference files check byte selection and filter boundaries. Bit-stream parsing and image
reconstruction are not proved.

## Regression counterexamples

Each case below failed against the implementation before it was corrected.

| Transformation | Counterexample | Required correction |
| --- | --- | --- |
| Arithmetic shift by zero | An 8-bit `x = 0x80`; `(x + x) sar 0` is zero, not `0x100`. | Retain the arithmetic shift's truncation. |
| Merge masks under signed arithmetic | `((x & 0xff) & 0xffff) sar 1`, with `x = 0x80`, is `0x40`, not `0xc0`. | Preserve the signed operation's operand width. |
| Propagate an assigned constant | Assign all ones at 8 bits, then read 64 bits: the value is `0xff`. | Record the truncated assigned constant. |
| Print masked signed addition | Signed 32-bit `0x40000000 + 0x40000001` overflows even under `& 0xff`. | Use unsigned arithmetic when signed overflow is not excluded. |
| Print unary negation | Negating `INT64_MIN` wraps to itself in the IR but overflows signed C. | Negate without a sign, then restore a signed 64-bit result where needed. |
| Discard a 64-bit extension's high merge | Extend `((1 << 32) & ~0xffffffff) \| 1` from eight bytes: it remains `0x100000001`. | Use the full source-width mask. |
| Cancel equal faulting expressions | `(42 / 0) - (42 / 0)` cannot become zero. | Retain potentially faulting evaluations. |
| AArch64 unsigned full-width extension | `UXTX(0x100000000)` is `0x100000000`, not zero. | Preserve all 64 input bits. |
| Print signed division and remainder | `INT32_MIN / -1` and `INT64_MIN % -1` must have the IR's wrapping results; signed C overflows. | Compute at a wider signed type and narrow the result. |
| Extend a narrow quotient | Sign-extending the eight-bit result of `-128 / -1` gives `-128`, not `128`. | Restore the narrow signed result after integer promotions. |
| Print zero counts | At eight bits, `clz(254)` is zero, not 24; `clz(0)` and `ctz(0)` return the width. | Truncate to the unsigned source type and use a builtin with an explicit zero result. |

## Open gaps and review order

These inventory rows are entirely open. They are gaps in the model, not claims that the
transformations cannot be proved:

- Compound update masks: scalar assignments split into separate locals and do not exercise the
  compound-update helper.
- Frame-pointer replacement: the balanced-frame tests do not save and restore the frame pointer.
- Floating mask removal and implicit integer and floating-point conversions in the renderer: the C
  AST translator handles integer C only.
- Byte-pointer folding, named memory access, promotion of saved parameters, stack-array offsets and
  ABI object access: these need a model of C objects, bounds, aliasing and the ABI beyond the byte
  array.
- Folding of structure scales and indexes: this needs independently checked layout facts.

Partial rows record their missing scope in the inventory. In general, the finite acyclic templates
do not establish arbitrary loops, calls, atomics, volatile or faulting memory, caller safety,
general range facts, or structured control flow.

The table ranks the open and partial families of the inventory, with the ARM32 families, in the
order to review them. Families in one row have equal priority. The order reflects how directly an
error changes the result, not a measured defect rate.

| Priority and reason | Inventory families |
| --- | --- |
| 1. Arithmetic, comparisons and flags: a wrong value or branch changes the result. | Integer and vector constant folding; Recover overwritten comparison operand; Carry arithmetic and flags; Remove conditions fixed by dominating guards |
| 2. Casts, extensions and demanded widths: signed interpretation and discarded bits affect C results. | Remove redundant low32 view; Specialize variables to32 and drop masks; Narrow variables of sign-extended words; Remove masks/extensions and replace singletons; Narrow to demanded low bits; Division/remainder casts; Omit integer/float conversion casts; Fit return/argument type; Narrow assignment spelling; Narrow printed locals |
| 3. Shifts: carry supplies a result bit and the outgoing carry. | Rotate through carry |
| 4. Division idioms: composition must connect the recognized chain to its certificate. | Unsigned reciprocal multiply/shift; Signed high-product quotient; Unsigned high-product quotient; Signed widening quotient; Named widening-product quotient; Multiply-back remainder chain; Following multiply/subtract remainder; Accept quotient equivalence; Accept remainder equivalence |
| 5. Address folding and memory: address arithmetic needs object, alias and frame facts. | Remove unsigned-load mask; Store-to-load forwarding; Fuse load/op/store; Forward spilled variables; Replace frame pointer; Scale pointer arithmetic and spell negative offsets; Select common type/casts; Fold byte pointer arithmetic; Replace raw load by named access; Promote saved parameters; Stack addresses to array offsets; ABI object access to local object; Fold structure scales/indexes; Read immutable literal bytes; Normalize word frame addresses and aliases; Known-bit extraction into stored bytes |
| 6. Other effects, control flow and floating expressions: finite scalar templates do not establish these contexts. | Identical-operand sub/xor/and/or; Recursive expression substitution; Remove single-use definition; Inline local copy; Inline into only reader; Share repeated expression; Fold SSA assignments and branches; Remove floating mask; Drop update masks; Substitute returned copy; Inline values into structured nodes; Pair calls and results; Runtime division remainder; Find redundant copies across blocks; Replace redundant structured copies; Drop unused argument-register result bindings; Permute x86 scratch registers for signature matching |
