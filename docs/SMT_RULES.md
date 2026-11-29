# Expression equivalence tests

UPX branch-filter checks prove modular address round trips at 24, 26 and 32 bits, with negative controls for the wrong subtraction direction. Reference-file comparisons check byte selection, opcode preservation and filter boundaries; bit-stream parsing and image reconstruction are not proved by these templates.

C++ decimal stream extraction uses the same overflow predicate, checked at signed and unsigned 16-, 32-, and 64-bit limits.

Symbolic libc decisions check both values of a Boolean predicate directly. SMT
checks prove that its encoded value is zero or one and that one is equivalent
to the predicate. Execution tests solve thirteen decimal arithmetic relations
on i386, x86-64 and AArch64, then replay the inputs concretely and through native
libc on Linux. These tests constrain the input bytes to decimal digits; they do
not cover every combination of integer lengths, signs and separators.
The decimal digit expression is also checked against hexadecimal-aware
conversion under the digit range check, with a counterexample outside it.

Symbolic libc checks prove ASCII case conversion against an enumerated mapping and integer overflow detection against 128-bit digit accumulation for bases 10 and 16. Defined-bit propagation has symbolic checks for bitwise operations and constant shifts; native and concrete replay cover conversion edge cases. Constant-table selection is compared with SMT array reads for 1, 8, 16, and 32 entries, with an additional single-entry update identity and a negative control. Byte-sum checks compare the x86-64 and AArch64 vector expressions with scalar addition for every four-byte input. Compiled table tests cover signed and unsigned loads of one through eight bytes and conservative fallback for writable memory, large address spans, and section boundaries.

Integer cast removal checks signed and unsigned intermediate conversions at
8/16/32/64 bits. An outer assignment or cast may omit an intermediate cast
whose width is at least the destination width: the destination keeps the same
low bits. Negative controls retain a narrower intermediate conversion before
widening. Printed C recompilation checks cover integer returns for all four
instruction sets; pointer conversions and unsigned byte destinations are excluded
from assignment cast removal because the latter can denote `_Bool`. Destinations
of at most 32 bits on i386 and ARM32 also retain their casts: address locals may
be declared as `uintptr_t`, which is wider when compiled on a 64-bit host.

Parameters at 32 or 64 bits used in wrapping addition, subtraction, multiplication or as the
left operand of a left shift are declared unsigned when no signed operation or explicit signed
constraint reads them. Signed uses keep the signed declaration. SMT checks compare the unsigned
operations' low bits with the machine result; recompile tests exercise boundary values on all
four instruction-set models. This does not infer return signedness from callers.

The normal Rust unit suite includes test-only Z3 checks. Run them with
`cargo test --release --lib smt -- --test-threads 3 --nocapture`.
Integer predicate and dominating-guard checks also run with
`cargo test --release --lib passes::deobfuscation -- --test-threads 3`.
Parameter recovery has an acyclic boolean-guard template that checks whether
replacing an excluded entry register value changes the return value or memory.
General parameter recovery across loops and calls is outside that proof.
Native 32-bit pointer offset normalization also has symbolic checks; memory
alias decisions are checked with concrete wraparound cases.
Z3 must be on PATH. The tests print a clear skip message when it is absent.
The rendered-C tests also need Clang and uv. Python runs through
`uv run --no-project tests/scripts/smt_c.py` and uses only the standard library.
velk has no additional runtime dependencies.

Shared array-layout tests obtain accepted layouts from the recovery pass and
check the scaled address identity with symbolic 64-bit bases and indexes. The
compiled C tests check structure size, field offsets and byte stores separately;
the SMT check does not model C pointer validity or infer source object types.
Interior array-pointer tests invoke the normalization pass and check that
restoring each pointer phase preserves assignments and access addresses, including
64-bit wraparound and negative constant adjustments. Fixed adjusted pointers use
the same normalization. Partial reads and writes are rejected by separate tests.

Automatic string recovery checks known-bit extraction into stored bytes against
symbolic inputs for each byte position. Memory mapping and decoder control flow
are covered by execution tests, not by that bit-vector check.

Windows virtual-memory page alignment has bit-vector checks for rounding starts
down and ends up, with a negative control for missing the end adjustment. Concrete
cases compare the checked helper with 128-bit arithmetic, including overflow.
These checks do not prove the heap allocator or Windows API state transitions.
UCRT `snprintf` checks prove that the copied prefix leaves room for a terminator
at nonzero 32-bit and 64-bit capacities and never exceeds the formatted length.
A negative control omits the terminator adjustment. Formatting, locale behavior,
and memory validity are outside this arithmetic proof.

The [inventory](../tests/smt_inventory.tsv) records grouped rewrite
families, source locations, side conditions, applicable widths and current
coverage. Rows distinguish symbolic template or instance checks, open or
partial coverage, and nondeterministic refinement rather than equality.
These counts describe inventory rows, not individual match arms or universal
proofs of every rule. The inventory is not a completeness certificate for every
expression transformation in the repository.

Cleanup-chain templates compare returned values and memory after bounded tail
expansion; expanded targets must contain a call or store. Layout templates check
normal and separate handler entries when joins are placed in reverse postorder,
with normal joins before handlers. Both cover
i386, x86-64, AArch64 and ARM32; compiled C checks also cover shared stores and
unsigned wraparound. Nested forward exits can copy a skipped sequence of at most
three statements to the paths that execute it, adding at most eight statements.
Symbolic templates check independent nested conditions and memory; compiled C
checks cleanup call order and a resume call bound to `longjmp`. General exception
dispatch and calls remain outside these symbolic checks.

ARM32 checks cover carry arithmetic's zero, sign, carry and overflow flags,
rotate-through-carry values and flags, immediate shifted carry extraction,
and long multiplication with accumulation.
Word joining and nested frame offsets have symbolic checks. Frame alias
subtraction is checked through the real settling pass. Rounding the stack
pointer down moves the frame by an amount the entry alignment fixes when the
mask is no finer than that alignment; otherwise the frame is unknown and does
not settle. Unit cases cover functions called under the x86-64 ABI, an ELF
entry point, a mask finer than what is known and 32-bit masks. Calls, ABI
placement, image-backed literal reads and general control flow remain open.
Condition flags packed for control-flow joins have symbolic checks for addition
and subtraction at 8, 16, 32 and 64 bits, including x86 parity and adjust.
The checks do not establish which paths reach a join.
Offsets in recovered frame objects have symbolic address checks for i386,
x86-64, AArch64 and ARM32. Compiled array loops check that the printed function
uses one object and returns the same values as the C source. C object provenance
is outside the SMT model.

## Coverage priorities and added obligations

The following order ranks the inventory's open and partial families and the
ARM32 families checked below. Families in a row have equal priority; this is a
correctness review order, not a measured defect frequency. The inventory retains
the remaining scope.

| Priority and reason | Inventory families |
| --- | --- |
| 1. Arithmetic, comparisons and flags: a wrong value or branch changes the result. | Integer and vector constant folding; Recover overwritten comparison operand; Carry arithmetic and flags; Remove conditions fixed by dominating guards |
| 2. Casts, extensions and demanded widths: signed interpretation and discarded bits affect C results. | Remove redundant low32 view; Specialize variables to32 and drop masks; Narrow variables of sign-extended words; Remove masks/extensions and replace singletons; Narrow to demanded low bits; Division/remainder casts; Omit integer/float conversion casts; Fit return/argument type; Narrow assignment spelling; Narrow printed locals |
| 3. Shifts: carry supplies a result bit and the outgoing carry. | Rotate through carry |
| 4. Division idioms: composition must connect the recognized chain to its certificate. | Unsigned reciprocal multiply/shift; Signed high-product quotient; Unsigned high-product quotient; Signed widening quotient; Named widening-product quotient; Multiply-back remainder chain; Following multiply/subtract remainder; Accept quotient equivalence; Accept remainder equivalence |
| 5. Address folding and memory: address arithmetic needs object, alias and frame facts. | Remove unsigned-load mask; Store-to-load forwarding; Fuse load/op/store; Forward spilled variables; Replace frame pointer; Scale pointer arithmetic and spell negative offsets; Select common type/casts; Fold byte pointer arithmetic; Replace raw load by named access; Promote saved parameters; Stack addresses to array offsets; ABI object access to local object; Fold structure scales/indexes; Read immutable literal bytes; Normalize word frame addresses and aliases; Known-bit extraction into stored bytes |
| 6. Other effects, control flow and floating expressions: finite scalar templates do not establish these contexts. | Identical-operand sub/xor/and/or; Recursive expression substitution; Remove single-use definition; Inline local copy; Inline into only reader; Share repeated expression; Fold SSA assignments and branches; Remove floating mask; Drop update masks; Substitute returned copy; Inline values into structured nodes; Pair calls and results; Runtime division remainder; Find redundant copies across blocks; Replace redundant structured copies; Drop unused argument-register result bindings; Permute x86 scratch registers for signature matching |

The added checks call the real lowering, simplifier and remainder matchers:

- ARM32 ADC/SBC/RSC compares the zero-extended 32-bit result in the
  64-bit IR register with the modular sum or difference. Overflow compares the
  signed 64-bit exact sum or difference (including the incoming carry or borrow)
  against the 32-bit signed limits.
  All 32-bit operands and both incoming carry values are symbolic. Negative controls
  omit the incoming carry/borrow, omit result truncation or invert each NZCV flag.
- ARM32 RRX compares its 32-bit result with the concatenation of the incoming
  carry and source bits 31 through 1. The stored NZCV flags are independently
  symbolic. It checks zero upper bits in the 64-bit IR destination,
  NZC updates and V preservation,
  and preservation of all four flags without S. Missing carry and inverted
  flags are negative controls. Unknown incoming carry must refuse lowering.
- Remainder scans use 32/64-bit signed and unsigned dividends, divisors
  2/8/128/2^30, quotient copies and multiply-back steps. Following remainders
  include inline and named multiplier constants. The production equivalence
  guard must accept each replacement; symbolic execution compares return values
  and definedness. Wrong divisors and negated remainders are negative controls.
  These templates start with a quotient; reciprocal integration and scaled-add
  scans remain open.
- Full 32-bit unsigned dividends use multiplier 2^31 and shifts
  32/33/40/61/63 in a 64-bit product. The actual simplifier must emit division
  by 2^(shift-31), and both expressions are proved equal. Halving the divisor
  is a negative control. Non-power-of-two full-width composition remains open.
- For every shift from 32 to 63, an integer proof covers the condition
  `magic_divisor` accepts, for any multiplier below 2^32 and any divisor:
  `2^shift <= magic * d <= 2^shift + 2^(shift-32)` makes `(x * magic) >> shift`
  equal `x / d` for every `x` below 2^32. Dropping the upper bound is a
  negative control. This proves the arithmetic, not the matching of the
  expression in the simplifier.

The ARM32 templates assign a destination distinct from every register read by
the input and flag expressions. They do not check captures when the destination
aliases an input.

`Proofs::counterexample` requires SAT for each deliberately wrong equality;
UNSAT or an exhausted solver limit fails the test. Equality checks require
UNSAT. Identical queries share work only when their expected results also match.
The negative controls accompany the added checks; older checks do not all have
negative controls.
COM vtable load substitution checks the real renderer preparation on both Windows
fixtures with symbolic input registers and byte-array memory. The check observes
the indirect target before the call. Method ABI matching is covered by the
compiled execution tests rather than this equivalence check.
C++ virtual target substitution also checks the renderer preparation on x86-64
and AArch64 fixtures with symbolic registers and byte-array memory. It observes
the loaded call target; prototype compatibility is checked by execution tests.

## Connection to the implementation

Tests build raw input expression trees without invoking the simplifying
constructor, then invoke the real Rust constructor or pass. Both trees are
translated to SMT. Register inputs remain symbolic. Comparisons and signed
operations are also checked as enclosing expressions, through the actual
pass, because inferred operand widths affect their meaning.
When a rewrite preserves both value and inferred width, scalar contexts
preserve equality by congruence; only width-changing cases need those extra
context checks. Zero arithmetic shifts additionally use assembled symbolic
fields spanning every possible 64-bit value at each inferred width.

Straight-line tests execute assignments symbolically, including destination
truncation, before and after eight real optimization passes. A second executor
models acyclic branches, switches, traps and byte stores. It compares return
values, definedness and final memory. Private-frame tests observe the return
value and definedness, allowing writes to unescaped frame slots to disappear.
Caller-memory templates check final memory after dead-store removal and spill
forwarding at 8/16/32/64 bits on all four instruction sets, including stores
that cross the entry stack boundary. Parameter-spill folding also checks
final memory for caller-frame and crossing stores at those widths and instruction sets.
ABI spill templates check results and caller-visible memory for Windows x64 home space,
Go register spill storage on x86-64 and AArch64, and private slots under the C ABIs.
Only the spill bytes are excluded from the final memory comparison.
Flag tests compare the real recovered predicates with independent flag formulas.
Rotation and byte reversal tests compare the real lowered expressions with
bit-vector rotation and byte extraction. Variable rotation counts are partitioned
by every possible residue modulo the width (8/16/32/64). Each query binds the low
count bits after lowering and leaves the upper bits symbolic, covering every
64-bit count without changing the variable-count lowering. This avoids exhausting
the solver's resource limit on a single symbolic rotation query with Z3 4.13.3.
Constant-count and byte-reversal checks remain separate obligations.
Reciprocal tests obtain accepted divisors from Rust and prove their
quotient-interval inequalities for every
dividend in the corresponding domain, using integer arithmetic. They test
a finite corpus of multipliers, shifts and candidate divisors.

For scalar C, the real renderer generates functions. Clang parses the emitted
C and supplies a typed AST, including implicit integer promotions and casts.
The test script symbolically executes scalar declarations, assignments and
conditionals, and translates that AST to bit vectors and validity conditions
for signed overflow, shifts and division. A result must agree with the IR,
and the C must be defined whenever the modeled IR is defined. Leading/trailing
zero counts are checked at 8/16/32/64 bits, including zero inputs and input
truncation. A separate Clang/UBSan regression compiles and executes a masked
sum, negation and negative pointer indexes.

The inventory's `site` line numbers and [source digests](../tests/smt_sources.sha256)
are generated by the normal inventory test with `VELK_BLESS=1`. It finds each
`anchor` in its source file and requires exactly one literal occurrence.
The test parses Rust syntax and selects the smallest enclosing function or
match arm containing the entire anchor. A function includes its attributes,
signature and body; an arm includes its attributes, pattern, guard, body and
trailing comma when present. The SHA-256 covers the exact source bytes from
the first token through the last token of that span, including internal
whitespace and comments. Leading indentation and trailing whitespace outside
the span are excluded. Anchors outside these constructs are rejected.
The digest list is sorted by source path and anchor, with one entry for each
distinct pair; rows sharing an anchor share a digest. Line numbers are excluded
from digest keys. Moving an unchanged span only requires blessing locations;
edits outside it do not invalidate its review.
Git's union merge driver retains both sides of changes to the inventory and
digest files. After a merge or rebase, regenerate their sorted rows and remove
duplicates by running:

```sh
VELK_BLESS=1 cargo test --release --lib inventory -- --test-threads 3
```

Keep both sides' rewrite families and reviewed coverage when merging. Each row's
`rewrite`, `side_conditions`, `widths`, `coverage`, `anchor` and
`reviewed_sha256` fields are maintained by hand; blessing never changes them.
If duplicate keys have different reviewed digests, blessing keeps matching
reviews when the current source matches one. If none matches, it retains the
rows and fails so they can be reviewed. Conflicting rows with the same matching
digest also require manual resolution. Run the test without blessing to detect
duplicate, unsorted or stale rows.
For a source change, inspect the rewrite and its tests, update the coverage
and conditions as needed, then manually copy the reviewed source's SHA-256
from the generated digest list entry for that path and anchor into the affected
rows' `reviewed_sha256`.
The test fails on a reviewed-digest mismatch even in bless mode, after writing
the generated metadata. Repeated blessing cannot approve a source change.
Run the test again without blessing to check both metadata and review fields.
This check covers only the selected span, not called helpers, imports or other
dependencies outside it. Changes to those dependencies still require review.
The inventory holds the current coverage; this document does not duplicate
its counts.

Covered outputs are regenerated by calling the implementation on each run;
there are no saved replacement expressions that can silently remain unchanged
when a rewrite changes.

## Checking every applied rewrite

The templates above check rules on chosen expressions. A separate test checks
the rewrites the passes make while decompiling every test binary, inside the
functions they occur in. It needs Z3 and the `validate` feature:

```sh
cargo test --release --features validate --test validate -- --nocapture
```

`VELK_VALIDATE_FIXTURES` limits the run to the test binaries whose paths contain
one of its comma-separated parts. A full run takes hours; the Go and Rust
binaries take most of it.

The whole check of one application of a pass, described below, takes at most 60
seconds of elapsed time, or the number of seconds `VELK_VALIDATE_SECONDS`
gives; `0` removes the bound. An application the time runs out on is listed as
undecided with the reason `time limit`, whatever the queries cut short would
have said, so the bound never reports a rewrite as wrong. Unlike the limits on
solver work, it depends on the machine and its load, so two runs can differ in
which applications are undecided. `VELK_VALIDATE_APPLICATIONS`, a
comma-separated list of the application numbers a run printed, checks those
applications alone; with `VELK_VALIDATE_SECONDS=0` it checks them without the
bound.

Two bounds keep the memory of a run within that of an ordinary machine. An
application whose candidate equations times its blocks exceed 300,000 is
listed as not checked, since the check states every candidate in every block.
The solver process of a time-bounded check may take 1 GB; a query that takes
more is undecided.

With the feature, each step of the decompiling pipeline that changes a
function's IR runs through `passes::checked`, which records the blocks before
and after it. A unit test reads the pipeline's source and fails when a step
changes the IR outside it. The lifter, the renderer and the evaluators are
outside this check; the tests described above cover them.

Each changed statement is first compared with the original, given the
statements before it in its block. An application of a pass with a statement
this does not prove, or with changes it cannot compare one statement at a
time, is decompiled again and checked as a whole:

- The function before the pass and the one after it run side by side, block by
  block. Assignments are private to each side. Stores, branches, switches,
  returns, traps, calls and unmodeled instructions are paired in order. Each
  pair must agree wherever the original is defined, and the rewritten side must
  be defined there too.
- Each block is checked from entry states that inferred invariants relate:
  equations between an expression of each side that every edge keeps
  (Houdini). The candidates come from where paired statements differ, when
  what the expressions read still holds what the block entered with: no
  register they read was assigned or changed before them in the block, and,
  when they load, no call or machine statement came before them and each load
  reads other bytes than every earlier store in the block, at another
  constant offset from the same base. They also come from assignments one side lacks, and from registers a copy, a mask of low bits or a renaming joins, at
  every width they are read, written, stored or masked at, and at the low bits
  those widths need of what a register is computed from. A register assigned
  under a mask of low bits, or from a narrow load, also gives, for each
  register a candidate makes it equal to, the equation with its value under
  the widest such mask, which says it keeps within that mask; on an
  architecture with 32-bit addresses, where nearly every value is masked to
  32 bits, a 32-bit mask gives none, and elsewhere only a 32-bit load gives one. A register a
  branch compares unsigned with a constant gives, on each side, the
  candidate that it is at or below the constant, as a loop's counter stays,
  and the one that it is below it; one a branch compares signed gives those
  of each way the branch leaves it, at or below the constant or one less,
  and at or above it or one more; a branch comparing a register's low 32
  bits gives the same of those bits; and so does a register assigned a copy of
  one, or a selection between copies. Paired narrow stores of different
  values give the equation of the low bits they store. The candidates
  of an edge are asked about together, with word-level queries, then over integers
  and with bounds propagation; those still undecided are asked about in halves with word-level
  queries, and a candidate undecided alone is dropped. Only when an obligation
  is then not proved and a query was left undecided are single candidates asked
  about with bounds propagation too. Once bounds propagation leaves sixteen
  queries in a row undecided, it is asked no more in that inference: on some
  functions it decided nothing for hours. The inference first runs with a tenth of
  the solver limits; only an application it leaves unproved is checked again
  with the whole limits, so the many queries undecided either way, each group
  of them asked again in halves, cost a tenth as much.
- An undefined value, such as a register a call leaves without a value, is any
  value, chosen independently at each place, except that an assignment of one
  both sides make alike, once each between the same two paired statements,
  gives it one value on both sides: the original may hold any value there, so
  the rewritten function's is among them. Where the two sides assign one
  register differently at one place, the original's undefined values there
  are zero, as `simplify` takes an undefined value when it folds one away,
  and one the rewritten side has in place of an expression of the original
  is what that expression evaluates to, with its undefined values zero,
  when the expression reads an undefined value or is a register holding
  what a call left in it, a register the call changes and no output takes,
  on every path to that place; in place of anything else it stays any
  value, so dropping a value the function computes is not proved. The
  undefined values these rules leave any value, when the two sides have as
  many between the same two paired statements, as a pass moving or
  inlining an assignment of one leaves them, are taken pairwise as one
  value in the order they come: one choice of the rewritten side's. An
  operation without an SMT model
  is one unknown function of its arguments, the same on both sides; in the Horn
  clauses each of its applications is a value of its own, equal to another
  where their arguments are equal, so the engine cannot choose the function.
- A query word-level reasoning leaves undecided, in either phase, is asked again
  over integers. Each bit-vector of width w is an integer below 2^w, and each
  linear operation, such as a sum, a product or quotient by a constant, a
  constant shift or mask, or an or of values whose bits cannot overlap, is its
  exact value modulo 2^w. Memory is an array of integers, each standing for its
  value modulo 2^8, so reads and writes keep their meaning. Any other operation,
  such as a product of two variables or a shift by one, is any function of its
  operands: what is proved for every such function holds for the operation.
  Linear integer arithmetic decides a quotient recovered from a multiplication
  by a reciprocal, and addresses masked to 32 bits, which the bit-vector
  strategies give up on. Only proofs over integers are taken; a model found
  there is left to the other strategies. A query comparing whole arrays, or
  with an operation the solver does not model, is not asked over integers.
  Z3's handler of Diophantine equations is turned off for these queries: on
  the large constants of some of them it ran for many minutes without counting
  that work against the solver limit.
- When the equations do not prove an application, it goes to Z3's Horn engine,
  which may find any invariant, ranges included, or report a path from the
  function's start on which an obligation fails. Each relation takes only what
  its block or a later one reads, and the proved equations hold in its clauses.
- Where only constants move a side's stack pointer, the check works out how
  far from its entry value it is when each block starts, the same on every
  path. Each block then starts with the two sides' stack pointers that far
  apart, as both enter with one, and on a 32-bit architecture with each that
  far from a value in the range assumed below.

The check assumes the following:

- A callee changes what it changes as a function of what it reads: its
  arguments, the registers its convention reads, those its declaration names,
  and memory. A register a call changes that one of its outputs takes changes
  only in that output's destination, as the passes read calls. A callee whose
  summary finds it returning 32-bit values returns its result zero-extended,
  and one whose summary finds it taking no result address reads none in
  AArch64's x8, for a pass that relies on the summary. A call whose
  floating-point arguments are not named does not read vector data the
  function computes into one of their registers, and a register a call reads
  besides its arguments, AArch64's x8 or SysV's al, does not take a value the
  function also computes with, as `split_variables` takes them: such a value
  is scratch the call passes by.
- On a 32-bit architecture, the general registers enter the function with
  32-bit values, and the stack pointer starts more than any frame away from
  address zero and from the top of the address space. A parameter passed in two
  of these registers is bound to one variable that enters holding both: the
  high register's value above the low one's.
- When the function before the pass never uses an address in its frame as a
  value, a callee writes nothing of the caller's frame at or above the end of
  its stack arguments: eight bytes for each argument, counted from where the
  convention places stack arguments. The count includes the arguments passed in
  registers, so it covers a spill area for them; Windows' home space lies
  below the start. A byte is kept only where the stack pointers of both sides
  place it past the arguments, as a pass may leave one side's stack pointer
  where the function entered, and only for a load from the stack pointer plus a
  constant: an address from elsewhere may lie in a caller's frame, which a
  callee may have been handed. A call with unknown arguments, or of Go's stack
  convention, which also returns results on the stack, may write any memory.
- Between two functions of Go's register convention, the callee spills its
  register arguments to the bottom of the caller's frame, where the caller
  keeps nothing it reads after the call, as Go's compiler lays out frames. Only
  the arguments passed on the stack count toward the bytes the callee may write.
  Go's register convention on AArch64 spills them in the same way. The same
  holds between two functions of the AArch64 procedure call standard, which
  gives register arguments no place in the frame.
  A call of unknown arguments between two such functions writes only the
  stack arguments, which the caller places in its own frame: a byte at or past
  where the caller's stack pointer was on entry is kept, where the stack
  pointer is known along the edges, as for atomics below.
- When, besides, the function moves its stack pointer only by adding
  constants, an atomic or a barrier writes nothing below the stack pointer's
  value on entry that a load from the stack pointer plus a constant reads: no
  other thread holds an address in a frame that hands none out. How far the
  stack pointer is from its value on entry is followed along the edges from the
  entry, on each side; when two edges bring it to a block at different places,
  or the function unwinds or has 32-bit addresses and moves it, nothing is kept.
- The stack pointer starts aligned as the function's entry alignment says: what
  its calling convention promises, or 16 bytes at an x86-64 ELF executable's
  entry point. Go's conventions and the system-call conventions promise nothing.
- A function's result is what its return type keeps, as the pass leaves the
  type: the low bits of an integer type, fewer when the pass has every return
  read one register at a narrower width, and nothing for `void`. Which type the
  callers see is the signature recovery's inference, which this check takes as
  given.

Some applications are not checked, and the run counts each by reason:
applications that add, remove or reorder blocks, or add, remove or change the
kind of statements other than assignments; functions that exceptions unwind
into; branches on flags, indirect branches and unsupported statements; and an
operation without an SMT model in a statement other than an assignment. An
application whose solver work runs out is reported as undecided, not as
proved. The Horn engine runs in its own Z3 process, limited to 120 seconds and
2 GB; when it stops, the verdict of the equations stands, so these limits can
only cost a proof.

The test fails when an application is not proved. The IR before and after each
such application is saved under `target/validate/` as soon as it is checked.
Each run also writes where the solver time went, one line per application
checked whole, to `target/validate-profile.tsv`, and the statement checks that
took five seconds or more to `target/validate-slow.tsv`.

## Model and limits

Repeated-byte fill intervals have symbolic byte-array checks for store widths
1, 2, 4 and 8 bytes, each overlap offset and both store orders in the test
corpus. The tests call the real interval helper, then compare the original
stores with stores covering its returned range. Initial memory, base address
and fill byte are symbolic. Exhaustive small-range checks and compiled rendered
C complement these queries. This does not prove arbitrary address expressions,
volatile accesses, faults or C object provenance.

IR arithmetic uses 64-bit modular values. Narrow registers are zero-extended
reads. Signed shifts, division, remainder and comparisons use the real
operand-width calculation. Shift counts use their low six bits. Selects
evaluate only the selected alternative. Division-by-zero validity is
preserved, including when a rewrite would discard its evaluation.

Memory reads use a total little-endian byte array. This models loaded values,
not page faults, volatile accesses, lifetime or C pointer provenance. Calls,
atomics, arbitrary control-flow graphs and ABI object transformations
are not modeled by these checks. IEEE single/double constant folding uses SMT floating-point operations with
round-to-nearest-even arithmetic and explicit conversion rounding modes.
Integer conversions include invalid and saturating results. Comparison flags
are checked for arbitrary IEEE bit patterns, including NaNs. Integer/vector
constant instances cover lane arithmetic, comparisons, shifts, saturation,
counts, interleaving, widening and narrowing; packing, cryptographic operations
and wide division remain open. Saturating and high-product lane models refuse
widths above 32 bits rather than silently approximate them. Signed power-of-two chain tests compare the real pass before and after
rewriting. Reciprocal matcher tests check the emitted quotient and the integer
certificate separately; the connection between a high product and that
certificate remains a compositional proof gap. The normalizer has independent
symbolic tests for truncation, sign extension and modular operands.

Byte-count summation is checked compositionally. A byte count is abstracted
by an arbitrary four-bit function shared by both sides; actual byte counts
fit that range. One half is checked symbolically. The two-half Rust output
is checked structurally and its widening addition is proved separately.
This avoids a slow bit-level associativity proof.

Template constants and expression shapes form a finite corpus. Each accepted
SMT obligation proves all symbolic register values, not every possible
constant parameter, tree shape, surrounding program or renderer context.
An unsupported operation or AST node fails instead of being skipped. A SAT
result or exhausted solver work limit fails and saves an SMT query under `target/`.
Each query has a deterministic limit of 10,000,000 Z3 resource units rather
than a wall-clock timeout, so CPU contention does not reduce its proof budget. These tests
do not establish the requested repository-wide, all-rule verification goal.

## Regression counterexamples

| Transformation | Counterexample | Required correction |
| --- | --- | --- |
| Arithmetic shift by zero | An 8-bit `x = 0x80`; `(x + x) sar 0` is zero, not `0x100`. | Retain the arithmetic shift's truncation. |
| Merge masks under signed arithmetic | `((x & 0xff) & 0xffff) sar 1`, with `x = 0x80`, is `0x40`, not `0xc0`. | Preserve the signed operation's operand width. |
| Propagate an assigned constant | Assign all ones at 8 bits, then read 64 bits: the value is `0xff`. | Record the truncated assigned constant. |
| Print masked signed addition | Signed 32-bit `0x40000000 + 0x40000001` overflows even under `& 0xff`. | Use unsigned arithmetic when signed overflow is not excluded. |
| Print unary negation | Negating `INT64_MIN` wraps to itself in the IR but overflows signed C. | Negate without a sign, then restore a signed 64-bit result where needed. |
| Discard a 64-bit extension's high merge | Extend `((1 << 32) & ~0xffffffff) | 1` from eight bytes: it remains `0x100000001`. | Use the full source-width mask. |
| Cancel equal faulting expressions | `(42 / 0) - (42 / 0)` cannot become zero. | Retain potentially faulting evaluations. |

## Additional regressions and remaining gaps

| Transformation | Counterexample | Required correction |
| --- | --- | --- |
| AArch64 unsigned full-width extension | `UXTX(0x100000000)` is `0x100000000`, not zero. | Preserve all 64 input bits. |
| Print signed division/remainder | `INT32_MIN / -1` and `INT64_MIN % -1` must have the IR's wrapping results; signed C overflows. | Compute at a wider signed type and narrow the result. |
| Extend a narrow quotient | Sign-extending the eight-bit result of `-128 / -1` gives `-128`, not `128`. | Restore the narrow signed result after integer promotions. |
| Print zero counts | At eight bits, `clz(254)` is zero, not 24; `clz(0)` and `ctz(0)` return the width. | Truncate to the unsigned source type and use a builtin with an explicit zero result. |

All these cases failed against the implementation before correction. Rendered
C checks include signed division contexts; a compiled UBSan regression also
executes variable-divisor quotient and remainder functions.

The following inventory rows remain entirely open. They are modeling gaps,
not claims that the transformations are unprovable:

- Compound update masks: scalar assignments split into separate locals and
  do not exercise the compound-update helper.
- Frame-pointer replacement: the balanced-frame tests do not exercise saved
  frame-pointer setup and restoration.
- Floating-mask removal and implicit integer/float conversions in the
  renderer: the C AST translator currently supports integer C, not floating
  expressions or union bit reinterpretations.
- Byte-pointer folding, named memory access, saved-parameter promotion,
  stack-array offsets and ABI object access: require a C object, bounds,
  aliasing and ABI model beyond the total byte array.
- Structure scale/index folding: requires independently checked layout facts.

Partial rows retain their specific missing scope in the inventory: arbitrary
loops, calls, atomics, volatile/faulting memory, ABI captures, caller safety,
general range/demand facts and structured control flow are not established
by the finite acyclic templates. FP exception flags, dynamic rounding modes
and processor-specific NaN payload selection are not modeled. Floating
arithmetic folds that produce NaNs remain deliberately unfurled.

New proof entry points are `rewrite_tests` and `program` under `ir::smt`,
`division::smt_tests`, `division::proof::smt_tests`, the architecture lowering
SMT tests, and `compiled_assignments_and_return_conversions_are_equivalent`.
Every solver test must submit at least one nontrivial obligation. Zero-count
printing uses Clang generic `__builtin_clzg` / `__builtin_ctzg`, whose
second argument supplies the zero result. The rendered C corpus and UBSan
execution check both zero inputs and narrow operands with high input bits.

Mixed bitwise/arithmetic checks exercise the actual normalizer and accepted
replacement search at 8, 16, 32 and 64 bits. They check all 256 Boolean
functions of three inputs compositionally: each Boolean assignment uses an
arbitrary shared bit mask, and linearity combines the bit positions.
Direct symbolic checks cover linear sum/XOR/OR identities,
constant cancellation and scaling. The quadratic template composes the proved
sum identity with a symbolic polynomial ring check. Coefficient and shift
instances cover wrapping boundaries. Negative controls use changed coefficients,
faulting inputs, unsupported masks and search limits. These are bounded templates,
not a proof for every polynomial tree accepted by the implementation.

Emulated printf integer magnitudes have symbolic width checks and concrete helper instances for 8, 16, 32 and 64 bits. Formatting is compared with host libc by execution tests.

String effect checks use symbolic 64-bit affine state calculations and a
partition of unsigned byte pairs by equality, order and zero values. SMT checks
cover those calculations and the partition's comparison predicates. Scalar
loops additionally require matching initial state, updates on every continuing
path, and matching returns at termination. Finite comparison cases check every
possible first mismatch and terminator position. These are compositional checks;
they do not prove arbitrary loops, vector scans, memory validity or faults.

Finite comparisons also check acyclic compiler CFGs for both architectures against symbolic byte-array comparison models. Terminated constant stores compare each store width against byte-wise array writes.

String comparison flag storage has SMT checks for all comparison conditions at 8, 16, 32 and 64 bits. Native x86-64 comparisons check string instruction memory effects, flags, counts and directions; rendered C is also compiled and compared with assembly.

Saturating pack checks compare arbitrary 64-bit halves with scalar signed-lane extraction, clamping, and truncation for 16/32/64-bit input lanes, for both signed and unsigned destinations. Constant instances also compare packing with the concrete evaluator. Symbolic execution tests check narrowing, packing, and leading-zero counts on both supported architectures.

File-transfer checks prove complete-element counts for element sizes 1, 2, 4 and 8,
with 20-bit element counts and a partial final element. A negative control rejects
rounding up partial elements. Stream state and memory effects use execution tests.

The symbolic random generator checks 32-bit state addition against native-width bit-vector addition, with a negative control that removes bit 31.
Unsigned symbolic enumeration checks complete minimum and maximum bounds at 0, 1, 8, 16, 32 and 64 bits, plus Boolean enumeration. SMT checks prove the upper bounds for zero extension and predicates.
