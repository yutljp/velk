# Function similarity

`--similar` ranks functions by how much their analyzed structure and references overlap with
one function, in the same binary or in another one. Scores measure feature overlap, not the
probability of a match or equivalent behavior.

```sh
velk --similar pair_sum tests/fixtures/arm64.o --in tests/fixtures/arm64_macho.o --limit 5 --json
velk --similar pair_sum tests/fixtures/arm64.o --limit 3
```

```js
const b = velk.open("tests/fixtures/arm64.o", {cache: false});
const other = velk.open("tests/fixtures/arm64_macho.o", {cache: false});
b.getFunction("pair_sum").similar({in: other, limit: 5});
```

MCP's `velk_run_script` accepts the same JavaScript. Without `in` / `--in`, the source binary is
searched and the query function itself is excluded; naming the source binary explicitly includes
it. The default limit is 10. JSON and JavaScript return `{matches, failures}`, where each match
contains the candidate `function`, its `score`, and six `evidence` entries; text output prints
the same feature scores and shared tokens. Addresses are strings in JSON.

## Score

For each feature, the overlap is the multiset Jaccard index: the sum of the minimum token counts
divided by the sum of the maximum counts, or zero when both sides are empty. The score is the
weighted sum of these overlaps:

| Feature | Weight | Tokens |
| --- | ---: | --- |
| CFG | 0.15 | Block count, edge count, natural loop header count, histogram of incoming/outgoing degree pairs |
| Calls | 0.20 | Set of resolved, demangled call target names |
| Constants | 0.25 | Set of IR constants that are outside loaded sections |
| Strings | 0.20 | Set of referenced string text |
| Operations | 0.15 | Multiset of IR statement kinds, binary operators, applied operations, loads, extensions and selects |
| Prototype | 0.05 | One token containing the recovered return type, ordered parameter types and variadic status |

CFG edges include exception edges. Addresses, register numbers, parameter names, calling
conventions and the function's own name are not features; names of called functions are. The
prototype comes from analysis, without project type overrides.

The score ranges from 0 to 1. Missing calls or strings earn no agreement, so even identical leaf
functions may score below 1. Evidence gives each weight, overlap and up to sixteen shared tokens.
Results are sorted by descending score, then ascending address, with no minimum score.

Small unrelated functions can share a shape and prototype, and optimization, inlining,
vectorization, unresolved calls and stripped names change the ranking. A low score does not
prove different behavior. Compare the C and instructions before acting on a result.

## Index and library

`Binary::similar(addr, limit, deadline)` searches the same binary, and
`similar::search(&mut source, addr, &mut destination, limit, deadline)` another one. For
repeated queries, obtain `Binary::similarity_index`, copy a query with `Index::features`, and
call `Index::search`.

The first request builds a feature index for the open binary from the analysis cache; later
searches do no lifting. The index lives only in the session and is rebuilt after project or
signature changes. Functions that fail analysis are omitted and reported with their addresses;
failure to analyze the query function is an error. Indexing a large binary can exceed the
default MCP time budget; raise `timeout_ms` when necessary.

## Checks

[tests/similar.rs](../tests/similar.rs) measures hit rates at ranks one and five over all
directed pairs of variants of each C source in `tests/fixtures/metrics` and
`tests/fixtures/arm32`, across optimization levels, architectures and formats, using function
symbols as ground truth. It also checks ordering, bounds, a 5,000-candidate index and agreement
between the library, CLI, JavaScript and MCP.
