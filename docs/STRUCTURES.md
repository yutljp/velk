# Recovered structures

English | [日本語](STRUCTURES.ja.md)

Without debug information, velk infers structure layouts from memory accesses through
pointers and prints them as C structures. The CLI's `--card` output and JavaScript's
`f.card()` include `structureLayouts` when a function has one; MCP exposes the same data
through `velk_run_script`.

```sh
velk --card tests/fixtures/metrics/struct_arrays.x86_64.O2.stripped.elf 0x201180
```

```js
const b = velk.open("tests/fixtures/metrics/struct_arrays.x86_64.O2.stripped.elf");
JSON.stringify(b.getFunction("0x201180").card().structureLayouts)
```

| Field | Meaning |
| --- | --- |
| `name` | Generated C structure tag. |
| `elementSize` | Observed array stride in bytes, or `null`. |
| `minimumSize` | End of the last observed field, without trailing padding. |
| `fields` | Access views with hexadecimal `offset`, C `type` and byte `size`. |
| `sourceFields`, `sourceSize` | Declared members and size; always `null` for inferred layouts. |

The card's `structures` field holds C declarations; those from debug information are kept
apart from inferred layouts.

## How layouts are inferred

Fixed offsets and access widths give the fields. Indexed accesses and pointer steps give a
stride, which does not prove the source element size. Direct pointer copies, calls, returns
and shared static addresses connect layouts across functions, and connected functions can
contribute different fields. Conflicting widths, overlaps, alignments or strides prevent
sharing, and unknown indirect calls connect nothing. Only pointers held in full 64-bit
registers are followed.

Fields are named after their hexadecimal offset, such as `f_c`. A tag describes the whole
access layout and stride, not a guessed class name; identical declarations are shared in
the C prelude. Members are unsigned unless a load extends the sign. Overlapping accesses
that fit one aligned cell can print as a union. None of these are claims about the source
declaration. Loop pointers into an array are written relative to the element start, so
loads and stores use field syntax, unless partial register accesses or a read before
definition prevent it. Unused fields, nested source types and unaccessed trailing bytes are
not inferred.

## Accuracy measurement

`tests/metrics.rs` compares stripped structure fixtures with their DWARF counterparts, and
`tests/golden/structure_accuracy.txt` records correct, wrong and missed field offsets,
widths, types and element sizes per configuration, with every disagreement by function and
offset. It scores direct non-bit-field members of structures that pointer parameters point
to; nested aggregates are not flattened, and source unions and by-value aggregates are not
scored. A missing layout or unknown stride counts as missed, an extra field as wrong, and a
signedness difference as a wrong type. Separate source metrics measure only `sourceFields`
and `sourceSize`, where unknown counts as missed.
