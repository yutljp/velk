# Automatic string recovery

String recovery runs loaded instructions through the IR interpreter. It observes calls that
receive a buffer pointer followed by a known integer byte length, and inline buffer writes
before a call that uses the buffer; decoder names play no part. Each result becomes a comment
with the text and the machine instruction address. When several calls have the same target, a
unique named buffer can identify the call; otherwise the comments follow the function, because
the printed code does not keep each call's instruction address. Comments do not replace
instructions, calls or data.

```sh
velk --strings app.elf --contains sample
velk -D app.elf case_xor
velk --strings app.elf --no-string-decoding
velk -D app.elf case_xor --no-string-decoding
```

The strings result keeps file-backed literals in `strings`. `decodedStrings` contains the
recovered `text`, `addr` (output buffer), `function` (containing function), `site` (decoder call
or later buffer use), `decoder`, `decoderName`, `stack`, `key` (the constant argument right
after a known length, when present), `encoding`, and `evidence` (parsing functions that received
pointers into the buffer). Stack and heap addresses refer to the emulator, not a running
process. `--contains` filters results by their decoded text.

`decodedConfigurations` contains decoded JSON or delimited key/value buffers with at least two
string or integer fields, when a tokenizing, integer-conversion or formatted-scan function also
receives a pointer into the buffer. Each has the same provenance fields, the consuming functions
in `evidence`, and `fields`; JSON object paths are flattened with dots, and arrays use indexed
paths. `velk::string_decoding::configurations` extracts these fields for other analyses,
including [indicator extraction](IOCS.md).

```js
const b = velk.open("app.elf");
b.strings({contains: "sample"}).decodedStrings;
```

```js
const b = velk.open("app.elf");
b.strings({decode: false}).decodedStrings;
```

```js
const b = velk.open("app.elf");
b.getFunction("case_xor").decompile({decodeStrings: false});
```

MCP clients use these JavaScript operations through `velk_run_script`, and `velk_read_api`
describes their fields and options.

## Acceptance and bounds

During recovery, registers and uninitialized stack or heap bytes are unknown, and loaded data
starts from its file image. Execution before a function's entry is not reconstructed. Unknown
control flow or input, unsupported instructions, traps, unhandled calls and limits stop
execution. A decoder result requires a normal return, writes confined to its argument buffers,
local stack and stack arguments, and known, unchanged return destinations. A completed decoder
call is recorded even if later instructions in its caller stop. Inline results are observed
before the buffer is passed to the next call, which is neither skipped nor guessed.

Text must have a known terminator, at least four characters and valid UTF-8 or little-endian
UTF-16, without control characters other than tab and line breaks. An unchanged zero byte (or
zero UTF-16 unit) right after the byte count can terminate the result. Writes past the
terminator within the output buffer reject the result. The bytes must have been transformed;
literal bytes assembled one by one on the stack also qualify when passed to `puts`, `strlen`,
`strcmp`, `strncmp` or `strcpy`, but plain byte copies do not.

Each function has a budget of 200000 statements, 64 KiB of written bytes, 200000 byte writes,
4096 bytes per output buffer and 64 results; the interpreter's code-size and call-depth limits
also apply, and the caller's deadline is checked. Results are cached per function. Budgets can
cause misses. Go calling conventions, unknown lengths, unterminated buffers and strings shorter
than four characters are left unchanged.

## Reproducible examples

`sh tests/scripts/make_string_decoding_fixtures.sh` builds the example functions in
`target/string-decoding-fixtures/`. Substitute `target/string-decoding-fixtures/x86_64.O0.elf`
for `app.elf` above. `cargo test --release --test string_decoding -- --test-threads 3 --nocapture`
compares recovered text with the source and native execution, reports found, wrong and missed
counts per style and architecture, and runs the examples on this page.
