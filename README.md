<div align="center">

<img width="160" height="160" alt="vlk" src="https://github.com/user-attachments/assets/31a1c0c1-3ca4-4d9f-8d88-917cc43bd49e" />

# vlk

Turn machine code back into C that compiles.

[![CI](https://github.com/yutljp/vlk/actions/workflows/ci.yml/badge.svg)](https://github.com/yutljp/vlk/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/vlk.svg)](https://crates.io/crates/vlk)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/yutljp/vlk/badge)](https://scorecard.dev/viewer/?uri=github.com/yutljp/vlk)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

</div>

vlk is a decompiler: it reads executables and object files and prints C that computes the same
results as their machine code. You can use it from the command line, or let an LLM agent use it
through its JavaScript API and MCP server.

```c
int sum_until_zero(int *p, int n) {
    int64_t i;
    int32_t v3;
    int32_t v4;

    if (n <= 0) {
        return 0;
    }
    v3 = 0;
    for (i = 0; i < (uint32_t)n; i++) {
        v4 = p[i];
        if (v4 == 0) {
            break;
        }
        v3 += (v4 <= 0 ? 0 : v4);
    }
    return v3;
}
```

## Supported input

| Instruction set | ELF | PE | Mach-O |
| --- | :---: | :---: | :---: |
| x86-64 | ✓ | ✓ | ✓ |
| AArch64 | ✓ | ✓ | ✓ |
| x86-32 | ✓ | ✓ | |
| ARM32 (A32/T32, little-endian) | ✓ | | |
| MIPS32 (either byte order) | ✓ | | |
| RISC-V RV64GC (little-endian) | ✓ | | |

Headerless code and UPX-packed files are also accepted; see [input](docs/INPUT.md).

## Installing

vlk needs a stable Rust toolchain with edition 2024 support.

```bash
cargo install vlk
```

To build from the repository instead:

```bash
git checkout v0.3.0    # latest release; omit to build the development branch
cargo build --release --locked
```

The executable is then `target/release/vlk`.

## Usage

```bash
vlk --functions path/to/binary          # list functions
vlk --decompile path/to/binary main     # decompile one function
vlk --decompile path/to/binary          # decompile all functions
vlk --disasm    path/to/binary 0x1000   # disassemble
vlk --xrefs     path/to/binary main     # references to main
vlk --strings   path/to/binary          # strings with references
vlk --classes   path/to/binary          # C++ classes as JSON
```

`vlk --help` lists every operation and option, and the [command-line guide](docs/USAGE.md)
explains output formats, threads, scripts and the JSON server.

## Using vlk from an agent

`vlk --mcp` serves MCP over standard input and output. Register it with your MCP client as a
stdio server, giving the full path to the executable; a client configured with an `mcpServers`
JSON file takes:

```json
{
  "mcpServers": {
    "vlk": { "command": "/path/to/vlk", "args": ["--mcp"] }
  }
}
```

The agent calls `vlk_read_api` for the overview and worked examples, then writes short JavaScript
snippets for `vlk_run_script` that query the binary and return only what it needs:

```js
const b = vlk.open("/path/to/binary");
b.functions({ named: true }).slice(0, 5).map(f => ({ addr: f.addr, name: f.name }));
```

Scripts can also be run from the command line with `vlk --run script.js`; see the
[scripting API](src/script/api/index.md).

## Documentation

Using vlk

- [Command-line guide](docs/USAGE.md): operations, output formats, threads, scripts and the JSON server.
- [Scripting API](src/script/api/index.md): the JavaScript API used by scripts and MCP.
- [Input](docs/INPUT.md): headerless code and UPX-packed executables.
- [Instruction addresses](docs/INSTRUCTION_ADDRESSES.md): mapping printed C lines to instructions.
- [Saved analysis](docs/ANALYSIS_CACHE.md): the `<binary>.vlk-cache` file.
- [Program comparison](docs/COMPARISON.md): differences between two versions and copying annotations.

Recovered information

- [Function signatures](docs/CALLS.md): calling conventions, parameters and call targets.
- [Recovered structures](docs/STRUCTURES.md): field layouts from memory accesses.
- [Library signatures](docs/LIBRARY_SIGNATURES.md): names of statically linked library functions.
- [C++ classes and exception tables](docs/CPP_CLASSES.md)
- [Windows COM](docs/WINDOWS_COM.md): interface method calls and GUID names.
- [Go binaries](docs/GO.md): type descriptors and interface tables.
- [Automatic string recovery](docs/STRING_DECODING.md): strings built or decoded at run time.
- [API hashes](docs/API_HASHES.md): imports resolved by hashed names.
- [Indicator extraction](docs/IOCS.md): URLs, domains, addresses, paths and registry keys.

Simplification

- [Control-flow simplification](docs/CONTROL_FLOW.md): constant predicates and dispatch loops.
- [Expression simplification](docs/MBA.md): mixed bitwise and arithmetic expressions.

Queries and execution

- [Memory queries](docs/MEMORY.md): byte search, typed reads and standard constants.
- [Function similarity](docs/SIMILARITY.md)
- [Running loaded code](docs/EMULATION.md): emulation and unpacking.
- [Symbolic execution](docs/SYMBOLIC.md): inputs that reach an address.

Development

- [Architecture](docs/ARCHITECTURE.md)
- [Testing](docs/TESTING.md)
- [SMT checks](docs/SMT_RULES.md)

## License

vlk is licensed under MIT; see [LICENSE](LICENSE). The bundled library signatures contain
normalized machine code of the libraries they identify and keep those libraries' licenses; see
[library signature licenses](docs/LIBRARY_SIGNATURES.md#licenses).
