# Raw bytes and packed executables

velk recognizes ELF, PE and Mach-O files by their headers. This page covers code without a
recognized header and UPX-packed executables. Other packed Linux ELF and Windows PE files can be
unpacked by bounded emulation; see [running loaded code](EMULATION.md).

## Headerless code

Specify the instruction set and load address explicitly:

```sh
velk -D --raw-arch x86_64 --load-address 0x7000 code.bin 0x7000
```

`--raw-arch` accepts `x86_64`, `i386`, `aarch64`, `arm32` (A32), `thumb` (T32), `riscv64`
(RV64GC) and `mips32` (MIPS32). The file must have no recognized object header. Its bytes occupy
one readable, executable region named `raw`, starting at `--load-address`. Repeat
`--entry ADDRESS` to supply function entries; without entries, the load address is the entry.
Prologue discovery also runs. ARM entries with bit zero set select Thumb. ARM, AArch64, RISC-V
and MIPS load addresses must be instruction-aligned, and a 32-bit mapping must fit the 32-bit
address space.

The default byte order is little endian; `--raw-byte-order big` is accepted only for `mips32`.
Calling conventions are System V on x86-64, cdecl on i386, AAPCS64 on AArch64, AAPCS32 on
ARM32 and Thumb, LP64D on RISC-V, and o32 on MIPS. No operating system or import table is
inferred, so relocations and external code and data must already be resolved in the image.

Scripts use the same options through `velk.open`:

```js
const b = velk.open("code.bin", {
  raw: {arch: "x86_64", base: "0x7000"}
});
b.getFunction("0x7000").decompile();
```

`raw.entries` is an optional array of addresses, and `raw.byteOrder` defaults to `"little"`.
Use strings for addresses beyond JavaScript's exact integer range. Strings, search,
cross-references, memory reads and emulation use the region's virtual addresses. Emulation
stops with a memory error on writes to the raw region, so use the emulated heap or stack for
mutable buffers. Function annotations save the raw mapping in the project file, so the project
reopens without repeating the options; an explicit mapping that differs from the project's
fails.

MCP clients can run the JavaScript example with `velk_run_script`. `velk_emulate` also accepts a
`raw` object alongside `path`, `start` and `options`.

## UPX recovery

Opening a recognized UPX ELF or PE file first uses velk's built-in decoder; the input executable
is never run. The decoder supports:

- methods NRV2B, NRV2D, NRV2E and LZMA (with UPX properties `1a 03`);
- x86-64, i386, AArch64 and little-endian ARM32 ELF, and x86-64 and i386 PE;
- branch filters `0x26`, `0x46`, `0x49`, `0x50` (ARM) and `0x52` (AArch64), and unfiltered
  blocks; x86 branch-filter ranges are limited to 16 MiB.

ELF recovery restores the stored program headers, load segments, gaps and remaining file bytes;
it requires ordered, non-overlapping load segments with the headers in the first segment. PE
recovery restores the original headers, sections and entry point, rebuilds named and ordinal
imports, and restores HIGHLOW or DIR64 base relocations. It clears the debug and IAT directory
entries and rebuilds imports with zero hints and no separate lookup table.

Other header layouts, methods, filters or LZMA properties, and PE resources, TLS, load
configuration, bound or delayed imports, CLR metadata, file overlays and other relocation
encodings, fall back to `upx -d` from PATH. The fallback runs on Linux and macOS with a
five-second CPU limit, a ten-second elapsed limit, core dumps disabled and a 512 MiB memory
limit. Input and recovered files are limited to 128 MiB. Malformed sizes, truncated blocks and
checksum mismatches return errors, and no partial file is returned. The output must parse as the
same executable format with an entry point before normal loading begins.

Detection uses identification markers and known ELF and PE header structures, so it survives
replaced `UPX!` markers and renamed PE sections, but not changed format fields. Other packers
are not decoded. The CLI reports the packer, the release version when present, and the decoder
on standard error. Scripts expose the same information in `b.packing`, which is null for
ordinary inputs.

Save the recovered executable while analyzing it:

```sh
velk -D --save-unpacked recovered.exe packed.exe add3
```

```js
const b = velk.open("packed.exe");
b.saveUnpacked("recovered.exe");
b.getFunction("add3").decompile();
```

Saving requires a successful recovery and a destination that does not exist. The saved bytes are
the complete decoder output before analysis relocations.

The fixtures in `tests/data/upx` cover all four methods on every listed format and architecture,
PE imports and relocations, and branch filters. Their recovered bytes are compared with
`upx -d` output, and the ELF ones also with the original files. Rebuild them with
`bash tests/scripts/make_upx_fixtures.sh OUTPUT_DIRECTORY`. Further packing tests need UPX on
PATH and check the CLI, JavaScript, MCP, saved files and compiled printed C.
