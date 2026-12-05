#!/usr/bin/env bash
# Build the checked-in test fixtures from tests/cases/ into tests/fixtures/,
# tests/raw_fixtures/, tests/data/, tests/metadata/ and tests/universal/.
# Run it only in the reference container, so every machine tests the same bytes:
#
#   docker compose run --rm fixtures
#
# Every tool is required; a missing one is an error, not a skip.
# The scripts that the tests run themselves, which build into target/, are not
# called here.
set -euo pipefail
cd "$(dirname "$0")/../.."

ROOT=$(pwd)
OUT=tests/fixtures
CASES=tests/cases

require() {
  command -v "$1" >/dev/null || { echo "error: $1 not found" >&2; exit 1; }
}

# Each fixture group is built with the clang it was first built with, so that
# a rebuild from unchanged sources gives the same bytes: Ubuntu's clang 18
# unless a group says otherwise, or clang 21 or 23 from apt.llvm.org.
LLVM18=/usr/lib/llvm-18/bin
LLVM21=/usr/lib/llvm-21/bin
LLVM23=/usr/lib/llvm-23/bin
export PATH="$LLVM18:$PATH"
for tool in clang clang++ gcc strip ld.lld lld-link ld64.lld llvm-strip llvm-objcopy llvm-lipo rustc go strings uv upx \
    x86_64-w64-mingw32-gcc i686-w64-mingw32-gcc aarch64-linux-gnu-gcc "$LLVM21/clang" "$LLVM23/clang" /opt/go-newer/bin/go; do
  require "$tool"
done

# Kept: compilers/, built by make_compiler_fixtures.sh in its own image, and
# Mach-O executables and libraries linked against the macOS SDK's libraries,
# built on macOS: the Objective-C fixtures (make_objc_fixtures.sh), the AArch64
# Rust fixtures (make_arm64_lang_fixtures.sh), the Mach-O type library fixtures
# (make_type_library_fixtures.sh) and the Mach-O C++ libraries
# (make_cpp_fixtures.sh).
mkdir -p target
kept=target/fixtures-kept
rm -rf "$kept"
mkdir -p "$kept/cpp"
( cd "$OUT"
  for file in compilers objc_* rust_demo_arm64 rust_probe_arm64 rust_probe_arm64_stripped arm64_lang_toolchain.txt \
      type_library_arm64 type_library_x86_64 cpp/rtti.debug.dylib cpp/rtti.stripped.dylib; do
    if [ -e "$file" ]; then mv "$file" "$ROOT/$kept/$file"; fi
  done )
rm -rf "$OUT"
mv "$kept" "$OUT"
mkdir -p "$OUT/metrics"

# Build paths must not reach the fixtures.
CC=(clang "-ffile-prefix-map=$ROOT=.")
CXX=(clang++ "-ffile-prefix-map=$ROOT=.")
# The Rust fixtures keep the Rust they were built with; the image installs it.
RUSTC=(rustc +1.98.1 "--remap-path-prefix=$ROOT=.")
A64=--target=aarch64-unknown-linux-gnu
X64=--target=x86_64-unknown-linux-gnu

# PE64 without a C runtime; the timestamp options keep the output reproducible.
"${CC[@]}" --target=x86_64-pc-windows-msvc -ffreestanding -mno-incremental-linker-compatible -O2 -c "$CASES/c/pe64.c" -o "$OUT/pe64.obj"
lld-link /out:"$OUT/pe64.exe" /entry:entry /nodefaultlib /subsystem:console /Brepro \
  /export:reg_add /export:reg_mul /export:reg_sign /export:reg_max \
  /export:reg_negative /export:reg_abs /export:msg_first /export:reg_div \
  /export:reg_mod "$OUT/pe64.obj"
rm -f "$OUT/pe64.lib" "$OUT/pe64.exp"

PATH="$LLVM21:$PATH" bash tests/scripts/make_control_flow_fixtures.sh

# Basic objects.
"${CC[@]}" $A64 -O2 -c "$CASES/c/arith_mixed.c" -o "$OUT/arm64.o"
"${CC[@]}" $A64 -O2 -c "$CASES/c/divmod_a64.c" -o "$OUT/arm64_div.o"
"${CC[@]}" $A64 -O2 -c "$CASES/c/alt_names.c" -o "$OUT/alt.o"
"${CC[@]}" $X64 -O2 -c "$CASES/c/divmod_x64.c" -o "$OUT/x64_div.o"

# Stack-array loops with constant frame boundaries, built with clang 23.
CC23=("$LLVM23/clang" "-ffile-prefix-map=$ROOT=.")
"${CC23[@]}" $X64 -O2 -fno-unroll-loops -fno-vectorize -c "$CASES/c/frame_bounds.c" -o "$OUT/frame_bounds_x64.o"
"${CC23[@]}" $A64 -O2 -fno-unroll-loops -fno-vectorize -c "$CASES/c/frame_bounds.c" -o "$OUT/frame_bounds_a64.o"

# Mach-O objects; executables would need a macOS SDK.
"${CC[@]}" --target=x86_64-apple-macos13 -O2 -c "$CASES/c/divmod_x64.c" -o "$OUT/x64_div_macho.o"
"${CC[@]}" --target=arm64-apple-macos13 -O2 -c "$CASES/c/arith_mixed.c" -o "$OUT/arm64_macho.o"

# Loops at -O2 and -O0.
"${CC[@]}" $A64 -O2 -c "$CASES/c/loops.c" -o "$OUT/arm64_loops.o"
"${CC[@]}" $A64 -O0 -c "$CASES/c/loops.c" -o "$OUT/arm64_loops0.o"
"${CC[@]}" $X64 -O2 -c "$CASES/c/loops.c" -o "$OUT/x64_loops.o"

# Linked ELF: string references, value-table switch, jump table.
for case in strings switch_value_table switch_jumptable; do
  "${CC[@]}" $A64 -O2 -c "$CASES/c/$case.c" -o "$OUT/$case.o"
done
ld.lld -m aarch64elf -e pick -o "$OUT/arm64_linked.elf" "$OUT/strings.o"
ld.lld -m aarch64elf -e dispatch -o "$OUT/arm64_switch.elf" "$OUT/switch_value_table.o"
ld.lld -m aarch64elf -e d7 -o "$OUT/arm64_jumptable.elf" "$OUT/switch_jumptable.o"
"${CC[@]}" $X64 -O2 -c "$CASES/c/switch_jumptable.c" -o "$OUT/switch_jumptable_x64.o"

# Function addresses used as values, resolved by linking.
"${CC[@]}" $A64 -O2 -c "$CASES/c/calls.c" -o "$OUT/calls_a64.o"
ld.lld -m aarch64elf -e pick_op -o "$OUT/calls_a64.elf" "$OUT/calls_a64.o"

# A shared library: dynamic relocations number the dynamic symbols.
"${CC[@]}" $X64 -O1 -fPIC -c "$CASES/c/shared_pointers.c" -o "$OUT/shared_pointers_x64.o"
ld.lld -shared -o "$OUT/shared_pointers_x64.so" "$OUT/shared_pointers_x64.o"
rm "$OUT/shared_pointers_x64.o"

# DWARF names, types and members, and the same image without symbols.
"${CC[@]}" -g $A64 -O2 -c "$CASES/c/arith_mixed.c" -o "$OUT/arm64_debug.o"
ld.lld -m aarch64elf -e sum3 -o "$OUT/arm64_debug.elf" "$OUT/arm64_debug.o"
llvm-objcopy --remove-section=.symtab --remove-section=.strtab \
  "$OUT/arm64_debug.elf" "$OUT/arm64_debug_stripped.elf"

for isa in a64 x64; do
  target=$A64; emulation=aarch64elf
  [ "$isa" = x64 ] && target=$X64 && emulation=elf_x86_64
  "${CC[@]}" -g $target -O0 -c "$CASES/dwarf/member_types.c" -o "$OUT/member_types_$isa.o"
  ld.lld -m "$emulation" -e read_outer -o "$OUT/member_types_$isa.elf" "$OUT/member_types_$isa.o"
  rm "$OUT/member_types_$isa.o"
done

# Stripped objects: function discovery after returns, tail calls and indirect tail calls.
llvm-strip -s "$OUT/arm64_loops.o" -o "$OUT/arm64_loops_stripped.o"
llvm-strip -s "$OUT/x64_loops.o" -o "$OUT/x64_loops_stripped.o"
for case in tail_calls tail_indirect; do
  "${CC[@]}" $A64 -O2 -c "$CASES/c/$case.c" -o "$OUT/$case.o"
  llvm-strip -s "$OUT/$case.o" -o "$OUT/${case}_stripped.o"
done

# Difficulty ladder. L4 uses -O1 because -O2 vectorizes its loops.
for case in l0_arith l1_branch l2_loop l6_abi; do
  "${CC[@]}" $A64 -O2 -c "$CASES/c/$case.c" -o "$OUT/${case}_a64.o"
  "${CC[@]}" $X64 -O2 -c "$CASES/c/$case.c" -o "$OUT/${case}_x64.o"
done
mkdir -p tests/raw_fixtures
for isa in a64 x64; do
  llvm-strip --strip-debug "$OUT/l0_arith_$isa.o" -o "tests/raw_fixtures/l0_arith_$isa.nodebug.o"
done
"${CC[@]}" $A64 -O1 -c "$CASES/c/l4_memory.c" -o "$OUT/l4_memory_a64.o"
"${CC[@]}" $X64 -O1 -c "$CASES/c/l4_memory.c" -o "$OUT/l4_memory_x64.o"
"${CC[@]}" $A64 -O2 -c "$CASES/c/l5_switch.c" -o "$OUT/l5_switch.o"
ld.lld -m aarch64elf -e dense -o "$OUT/l5_switch.elf" "$OUT/l5_switch.o"

# Go function names from pclntab.
for case in add probe; do
  name=go_probe; [ "$case" = add ] && name=go_stripped
  ( cd "$CASES/go" && GO111MODULE=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
      go build -trimpath -ldflags "-s -w" -o "$ROOT/$OUT/$name" "$case.go" )
done

# Rust and C++ demangling.
"${RUSTC[@]}" -O --crate-name rust_demo -o "$OUT/rust_demo" "$CASES/rust/add.rs"
# GCC moves unlikely paths into cold fragments with frame descriptions of their own.
gcc "-ffile-prefix-map=$ROOT=." -O2 -o "$OUT/cold_gcc" "$CASES/gcc/cold.c"
strip -s "$OUT/cold_gcc" -o "$OUT/cold_gcc_stripped"

"${RUSTC[@]}" -O --crate-name rust_probe -o "$OUT/rust_probe" "$CASES/rust/probe.rs"
llvm-strip -s "$OUT/rust_probe" -o "$OUT/rust_probe_stripped"
bash tests/scripts/make_arm64_lang_fixtures.sh
"${CXX[@]}" $A64 -O2 -c "$CASES/cpp/namespace.cpp" -o "$OUT/cpp_demo.o"
"${CXX[@]}" $A64 -O2 -c "$CASES/cpp/classes.cpp" -o "$OUT/cpp_classes_a64.o"
"${CXX[@]}" $X64 -O2 -c "$CASES/cpp/classes.cpp" -o "$OUT/cpp_classes_x64.o"
# Virtual calls, linked so the tables hold the functions' addresses, and
# without symbols, where the tables are found from the code alone.
for isa in a64 x64; do
  target=$A64; emulation=aarch64elf
  [ "$isa" = x64 ] && target=$X64 && emulation=elf_x86_64
  "${CXX[@]}" $target -O2 -fno-rtti -fno-exceptions -c "$CASES/cpp/virtual.cpp" -o "$OUT/cpp_virtual_$isa.o"
  ld.lld -m "$emulation" -e _Z11square_areai -o "$OUT/cpp_virtual_$isa.elf" "$OUT/cpp_virtual_$isa.o"
  rm "$OUT/cpp_virtual_$isa.o"
  llvm-strip -s "$OUT/cpp_virtual_$isa.elf" -o "$OUT/cpp_virtual_${isa}_stripped.elf"
done

# Ground truth for the recovery metrics: each C case linked with debug info,
# so the DWARF is relocated, and the same executable without symbols or debug
# info, for both ISAs at -O0 and -O2.
for source in "$CASES"/c/*.c; do
  case=$(basename "$source" .c)
  case "$case" in pe64 | shared_pointers | crt_windows | frame_bounds | instruction_addresses | type_library*) continue ;; esac
  for isa in aarch64 x86_64; do
    emulation=aarch64elf; [ "$isa" = x86_64 ] && emulation=elf_x86_64
    for opt in O0 O2; do
      base="$OUT/metrics/$case.$isa.$opt"
      "${CC[@]}" -g "--target=$isa-unknown-linux-gnu" "-$opt" -fno-inline -c "$source" -o "$base.o"
      ld.lld -m "$emulation" --entry=0 --unresolved-symbols=ignore-all -o "$base.debug.elf" "$base.o"
      rm "$base.o"
      llvm-objcopy --strip-all "$base.debug.elf" "$base.stripped.elf"
    done
  done
done

sh tests/scripts/make_type_library_fixtures.sh linux
sh tests/scripts/make_com_fixtures.sh
sh tests/scripts/make_inline_function_fixtures.sh

PATH="$LLVM21:$PATH" bash tests/scripts/make_cpp32_fixtures.sh
PATH="$LLVM21:$PATH" bash tests/scripts/make_chained_fixtures.sh
PATH="$LLVM21:$PATH" sh tests/scripts/make_string_function_fixtures.sh
PATH="$LLVM21:$PATH" bash tests/scripts/make_upx_fixtures.sh tests/data/upx

PATH="$LLVM23:$PATH" bash tests/scripts/make_i386_fixtures.sh
PATH="$LLVM23:$PATH" bash tests/scripts/make_pe_fixtures.sh
PATH="$LLVM23:$PATH" sh tests/scripts/make_arm32_fixtures.sh
PATH="$LLVM23:$PATH" sh tests/scripts/make_mips32_fixtures.sh
PATH="$LLVM23:$PATH" sh tests/scripts/make_riscv64_fixtures.sh
PATH="$LLVM23:$PATH" bash tests/scripts/make_seh_fixtures.sh
PATH="$LLVM23:$PATH" bash tests/scripts/make_cpp_fixtures.sh
PATH="$LLVM23:$PATH" sh tests/scripts/make_codeview.sh
PATH="$LLVM23:$PATH" sh tests/scripts/make_memory_fixtures.sh
PATH="$LLVM23:$PATH" sh tests/scripts/make_macos_native_fixtures.sh

{
  echo "uname: $(uname -srm)"
  clang --version | head -1
  gcc --version | head -1
  ld.lld --version | head -1
  x86_64-w64-mingw32-gcc --version | head -1
  rustc +1.98.1 --version
  go version
  /opt/go-newer/bin/go version
  "$LLVM21/clang" --version | head -1
  "$LLVM23/clang" --version | head -1
  upx --version | head -1
} > "$OUT/toolchain.txt"

# Refuse to keep fixtures that mention the build machine.
built=("$OUT" tests/raw_fixtures tests/data/byte_search tests/data/inline_functions tests/data/string_functions
  tests/data/upx tests/metadata tests/universal)
leaks=$(grep -rlaF -e "$ROOT" -e "$HOME" "${built[@]}" || true)
if [ -n "$leaks" ]; then
  echo "error: build paths found in:" >&2
  echo "$leaks" >&2
  exit 1
fi
echo "fixtures: $(find "$OUT" -type f | wc -l | tr -d ' ') files in $OUT"
