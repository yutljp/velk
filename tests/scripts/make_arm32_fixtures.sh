#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
OUT="$ROOT/tests/fixtures/arm32"
mkdir -p "$OUT"
for source in "$ROOT"/tests/cases/c/*.c; do
    name=$(basename "$source" .c)
    case "$name" in pe64 | shared_pointers | crt_windows | frame_bounds | instruction_addresses | type_library*) continue ;; esac
    for mode in arm thumb; do
        # Debian's clang defaults to VFPv3-D16 without NEON; name the upstream default.
        target=armv7a-linux-gnueabihf fpu=-mfpu=neon
        [ "$mode" = arm ] || { target=thumbv7m-none-eabi; fpu=; }
        for optimization in O0 O2; do
            base="$OUT/$name.$mode.$optimization"
            clang "--target=$target" $fpu "-$optimization" -g -fno-inline "-ffile-prefix-map=$ROOT=." -c "$source" -o "$base.o"
            ld.lld -m armelf --entry=0 --unresolved-symbols=ignore-all -o "$base.elf" "$base.o"
            rm "$base.o"
        done
    done
done
mkdir -p "$ROOT/tests/raw_fixtures"
for mode in arm thumb; do
    llvm-strip --strip-debug "$OUT/l0_arith.$mode.O2.elf" -o "$ROOT/tests/raw_fixtures/l0_arith.$mode.O2.nodebug.elf"
done
clang --version | head -1 > "$OUT/toolchain.txt"
ld.lld --version | head -1 >> "$OUT/toolchain.txt"
