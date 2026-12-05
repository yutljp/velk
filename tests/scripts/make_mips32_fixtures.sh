#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
OUT="$ROOT/tests/fixtures/mips32"
mkdir -p "$OUT"
# -mmadd4 names the upstream default, which Debian's clang turns off.
for source in "$ROOT"/tests/cases/c/*.c; do
    name=$(basename "$source" .c)
    case "$name" in pe64 | shared_pointers | crt_windows | type_library*) continue ;; esac
    for optimization in O0 O2; do
        base="$OUT/$name.$optimization"
        clang --target=mipsel-linux-gnu -march=mips32r2 -mhard-float -mmadd4 "-$optimization" -g -fno-inline "-ffile-prefix-map=$ROOT=." -c "$source" -o "$base.o"
        ld.lld -m elf32ltsmip --entry=0 --unresolved-symbols=ignore-all -o "$base.elf" "$base.o"
        rm "$base.o"
    done
    llvm-strip --strip-debug "$OUT/$name.O2.elf" -o "$OUT/$name.O2.nodebug.elf"
done
for name in calls memory; do
    clang --target=mipsel-linux-gnu -march=mips32r2 -mhard-float -mmadd4 -O2 -fno-inline "-ffile-prefix-map=$ROOT=." -c "$ROOT/tests/cases/c/$name.c" -o "$OUT/$name.O2.o"
done
clang --target=mipsel-linux-gnu -march=mips32r2 -mhard-float -mmadd4 -O2 -fPIC -fno-inline -c "$ROOT/tests/cases/riscv64/imports.c" -o "$OUT/imports.o"
ld.lld -m elf32ltsmip -shared -o "$OUT/imports.O2.stripped.so" "$OUT/imports.o"
llvm-strip --strip-all "$OUT/imports.O2.stripped.so"
rm "$OUT/imports.o"
# The same with the most significant byte of a word first.
BIG="$ROOT/tests/fixtures/mips32be"
mkdir -p "$BIG"
for source in "$ROOT"/tests/cases/c/*.c; do
    name=$(basename "$source" .c)
    case "$name" in pe64 | shared_pointers | crt_windows | type_library*) continue ;; esac
    for optimization in O0 O2; do
        base="$BIG/$name.$optimization"
        clang --target=mips-linux-gnu -march=mips32r2 -mhard-float -mmadd4 "-$optimization" -g -fno-inline "-ffile-prefix-map=$ROOT=." -c "$source" -o "$base.o"
        ld.lld -m elf32btsmip --entry=0 --unresolved-symbols=ignore-all -o "$base.elf" "$base.o"
        rm "$base.o"
    done
    llvm-strip --strip-debug "$BIG/$name.O2.elf" -o "$BIG/$name.O2.nodebug.elf"
done
for name in calls memory; do
    clang --target=mips-linux-gnu -march=mips32r2 -mhard-float -mmadd4 -O2 -fno-inline "-ffile-prefix-map=$ROOT=." -c "$ROOT/tests/cases/c/$name.c" -o "$BIG/$name.O2.o"
done
clang --target=mips-linux-gnu -march=mips32r2 -mhard-float -mmadd4 -O2 -fPIC -fno-inline -c "$ROOT/tests/cases/riscv64/imports.c" -o "$BIG/imports.o"
ld.lld -m elf32btsmip -shared -o "$BIG/imports.O2.stripped.so" "$BIG/imports.o"
llvm-strip --strip-all "$BIG/imports.O2.stripped.so"
rm "$BIG/imports.o"
clang --version | head -1 > "$OUT/toolchain.txt"
ld.lld --version | head -1 >> "$OUT/toolchain.txt"
