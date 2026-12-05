#!/bin/sh
# Mach-O objects need no macOS SDK, so this runs anywhere clang has the targets.
set -eu
cd "$(dirname "$0")/../.."
clang --target=arm64e-apple-macos27.0 -c tests/arm64e.s -o tests/fixtures/arm64e.o
# Use the same source for both slices, without host-dependent executable linking.
for arch in arm64 x86_64; do
    clang --target="$arch-apple-macos27.0" -O2 -fno-stack-protector -fno-vectorize -fno-slp-vectorize \
        -c tests/cases/c/arith_mixed.c -o "tests/fixtures/universal_$arch.o"
done
mkdir -p tests/universal
llvm-lipo -create tests/fixtures/universal_arm64.o tests/fixtures/universal_x86_64.o -output tests/universal/universal.o
