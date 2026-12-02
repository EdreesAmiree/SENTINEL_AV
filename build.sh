#!/usr/bin/env bash
# SENTINEL - cross-compile recipe (Windows x64, static, no external DLLs).
# On Windows use CMakeLists.txt with MSVC or MinGW instead.
set -euo pipefail
cd "$(dirname "$0")"

CXX="${CXX:-x86_64-w64-mingw32-g++-posix}"
RC="${RC:-x86_64-w64-mingw32-windres}"
OUT="${OUT:-build}"
mkdir -p "$OUT"

echo "[1/3] compiling resources"
"$RC" -I resources -O coff resources/sentinel.rc "$OUT/sentinel.res"

echo "[2/3] compiling and linking (release x64)"
SRCS=$(find src -name '*.cpp' | sort)

LIBS="-lcomctl32 -lcomdlg32 -lole32 -loleaut32 -luuid -lshlwapi -lwintrust -lcrypt32 -lbcrypt \
-liphlpapi -lws2_32 -lpsapi -lwtsapi32 -ladvapi32 -lshell32 -luser32 -lgdi32 -lwinspool \
-ldwmapi -luxtheme -lversion -lmsimg32 -lmsi"

# shellcheck disable=SC2086
"$CXX" -std=c++20 -O2 -municode -mwindows -static \
    -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00 \
    -ffunction-sections -fdata-sections \
    $SRCS "$OUT/sentinel.res" -o "$OUT/SENTINEL.exe" \
    -Wl,--gc-sections -Wl,-s $LIBS

echo "[3/3] done"
ls -lh "$OUT/SENTINEL.exe"
