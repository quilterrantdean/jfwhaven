#!/usr/bin/env bash
# Cross-compile JFWitchaven for Windows XP 32-bit (x86 / NT 5.1)
# tuned for Intel Pentium 4 HT Prescott (NetBurst, SSE/SSE2/SSE3).
#
# Configurable environment variables:
#   USE_POLYMOST=1|0        Enable Polymost renderer (default: 1)
#   USE_OPENGL=1|0          Enable OpenGL 2.0/2.1 support (default: 1)
#   RELEASE=1|0             Optimized release build vs debug build (default: 1)
#   STRIP_BINARIES=1|0      Strip debug symbols from release .exe files (default: 1)
#   VERIFY_XP=1|0           Run PE32/XP-import/Prescott-ISA verifier (default: 1)
#   CLEAN=1|0               Clean previous build artifacts before building (default: 0)
#   JOBS=<n>                Parallel make jobs (default: nproc)
#   MINGW_PREFIX=<triple>   MinGW target triple (default: i686-w64-mingw32)
#   HOSTCC=<cc>             Host C compiler (default: gcc)
#   HOSTCXX=<cxx>           Host C++ compiler for jfbuild/tools/bin2c (default: g++)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

USE_POLYMOST="${USE_POLYMOST:-1}"
USE_OPENGL="${USE_OPENGL:-1}"
RELEASE="${RELEASE:-1}"
STRIP_BINARIES="${STRIP_BINARIES:-1}"
VERIFY_XP="${VERIFY_XP:-1}"
CLEAN="${CLEAN:-0}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 2)}"
MINGW_PREFIX="${MINGW_PREFIX:-i686-w64-mingw32}"
HOSTCC="${HOSTCC:-gcc}"
HOSTCXX="${HOSTCXX:-g++}"

# Prefer the win32 thread-model compiler so binaries do not depend on libwinpthread-1.dll.
if [ -z "${CC:-}" ]; then
    if command -v "${MINGW_PREFIX}-gcc-win32" >/dev/null 2>&1; then
        CC="${MINGW_PREFIX}-gcc-win32"
    else
        CC="${MINGW_PREFIX}-gcc"
    fi
fi
if [ -z "${CXX:-}" ]; then
    if command -v "${MINGW_PREFIX}-g++-win32" >/dev/null 2>&1; then
        CXX="${MINGW_PREFIX}-g++-win32"
    else
        CXX="${MINGW_PREFIX}-g++"
    fi
fi

AR="${AR:-${MINGW_PREFIX}-ar}"
RANLIB="${RANLIB:-${MINGW_PREFIX}-ranlib}"
WINDRES="${WINDRES:-${MINGW_PREFIX}-windres}"
STRIP="${STRIP:-${MINGW_PREFIX}-strip}"
OBJDUMP="${OBJDUMP:-${MINGW_PREFIX}-objdump}"

for tool in "${CC}" "${CXX}" "${AR}" "${RANLIB}" "${WINDRES}" "${HOSTCXX}" make; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "error: required tool not found in PATH: ${tool}" >&2
        exit 1
    fi
done

echo "=== Toolchain ==="
"${CC}" --version | head -n 1
THREAD_MODEL="$("${CC}" -v 2>&1 | sed -n 's/^Thread model: //p')"
echo "Target machine: $("${CC}" -dumpmachine) | Thread model: ${THREAD_MODEL:-unknown}"
if [ "${THREAD_MODEL:-}" != "win32" ]; then
    echo "warning: compiler thread model is '${THREAD_MODEL:-unknown}' (expected 'win32' to avoid libwinpthread-1.dll)" >&2
fi
if "${CC}" -dM -E - < /dev/null | grep -q '__UCRT__'; then
    echo "error: ${CC} targets UCRT, which is not available on stock Windows XP. Install an MSVCRT MinGW-w64 toolchain." >&2
    exit 1
fi

echo "=== Submodules ==="
if [ ! -f jfbuild/Makefile ] || [ ! -f jfaudiolib/Makefile ]; then
    if ! git submodule update --init --recursive; then
        echo "Relative submodule URLs unavailable (fork checkout); falling back to upstream jonof repositories..."
        git -c submodule.jfbuild.url=https://github.com/jonof/jfbuild.git \
            -c submodule.jfaudiolib.url=https://github.com/jonof/jfaudiolib.git \
            submodule update --init --recursive
    fi
fi

echo "=== Applying Windows XP compatibility patch to jfbuild ==="
PATCH_FILE="${ROOT_DIR}/patches/jfbuild-winxp.patch"
if git -C jfbuild apply --reverse --check "${PATCH_FILE}" >/dev/null 2>&1; then
    echo "jfbuild-winxp.patch already applied."
else
    git -C jfbuild apply --check "${PATCH_FILE}"
    git -C jfbuild apply "${PATCH_FILE}"
    echo "Applied patches/jfbuild-winxp.patch."
fi

# Target Windows XP 32-bit (NT 5.1) + Intel Pentium 4 HT Prescott (NetBurst, SSE3):
# - _WIN32_WINNT=0x0501 / WINVER=0x0501: restrict Win32 headers to Windows XP APIs
# - _WIN32_IE=0x0600: Windows XP IE6 / ComCtl32 v6 features (SysLink, visual styles)
# - NO_XAUDIO2: skip Vista+/Win7+ XAudio2 driver and use DirectSound / WinMM directly on XP
# - SQUISH_USE_SSE=2: enable SSE2 acceleration in libsquish (safe with -mstackrealign)
# - -march=prescott -mtune=prescott: schedule for P4 Prescott 31-stage pipeline + SSE/SSE2/SSE3 (FISTTP, etc.)
# - -mfpmath=sse: avoid slow x87 FPU stack transitions and use scalar SSE/SSE2
# - -mstackrealign: realign 4-byte-aligned Windows XP Win32 callback stacks to 16 bytes for aligned SSE ops
# - USE_ASM=0: pure C renderer avoids a.nasm self-modifying-code Trace Cache flushes on Prescott
# - -static-libgcc -static-libstdc++: standalone executables without external MinGW runtime DLLs
# - PE OS & Subsystem version 5.01: required for the Windows XP loader to execute the PE32 image
XP_CPPFLAGS="-DWINVER=0x0501 -D_WIN32_WINNT=0x0501 -D_WIN32_IE=0x0600 -DNO_XAUDIO2 -DSQUISH_USE_SSE=2"
if [ "${RELEASE}" != "0" ]; then
    OPT_FLAGS="-O3 -fomit-frame-pointer"
else
    OPT_FLAGS="-Og -g"
fi
CPU_FLAGS="-march=prescott -mtune=prescott -mfpmath=sse -mstackrealign -fno-strict-aliasing -fno-aggressive-loop-optimizations -ffunction-sections -fdata-sections"
XP_CFLAGS="${OPT_FLAGS} ${CPU_FLAGS}"
XP_CXXFLAGS="${OPT_FLAGS} ${CPU_FLAGS}"
XP_LDFLAGS="-static-libgcc -static-libstdc++ -Wl,--gc-sections -Wl,--subsystem,windows:5.01 -Wl,--major-os-version,5,--minor-os-version,1,--major-subsystem-version,5,--minor-subsystem-version,1"
RC_CMD="${WINDRES} -F pe-i386 --preprocessor=${CC} --preprocessor-arg=-E --preprocessor-arg=-xc-header --preprocessor-arg=-DRC_INVOKED -DWINVER=0x0501 -D_WIN32_WINNT=0x0501 -D_WIN32_IE=0x0600"

MAKE_ARGS=(
    "HOSTCC=${HOSTCC}"
    "HOSTCXX=${HOSTCXX}"
    "HOSTCXXFLAGS=-O2"
    "CC=${CC}"
    "CXX=${CXX}"
    "AR=${AR}"
    "RANLIB=${RANLIB}"
    "RC=${RC_CMD}"
    "USE_POLYMOST=${USE_POLYMOST}"
    "USE_OPENGL=${USE_OPENGL}"
    "USE_ASM=0"
    "RELEASE=${RELEASE}"
    "CPPFLAGS=${XP_CPPFLAGS}"
    "CFLAGS=${XP_CFLAGS}"
    "CXXFLAGS=${XP_CXXFLAGS}"
    "LDFLAGS=${XP_LDFLAGS}"
)

if [ "${CLEAN}" = "1" ]; then
    echo "=== Cleaning previous build outputs ==="
    make "${MAKE_ARGS[@]}" veryclean || true
fi

echo "=== Building jfbuild (USE_POLYMOST=${USE_POLYMOST} USE_OPENGL=${USE_OPENGL} RELEASE=${RELEASE}) ==="
make -C jfbuild -j"${JOBS}" "${MAKE_ARGS[@]}" libs

echo "=== Building jfaudiolib ==="
make -C jfaudiolib -j"${JOBS}" \
    "CC=${CC}" \
    "AR=${AR}" \
    "CPPFLAGS=${XP_CPPFLAGS}" \
    "CFLAGS=${XP_CFLAGS}" \
    libjfaudiolib.a

echo "=== Building whaven.exe and build.exe ==="
make -j"${JOBS}" "${MAKE_ARGS[@]}" whaven.exe build.exe

if [ "${RELEASE}" != "0" ] && [ "${STRIP_BINARIES}" = "1" ]; then
    echo "=== Stripping release binaries ==="
    "${STRIP}" --strip-all whaven.exe build.exe
fi

ls -lh whaven.exe build.exe

if [ "${VERIFY_XP}" = "1" ]; then
    echo "=== Verifying Windows XP 32-bit & Pentium 4 Prescott compatibility ==="
    VERIFY_ARGS=()
    if command -v "${OBJDUMP}" >/dev/null 2>&1; then
        VERIFY_ARGS+=(--objdump "${OBJDUMP}")
    fi
    python3 "${ROOT_DIR}/tools/verify-winxp-pe.py" "${VERIFY_ARGS[@]}" whaven.exe build.exe
fi
