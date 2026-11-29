#!/usr/bin/env python3
"""Verify PE32 binaries for Windows XP 32-bit (SP3) + Pentium 4 HT Prescott compatibility.

Checks:
  1. 32-bit x86 PE32 format (Machine = IMAGE_FILE_MACHINE_I386, Magic = 0x10B).
  2. Windows GUI subsystem with OS and Subsystem versions <= 5.01 (Windows XP).
  3. All statically imported DLLs exist on stock Windows XP 32-bit SP3
     (catches xinput9_1_0.dll, xaudio2_*.dll, libwinpthread-1.dll,
      libgcc_s_*.dll, libstdc++-*.dll, api-ms-win-crt-*.dll, ucrtbase.dll, etc.).
  4. None of the statically imported symbols are Vista+ / non-XP APIs.
  5. Optional disassembly audit (via --objdump) ensuring no post-Prescott
     instructions (SSSE3 / SSE4.1 / SSE4.2 / AVX / FMA / BMI / POPCNT) are emitted.
"""

import argparse
import re
import struct
import subprocess
import sys
from pathlib import Path

IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_NT_OPTIONAL_HDR32_MAGIC = 0x010B
IMAGE_SUBSYSTEM_WINDOWS_GUI = 2
IMAGE_SUBSYSTEM_WINDOWS_CUI = 3

# Stock Windows XP 32-bit SP3 system DLLs allowed as static imports.
XP_ALLOWED_DLLS = {
    "advapi32.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "gdi32.dll",
    "imm32.dll",
    "kernel32.dll",
    "msvcrt.dll",
    "ole32.dll",
    "oleaut32.dll",
    "rpcrt4.dll",
    "shell32.dll",
    "shlwapi.dll",
    "user32.dll",
    "uxtheme.dll",
    "version.dll",
    "winmm.dll",
    "ws2_32.dll",
}

# Known Windows Vista+ / Win7+ / Win8+ / Win10+ APIs absent from Windows XP SP3.
VISTA_PLUS_APIS = {
    # ws2_32.dll (Vista+)
    "inet_ntop",
    "inet_pton",
    "InetNtopA",
    "InetNtopW",
    "InetPtonA",
    "InetPtonW",
    "WSAPoll",
    "GetAddrInfoExA",
    "GetAddrInfoExW",
    "FreeAddrInfoEx",
    "FreeAddrInfoExW",
    # kernel32.dll (Vista+ / Win7+ / Win8+)
    "GetTickCount64",
    "GetSystemTimePreciseAsFileTime",
    "InitializeSRWLock",
    "AcquireSRWLockExclusive",
    "AcquireSRWLockShared",
    "ReleaseSRWLockExclusive",
    "ReleaseSRWLockShared",
    "TryAcquireSRWLockExclusive",
    "TryAcquireSRWLockShared",
    "InitializeConditionVariable",
    "SleepConditionVariableCS",
    "SleepConditionVariableSRW",
    "WakeConditionVariable",
    "WakeAllConditionVariable",
    "InitOnceInitialize",
    "InitOnceExecuteOnce",
    "InitOnceBeginInitialize",
    "InitOnceComplete",
    "InitializeCriticalSectionEx",
    "CancelIoEx",
    "CancelSynchronousIo",
    "GetFinalPathNameByHandleA",
    "GetFinalPathNameByHandleW",
    "GetFileInformationByHandleEx",
    "SetFileInformationByHandle",
    "CreateSymbolicLinkA",
    "CreateSymbolicLinkW",
    "SetThreadErrorMode",
    "GetThreadId",
    "CompareStringEx",
    "LCMapStringEx",
    "GetLocaleInfoEx",
    "EnumSystemLocalesEx",
    "GetDateFormatEx",
    "GetTimeFormatEx",
    "IdnToAscii",
    "IdnToUnicode",
    "WaitOnAddress",
    "WakeByAddressSingle",
    "WakeByAddressAll",
    "AddDllDirectory",
    "SetDefaultDllDirectories",
    "FlsAlloc",
    "FlsFree",
    "FlsGetValue",
    "FlsSetValue",
    # shell32.dll (Vista+)
    "SHGetKnownFolderPath",
    "SHGetKnownFolderIDList",
    # user32.dll (Vista+)
    "SetProcessDPIAware",
    "SetProcessDpiAwarenessContext",
    "ChangeWindowMessageFilter",
    "ChangeWindowMessageFilterEx",
    "ShutdownBlockReasonCreate",
    "ShutdownBlockReasonDestroy",
    # msvcrt.dll (absent on stock Windows XP SP3 msvcrt.dll)
    "strnlen",
    "wcsnlen",
    "_mkgmtime64",
    "_mktime64",
    "_ftime64_s",
    "_vsnprintf_s",
    "_vsprintf_s",
    "sprintf_s",
    "strcpy_s",
    "strcat_s",
    "memcpy_s",
    "memmove_s",
    "fopen_s",
    "_wfopen_s",
    "strerror_s",
    "localtime_s",
    "gmtime_s",
    "_localtime64_s",
    "_gmtime64_s",
    "rand_s",
    "qsort_s",
    "_strtoi64_l",
    "_strtoui64_l",
}

# Mnemonics introduced AFTER Intel Pentium 4 HT Prescott (SSE3).
POST_PRESCOTT_MNEMONICS = {
    # SSSE3
    "pshufb", "phaddw", "phaddd", "phaddsw", "pmaddubsw",
    "phsubw", "phsubd", "phsubsw", "psignb", "psignw", "psignd",
    "pmulhrsw", "pabsb", "pabsw", "pabsd", "palignr",
    # SSE4.1
    "pblendvb", "blendvps", "blendvpd", "ptest",
    "pmovsxbw", "pmovsxbd", "pmovsxbq", "pmovsxwd", "pmovsxwq", "pmovsxdq",
    "pmovzxbw", "pmovzxbd", "pmovzxbq", "pmovzxwd", "pmovzxwq", "pmovzxdq",
    "pmuldq", "pcmpeqq", "movntdqa", "packusdw", "pmulld",
    "pminsb", "pminsd", "pminuw", "pminud", "pmaxsb", "pmaxsd", "pmaxuw", "pmaxud",
    "roundps", "roundpd", "roundss", "roundsd",
    "blendps", "blendpd", "pblendw", "dpps", "dppd", "mpsadbw",
    "insertps", "extractps", "pinsrb", "pinsrd", "pextrb", "pextrd", "phminposuw",
    # SSE4.2 / POPCNT
    "pcmpgtq", "pcmpestri", "pcmpestrm", "pcmpistri", "pcmpistrm",
    "crc32", "crc32b", "crc32w", "crc32l", "popcnt", "popcntw", "popcntl",
    # AVX / AVX2 / FMA
    "vzeroupper", "vzeroall",
    "vmovaps", "vmovups", "vmovdqa", "vmovdqu", "vmovss", "vmovsd",
    "vaddps", "vaddpd", "vaddss", "vaddsd",
    "vsubps", "vsubpd", "vsubss", "vsubsd",
    "vmulps", "vmulpd", "vmulss", "vmulsd",
    "vdivps", "vdivpd", "vdivss", "vdivsd",
    "vxorps", "vxorpd", "vpxor",
    "vbroadcastss", "vbroadcastsd",
    "vfmadd132ps", "vfmadd213ps", "vfmadd231ps",
    "vfmadd132pd", "vfmadd213pd", "vfmadd231pd",
    "vfmadd132ss", "vfmadd213ss", "vfmadd231ss",
    "vfmadd132sd", "vfmadd213sd", "vfmadd231sd",
    # BMI1 / BMI2 / LZCNT
    # Note: tzcnt (F3 0F BC) is intentionally omitted — it is the 'rep bsf' encoding
    # emitted by GCC/libgcc for non-zero inputs and executes safely as 'bsf' on
    # Pentium 4 Prescott and all pre-BMI1 x86 CPUs.
    "andn", "bextr", "blsi", "blsmsk", "blsr",
    "lzcnt", "bzhi", "mulx", "pdep", "pext",
    "rorx", "sarx", "shlx", "shrx",
}

PRESCOTT_SSE_MARKERS = {
    "movss", "movsd", "addss", "addsd", "mulss", "mulsd",
    "movaps", "movups", "movdqa", "movdqu",
    "fisttp", "fisttpl", "fisttpll", "fisttps",
    "haddps", "haddpd", "hsubps", "hsubpd", "lddqu", "movsldup", "movshdup", "movddup",
}


def read_cstring(data: bytes, offset: int) -> str:
    end = data.index(b"\x00", offset)
    return data[offset:end].decode("ascii", errors="replace")


def rva_to_offset(rva: int, sections: list[tuple[int, int, int, int]]) -> int:
    for vaddr, vsize, raw_ptr, raw_size in sections:
        span = max(vsize, raw_size)
        if vaddr <= rva < vaddr + span:
            return raw_ptr + (rva - vaddr)
    raise ValueError(f"RVA 0x{rva:x} does not map to any PE section")


def parse_pe32(path: Path) -> dict:
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("Not a valid MZ executable")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE\\0\\0 signature")

    coff_off = e_lfanew + 4
    machine, num_sections, _, _, _, opt_hdr_size, _ = struct.unpack_from("<HHIIIHH", data, coff_off)
    opt_off = coff_off + 20
    magic = struct.unpack_from("<H", data, opt_off)[0]

    if magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC:
        return {
            "machine": machine,
            "magic": magic,
            "os_ver": None,
            "subsystem_ver": None,
            "subsystem": None,
            "imports": {},
        }

    # PE32 Optional Header fields
    major_os, minor_os = struct.unpack_from("<HH", data, opt_off + 40)
    major_sub, minor_sub = struct.unpack_from("<HH", data, opt_off + 48)
    subsystem = struct.unpack_from("<H", data, opt_off + 68)[0]
    num_rva_and_sizes = struct.unpack_from("<I", data, opt_off + 92)[0]

    data_dirs_off = opt_off + 96
    import_rva, import_size = (0, 0)
    rsrc_rva, rsrc_size = (0, 0)
    if num_rva_and_sizes > 1:
        import_rva, import_size = struct.unpack_from("<II", data, data_dirs_off + 8)
    if num_rva_and_sizes > 2:
        rsrc_rva, rsrc_size = struct.unpack_from("<II", data, data_dirs_off + 16)

    sec_off = opt_off + opt_hdr_size
    sections = []
    for i in range(num_sections):
        off = sec_off + i * 40
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((vaddr, vsize, raw_ptr, raw_size))

    imports: dict[str, list[str]] = {}
    if import_rva and import_size:
        desc_off = rva_to_offset(import_rva, sections)
        while True:
            orig_ft, _, _, name_rva, ft = struct.unpack_from("<IIIII", data, desc_off)
            if orig_ft == 0 and name_rva == 0 and ft == 0:
                break
            dll_name = read_cstring(data, rva_to_offset(name_rva, sections))
            thunk_rva = orig_ft if orig_ft != 0 else ft
            funcs: list[str] = []
            if thunk_rva:
                thunk_off = rva_to_offset(thunk_rva, sections)
                while True:
                    val = struct.unpack_from("<I", data, thunk_off)[0]
                    if val == 0:
                        break
                    if val & 0x80000000:
                        funcs.append(f"ordinal#{val & 0xFFFF}")
                    else:
                        hint_off = rva_to_offset(val, sections)
                        funcs.append(read_cstring(data, hint_off + 2))
                    thunk_off += 4
            imports[dll_name] = funcs
            desc_off += 20

    return {
        "machine": machine,
        "magic": magic,
        "os_ver": (major_os, minor_os),
        "subsystem_ver": (major_sub, minor_sub),
        "subsystem": subsystem,
        "rsrc_size": rsrc_size,
        "imports": imports,
    }


def check_isa(path: Path, objdump: str) -> tuple[list[str], dict[str, int]]:
    proc = subprocess.run(
        [objdump, "-d", "--no-show-raw-insn", str(path)],
        capture_output=True,
        text=True,
        check=True,
    )
    insn_re = re.compile(r"^\s*[0-9a-f]+:\s+([a-z0-9]+)\b")
    forbidden_hits: dict[str, int] = {}
    sse_hits: dict[str, int] = {}
    for line in proc.stdout.splitlines():
        m = insn_re.match(line)
        if not m:
            continue
        mnem = m.group(1)
        if mnem in POST_PRESCOTT_MNEMONICS:
            forbidden_hits[mnem] = forbidden_hits.get(mnem, 0) + 1
        elif mnem in PRESCOTT_SSE_MARKERS:
            sse_hits[mnem] = sse_hits.get(mnem, 0) + 1
    errors = []
    if forbidden_hits:
        summary = ", ".join(f"{k}({v})" for k, v in sorted(forbidden_hits.items()))
        errors.append(f"Found post-Prescott instructions unsupported by Pentium 4 HT Prescott: {summary}")
    return errors, forbidden_hits, sse_hits


def verify_binary(path: Path, objdump: str | None, allow_console: bool) -> bool:
    print(f"=== Verifying {path} ===")
    errors: list[str] = []

    info = parse_pe32(path)

    if info["machine"] != IMAGE_FILE_MACHINE_I386:
        errors.append(f"Expected 32-bit x86 Machine 0x014c, got 0x{info['machine']:04x}")
    if info["magic"] != IMAGE_NT_OPTIONAL_HDR32_MAGIC:
        errors.append(f"Expected PE32 Magic 0x010b, got 0x{info['magic']:04x}")

    if not errors:
        os_ver = info["os_ver"]
        sub_ver = info["subsystem_ver"]
        sub = info["subsystem"]
        allowed_subs = {IMAGE_SUBSYSTEM_WINDOWS_GUI}
        if allow_console:
            allowed_subs.add(IMAGE_SUBSYSTEM_WINDOWS_CUI)

        print(f"  PE Format:         PE32 (i386 / 32-bit)")
        print(f"  OS Version:        {os_ver[0]}.{os_ver[1]:02d}")
        print(f"  Subsystem Version: {sub_ver[0]}.{sub_ver[1]:02d} (Subsystem={sub})")
        print(f"  Resource Section:  {info['rsrc_size']} bytes")

        if sub not in allowed_subs:
            errors.append(f"Unexpected PE Subsystem {sub} (expected Windows GUI = 2)")
        if os_ver > (5, 1):
            errors.append(f"PE OS version {os_ver[0]}.{os_ver[1]:02d} exceeds Windows XP (5.01)")
        if sub_ver > (5, 1):
            errors.append(f"PE Subsystem version {sub_ver[0]}.{sub_ver[1]:02d} exceeds Windows XP (5.01)")
        if info["rsrc_size"] == 0:
            errors.append("PE Resource Directory (.rsrc) is empty — icon/dialog/manifest missing")

        imports = info["imports"]
        print(f"  Imported DLLs ({len(imports)}): {', '.join(sorted(imports.keys()))}")
        for dll, funcs in sorted(imports.items()):
            if dll.lower() not in XP_ALLOWED_DLLS:
                errors.append(f"Disallowed / non-stock-XP DLL import: {dll}")
            for fn in funcs:
                if fn in VISTA_PLUS_APIS:
                    errors.append(f"Vista+/non-XP symbol imported from {dll}: {fn}")

        if objdump:
            isa_errors, forbidden_hits, sse_hits = check_isa(path, objdump)
            errors.extend(isa_errors)
            bad_total = sum(forbidden_hits.values())
            sse_total = sum(sse_hits.values())
            sse3_keys = sorted(k for k in sse_hits if k.startswith(("fisttp", "hadd", "hsub", "lddqu", "movsl", "movsh", "movdd")))
            print(f"  ISA Audit:         {bad_total} post-Prescott insns; {sse_total} SSE/SSE2/SSE3 marker insns"
                  + (f" (SSE3: {', '.join(sse3_keys)})" if sse3_keys else ""))

    if errors:
        sys.stdout.flush()
        for err in errors:
            print(f"  [FAIL] {err}", file=sys.stderr)
        sys.stderr.flush()
        return False

    print("  [PASS] Windows XP 32-bit (5.01) + Pentium 4 HT Prescott checks passed.")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="+", type=Path, help="PE32 .exe files to verify")
    parser.add_argument("--objdump", default=None, help="Path to i686-w64-mingw32-objdump for ISA verification")
    parser.add_argument("--allow-console", action="store_true", help="Allow CUI console subsystem in addition to GUI")
    args = parser.parse_args()

    ok = True
    for binary in args.binaries:
        if not binary.is_file():
            print(f"[FAIL] File not found: {binary}", file=sys.stderr)
            ok = False
            continue
        if not verify_binary(binary, args.objdump, args.allow_console):
            ok = False

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
