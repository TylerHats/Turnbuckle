#!/usr/bin/env python3
"""Verify Windows PE32+ headers, ASLR/DEP flags, .rsrc resources, imports, and Authenticode signature."""

import argparse
import struct
import sys
from pathlib import Path

ALLOWED_SYSTEM_DLLS = {
    "advapi32.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "cfgmgr32.dll",
    "combase.dll",
    "comctl32.dll",
    "crypt32.dll",
    "dnsapi.dll",
    "gdi32.dll",
    "iphlpapi.dll",
    "kernel32.dll",
    "msvcrt.dll",
    "ncrypt.dll",
    "netapi32.dll",
    "ntdll.dll",
    "ole32.dll",
    "oleaut32.dll",
    "pdh.dll",
    "powrprof.dll",
    "psapi.dll",
    "rpcrt4.dll",
    "secur32.dll",
    "shell32.dll",
    "shlwapi.dll",
    "ucrtbase.dll",
    "user32.dll",
    "userenv.dll",
    "version.dll",
    "winhttp.dll",
    "winmm.dll",
    "ws2_32.dll",
}


def rva_to_offset(sections: list[tuple[str, int, int, int, int]], rva: int) -> int | None:
    for _, vaddr, vsize, raw_size, raw_ptr in sections:
        span = max(vsize, raw_size)
        if vaddr <= rva < vaddr + span:
            return raw_ptr + (rva - vaddr)
    return None


def read_cstr(data: bytes, off: int) -> str:
    end = data.find(b"\x00", off)
    if end == -1:
        end = len(data)
    return data[off:end].decode("ascii", errors="replace")


def verify_pe(path: Path, expected_subsystem: int, require_signed: bool) -> list[str]:
    errors: list[str] = []
    data = path.read_bytes()

    if len(data) < 0x100 or data[:2] != b"MZ":
        return [f"{path}: Not a valid MZ executable"]

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 + 240 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return [f"{path}: Missing PE signature at 0x{e_lfanew:x}"]

    coff_off = e_lfanew + 4
    machine, num_sections, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, coff_off)
    if machine != 0x8664:
        errors.append(f"Machine expected 0x8664 (AMD64), got 0x{machine:04x}")

    opt_off = coff_off + 20
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x20B:
        errors.append(f"OptionalHeader Magic expected 0x020B (PE32+), got 0x{magic:04x}")
        return errors

    sec_align, file_align, maj_os, min_os, _, _, maj_sub, min_sub, _, _size_img, _size_hdrs, checksum, subsystem, dll_chars = (
        struct.unpack_from("<IIHHHHHHIIIIHH", data, opt_off + 32)
    )

    if sec_align != 0x1000:
        errors.append(f"SectionAlignment expected 0x1000, got 0x{sec_align:x}")
    if file_align < 0x200:
        errors.append(f"FileAlignment too small: 0x{file_align:x}")
    if maj_os < 6:
        errors.append(f"MajorOperatingSystemVersion expected >= 6, got {maj_os}.{min_os}")
    if maj_sub < 6:
        errors.append(f"MajorSubsystemVersion expected >= 6, got {maj_sub}.{min_sub}")
    if subsystem != expected_subsystem:
        errors.append(f"Subsystem expected {expected_subsystem}, got {subsystem}")

    required_dll_chars = 0x0020 | 0x0040 | 0x0100 | 0x8000  # HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TSAWARE
    missing_chars = required_dll_chars & ~dll_chars
    if missing_chars:
        errors.append(
            f"DllCharacteristics 0x{dll_chars:04x} missing required bits 0x{missing_chars:04x} (want >= 0x{required_dll_chars:04x})"
        )

    num_rva_and_sizes = struct.unpack_from("<I", data, opt_off + 108)[0]
    dd_off = opt_off + 112
    data_dirs = [struct.unpack_from("<II", data, dd_off + i * 8) for i in range(min(num_rva_and_sizes, 16))]

    sec_table_off = opt_off + opt_size
    sections: list[tuple[str, int, int, int, int]] = []
    for i in range(num_sections):
        off = sec_table_off + i * 40
        raw_name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((raw_name, vaddr, vsize, raw_size, raw_ptr))

    # Check Imports (DataDir 1)
    imported_dlls: list[str] = []
    if len(data_dirs) > 1 and data_dirs[1][0] != 0:
        imp_off = rva_to_offset(sections, data_dirs[1][0])
        if imp_off is None:
            errors.append("Import directory RVA could not be mapped to file offset")
        else:
            pos = imp_off
            while pos + 20 <= len(data):
                ilt, ts, fwd, name_rva, iat = struct.unpack_from("<IIIII", data, pos)
                if ilt == 0 and name_rva == 0 and iat == 0:
                    break
                name_off = rva_to_offset(sections, name_rva)
                if name_off is not None:
                    dll = read_cstr(data, name_off).lower()
                    imported_dlls.append(dll)
                    if dll not in ALLOWED_SYSTEM_DLLS and not dll.startswith("api-ms-win-"):
                        errors.append(f"Disallowed non-system DLL dependency: {dll}")
                pos += 20

    # Check Resources (DataDir 2): must have RT_ICON (3), RT_GROUP_ICON (14), RT_VERSION (16), RT_MANIFEST (24)
    rsrc_types: set[int] = set()
    if len(data_dirs) <= 2 or data_dirs[2][0] == 0:
        errors.append("Missing .rsrc resource directory (no icon, version info, or manifest)")
    else:
        rsrc_off = rva_to_offset(sections, data_dirs[2][0])
        if rsrc_off is None or rsrc_off + 16 > len(data):
            errors.append("Resource directory RVA out of bounds")
        else:
            n_named, n_id = struct.unpack_from("<HH", data, rsrc_off + 12)
            entry_off = rsrc_off + 16 + n_named * 8
            for i in range(n_id):
                res_id, _ = struct.unpack_from("<II", data, entry_off + i * 8)
                rsrc_types.add(res_id)
            for req_id, req_name in [(3, "RT_ICON"), (14, "RT_GROUP_ICON"), (16, "RT_VERSION"), (24, "RT_MANIFEST")]:
                if req_id not in rsrc_types:
                    errors.append(f"Missing embedded Win32 resource {req_name} (type {req_id})")

    # Check Authenticode signature (DataDir 4: SECURITY uses raw file offset, not RVA)
    sec_off, sec_size = data_dirs[4] if len(data_dirs) > 4 else (0, 0)
    if require_signed:
        if checksum == 0:
            errors.append("Signed PE expected non-zero OptionalHeader CheckSum")
        if sec_off == 0 or sec_size < 64 or sec_off + sec_size > len(data):
            errors.append(f"Missing/invalid Authenticode Security directory (off=0x{sec_off:x}, size={sec_size})")
        else:
            win_len, win_rev, win_type = struct.unpack_from("<IHH", data, sec_off)
            if win_type != 2 or win_rev != 0x0200 or win_len > sec_size:
                errors.append(
                    f"Invalid WIN_CERTIFICATE header (len={win_len}, rev=0x{win_rev:x}, type={win_type})"
                )

    print(
        f"[PE OK={not errors}] {path.name}: AMD64 PE32+ OS={maj_os}.{min_os} Subsys={subsystem} ({maj_sub}.{min_sub}) "
        f"DllChars=0x{dll_chars:04x} CheckSum=0x{checksum:08x} Rsrc={sorted(rsrc_types)} "
        f"Imports={len(imported_dlls)} Signed={sec_off != 0 and sec_size > 0}"
    )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Turnbuckle Windows PE binaries")
    parser.add_argument("--agent", type=Path, help="Path to turnbuckle-agent.exe (Subsystem 3 CUI)")
    parser.add_argument("--tray", type=Path, help="Path to turnbuckle-tray.exe (Subsystem 2 GUI)")
    parser.add_argument("--require-signed", action="store_true", help="Require non-zero CheckSum and Authenticode WIN_CERTIFICATE")
    args = parser.parse_args()

    all_errors: list[str] = []
    if args.agent:
        all_errors.extend(verify_pe(args.agent, expected_subsystem=3, require_signed=args.require_signed))
    if args.tray:
        all_errors.extend(verify_pe(args.tray, expected_subsystem=2, require_signed=args.require_signed))

    if not args.agent and not args.tray:
        parser.error("Provide --agent and/or --tray")

    if all_errors:
        for e in all_errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
