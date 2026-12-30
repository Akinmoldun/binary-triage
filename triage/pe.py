"""PE (Windows executable) analysis using pefile."""

import datetime
import hashlib
import os

import pefile

from .entropy import shannon_entropy
from .strings import analyze_strings

PACKER_SECTION_NAMES = {
    "UPX0", "UPX1", "UPX2", "UPX3",
    ".aspack", ".packed", ".petite",
    ".nsp0", ".nsp1", ".themida", ".vmp0", ".vmp1",
    ".enigma1", ".enigma2",
}


def _section_name(raw):
    return raw.decode("utf-8", errors="replace").rstrip("\x00").strip()


def analyze_pe(path: str):
    pe = pefile.PE(path)
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            data = f.read()
        sha256 = hashlib.sha256(data).hexdigest()
        from .entropy import shannon_entropy
        file_entropy = shannon_entropy(data)

        sections = []
        for s in pe.sections:
            name = _section_name(s.Name)
            raw_data = s.get_data() if hasattr(s, "get_data") else b""
            # get_data returns raw bytes of section from file
            entropy = shannon_entropy(raw_data) if raw_data else s.get_entropy()
            sections.append({
                "name": name,
                "virtual_address": int(s.VirtualAddress),
                "virtual_size": int(s.Misc_VirtualSize),
                "raw_size": int(s.SizeOfRawData),
                "entropy": round(float(entropy), 4),
                "characteristics": int(s.Characteristics),
            })

        # imports
        imports = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT") and pe.DIRECTORY_ENTRY_IMPORT:
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode("utf-8", errors="replace") if entry.dll else ""
                funcs = []
                for imp in entry.imports:
                    if imp.name:
                        funcs.append(imp.name.decode("utf-8", errors="replace"))
                    elif imp.ordinal is not None:
                        funcs.append("ordinal_%d" % imp.ordinal)
                imports.append({"dll": dll, "functions": funcs})

        # entry point
        ep_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        ep_section = None
        for s in pe.sections:
            if s.VirtualAddress <= ep_rva < s.VirtualAddress + s.Misc_VirtualSize:
                ep_section = _section_name(s.Name)
                break

        # timestamp
        ts = int(pe.FILE_HEADER.TimeDateStamp)
        try:
            ts_str = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        except (ValueError, OSError, OverflowError):
            ts_str = str(ts)

        has_debug = bool(getattr(pe, "DIRECTORY_ENTRY_DEBUG", None))

        machine = int(pe.FILE_HEADER.Machine)
        MACHINE_NAMES = {0x14c: "i386", 0x8664: "x86-64", 0x1c0: "ARM", 0xaa64: "ARM64", 0x1c4: "ARMv7", 0x200: "IA64"}
        machine_name = MACHINE_NAMES.get(machine, "0x%x" % machine)
        num_sections = int(pe.FILE_HEADER.NumberOfSections)

        total_virtual = sum(s["virtual_size"] for s in sections)
        total_raw = sum(s["raw_size"] for s in sections)

        # strings / iocs
        str_info = analyze_strings(data)

        # packing indicators
        packing = []
        high_entropy = [s["name"] for s in sections if s["entropy"] >= 7.0]
        if high_entropy:
            packing.append("High entropy section(s) (>=7.0): %s" % ", ".join(high_entropy))
        packer_secs = [s["name"] for s in sections if s["name"] in PACKER_SECTION_NAMES or s["name"].upper() in {n.upper() for n in PACKER_SECTION_NAMES}]
        if packer_secs:
            packing.append("Packer-like section names: %s" % ", ".join(packer_secs))
        if b"UPX" in data or b"upx" in data.lower():
            packing.append("UPX signature found in binary")
        total_imports = sum(len(i["functions"]) for i in imports)
        if total_imports == 0:
            packing.append("No imports declared (statically linked or packed)")
        elif total_imports <= 3:
            packing.append("Very few imports (%d); possible runtime resolution" % total_imports)
        if ep_section and ep_section.lower() not in (".text", "code", "text", ".code"):
            packing.append("Entry point outside .text: in %s" % ep_section)
        # virtual vs raw gap: if total virtual significantly larger
        for s in sections:
            if s["virtual_size"] > 0 and s["raw_size"] == 0:
                packing.append("Section %s has virtual size %d but no raw data (uninitialized/packed)" % (s["name"], s["virtual_size"]))
            elif s["raw_size"] > 0 and s["virtual_size"] > s["raw_size"] * 4:
                packing.append("Section %s: virtual size (%d) much larger than raw size (%d)" % (s["name"], s["virtual_size"], s["raw_size"]))
        # imports only LoadLibrary/GetProcAddress
        all_funcs = [f for i in imports for f in i["functions"]]
        if all_funcs and all(f in ("LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress") for f in all_funcs):
            packing.append("Imports only LoadLibrary/GetProcAddress (runtime resolution)")

        report = {
            "path": path,
            "format": "PE",
            "size": size,
            "sha256": sha256,
            "machine": machine,
            "machine_name": machine_name,
            "num_sections": num_sections,
            "entry_point_rva": ep_rva,
            "entry_point_section": ep_section,
            "compile_timestamp": ts,
            "compile_timestamp_utc": ts_str,
            "has_debug_directory": has_debug,
            "sections": sections,
            "imports": imports,
            "total_imports": total_imports,
            "file_entropy": round(float(file_entropy), 4),
            "strings": str_info,
            "packing_indicators": packing,
        }
        return report
    finally:
        try:
            pe.close()
        except Exception:
            pass
