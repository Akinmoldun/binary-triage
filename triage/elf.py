"""ELF (Linux executable) analysis using pyelftools."""

import hashlib
import os

from elftools.elf.elffile import ELFFile

from .entropy import shannon_entropy
from .strings import analyze_strings

PACKER_SECTION_NAMES = {
    "UPX0", "UPX1", "UPX2", "UPX3",
    ".aspack", ".packed", ".petite",
}


def analyze_elf(path: str):
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        data = f.read()
    sha256 = hashlib.sha256(data).hexdigest()

    with open(path, "rb") as f:
        elf = ELFFile(f)

        sections = []
        file_entropy = shannon_entropy(data)
        for sec in elf.iter_sections():
            try:
                sec_data = sec.data()
            except Exception:
                sec_data = b""
            entropy = shannon_entropy(sec_data)
            sections.append({
                "name": sec.name,
                "type": sec["sh_type"],
                "virtual_address": int(sec["sh_addr"]),
                "size": int(sec["sh_size"]),
                "entropy": round(float(entropy), 4),
            })

        # shared library dependencies
        libs = []
        dyn_section = elf.get_section_by_name(".dynamic")
        if dyn_section is not None:
            try:
                for tag in dyn_section.iter_tags():
                    if tag.entry.d_tag == "DT_NEEDED":
                        libs.append(tag.needed)
            except Exception:
                pass

        # imported (undefined) symbols
        imported_syms = []
        dynsym = elf.get_section_by_name(".dynsym")
        if dynsym is not None:
            try:
                for sym in dynsym.iter_symbols():
                    if sym["st_shndx"] == "SHN_UNDEF" and sym.name:
                        imported_syms.append(sym.name)
            except Exception:
                pass

        ep = int(elf.header["e_entry"])
        ep_section = None
        for sec in elf.iter_sections():
            if sec["sh_addr"] <= ep < sec["sh_addr"] + sec["sh_size"] and sec["sh_size"] > 0:
                ep_section = sec.name
                break

        # build id
        build_id = None
        note = elf.get_section_by_name(".note.gnu.build-id")
        if note is not None:
            try:
                for n in note.iter_notes():
                    if n["n_type"] == "NT_GNU_BUILD_ID":
                        build_id = n["n_desc"].hex() if isinstance(n["n_desc"], (bytes, bytearray)) else str(n["n_desc"])
            except Exception:
                pass

        machine = elf.header["e_machine"]
        elf_type = elf.header["e_type"]
        num_sections = elf.num_sections()

        str_info = analyze_strings(data)

        # UPX signature detection
        upx_sig = b"UPX" in data or b"upx" in data.lower()

        packing = []
        if not sections:
            packing.append("No section headers (stripped or packed)")
        high_entropy = [s["name"] for s in sections if s["entropy"] >= 7.0]
        if high_entropy:
            packing.append("High entropy section(s) (>=7.0): %s" % ", ".join(high_entropy))
        packer_secs = [s["name"] for s in sections if s["name"] in PACKER_SECTION_NAMES or s["name"].upper() in {n.upper() for n in PACKER_SECTION_NAMES}]
        if packer_secs:
            packing.append("Packer-like section names: %s" % ", ".join(packer_secs))
        if upx_sig:
            packing.append("UPX signature found in binary")
        if sections and file_entropy >= 7.0:
            pass
        if not sections and file_entropy >= 7.0:
            packing.append("High whole-file entropy (%.4f)" % file_entropy)
        if ep_section is None:
            packing.append("Entry point not located in any section (packed/stripped)")
        elif ep_section.lower() not in (".text", "code", "text"):
            packing.append("Entry point outside .text: in %s" % ep_section)
        if len(imported_syms) == 0:
            packing.append("No imported symbols declared")
        elif len(imported_syms) <= 3:
            packing.append("Very few imported symbols (%d); possible runtime resolution" % len(imported_syms))

        report = {
            "path": path,
            "format": "ELF",
            "size": size,
            "sha256": sha256,
            "machine": machine,
            "elf_type": elf_type,
            "num_sections": num_sections,
            "entry_point": ep,
            "entry_point_section": ep_section,
            "build_id": build_id,
            "compile_timestamp": None,
            "compile_timestamp_utc": "N/A (ELF has no standard compile timestamp)",
            "has_debug_directory": any(s["name"].startswith(".debug") or s["name"].startswith(".zdebug") for s in sections),
            "shared_libraries": libs,
            "imported_symbols": imported_syms,
            "total_imports": len(imported_syms),
            "sections": sections,
            "file_entropy": round(float(file_entropy), 4),
            "strings": str_info,
            "packing_indicators": packing,
        }
        return report
