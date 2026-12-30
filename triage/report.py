"""Human-readable report formatting."""

import json


def format_report(report: dict) -> str:
    lines = []
    lines.append("=" * 70)
    lines.append("BINARY TRIAGE REPORT")
    lines.append("=" * 70)
    lines.append("File:        %s" % report.get("path"))
    lines.append("Format:      %s" % report.get("format"))
    lines.append("Size:        %d bytes" % report.get("size", 0))
    lines.append("SHA256:      %s" % report.get("sha256"))
    lines.append("")

    if report["format"] == "PE":
        lines.append("Machine:     %s" % report.get("machine_name", report.get("machine")))
        lines.append("Sections:    %d" % report.get("num_sections"))
        lines.append("Entry point: RVA 0x%x (section: %s)" % (report.get("entry_point_rva", 0), report.get("entry_point_section")))
        lines.append("Compile ts:  %s (0x%x)" % (report.get("compile_timestamp_utc"), report.get("compile_timestamp", 0)))
        lines.append("Debug dir:   %s" % ("yes" if report.get("has_debug_directory") else "no"))
    elif report["format"] == "ELF":
        lines.append("Machine:     %s" % report.get("machine"))
        lines.append("Type:        %s" % report.get("elf_type"))
        lines.append("Sections:    %d" % report.get("num_sections"))
        lines.append("Entry point: 0x%x (section: %s)" % (report.get("entry_point", 0), report.get("entry_point_section")))
        lines.append("Build ID:    %s" % (report.get("build_id") or "none"))
        lines.append("Debug info:  %s" % ("yes" if report.get("has_debug_directory") else "no"))
        lines.append("Compile ts:  %s" % report.get("compile_timestamp_utc"))

    lines.append("")
    lines.append("-" * 70)
    lines.append("SECTIONS")
    lines.append("-" * 70)
    if report.get("sections"):
        if report["format"] == "PE":
            lines.append("%-16s %10s %10s %8s" % ("Name", "VirtSize", "RawSize", "Entropy"))
            for s in report.get("sections", []):
                lines.append("%-16s %10d %10d %8.4f" % (s["name"], s["virtual_size"], s["raw_size"], s["entropy"]))
        else:
            lines.append("%-24s %10s %8s" % ("Name", "Size", "Entropy"))
            for s in report.get("sections", []):
                lines.append("%-24s %10d %8.4f" % (s["name"], s["size"], s["entropy"]))
    lines.append("")

    lines.append("-" * 70)
    lines.append("IMPORTS")
    lines.append("-" * 70)
    if report["format"] == "PE":
        for imp in report.get("imports", []):
            lines.append("%s:" % imp["dll"])
            for fn in imp["functions"]:
                lines.append("  - %s" % fn)
            if not imp["functions"]:
                lines.append("  (no functions)")
        if not report.get("imports"):
            lines.append("(none)")
    else:
        lines.append("Shared libraries:")
        for lib in report.get("shared_libraries", []):
            lines.append("  - %s" % lib)
        if not report.get("shared_libraries"):
            lines.append("  (none)")
        lines.append("Imported symbols (%d):" % len(report.get("imported_symbols", [])))
        for sym in report.get("imported_symbols", [])[:50]:
            lines.append("  - %s" % sym)
        if len(report.get("imported_symbols", [])) > 50:
            lines.append("  ... (%d more)" % (len(report["imported_symbols"]) - 50))
    lines.append("Total imports: %d" % report.get("total_imports", 0))
    lines.append("")

    str_info = report.get("strings", {})
    iocs = str_info.get("iocs", {})
    lines.append("-" * 70)
    lines.append("STRINGS")
    lines.append("-" * 70)
    lines.append("Total unique strings: %d" % str_info.get("count", 0))
    for cat in ("urls", "ips", "paths", "registry_keys"):
        vals = iocs.get(cat, [])
        if vals:
            lines.append("%s (%d):" % (cat.upper(), len(vals)))
            for v in vals[:20]:
                lines.append("  - %s" % v)
            if len(vals) > 20:
                lines.append("  ... (%d more)" % (len(vals) - 20))
    lines.append("")

    lines.append("-" * 70)
    lines.append("PACKING INDICATORS")
    lines.append("-" * 70)
    indicators = report.get("packing_indicators", [])
    if indicators:
        for ind in indicators:
            lines.append("  * %s" % ind)
    else:
        lines.append("  (none detected)")
    lines.append("")

    lines.append("=" * 70)
    return "\n".join(lines)


def format_json(report: dict) -> str:
    return json.dumps(report, indent=2, default=str)
