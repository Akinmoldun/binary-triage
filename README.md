# Binary Triage Tool

A small static triage tool for PE (Windows) and ELF (Linux) binaries.

## Usage

```
triage <file>            # human-readable report on stdout
triage <file> --json     # JSON for scripting
triage <file> --min-string 6
```

Install:

```
python3 -m venv .venv
.venv/bin/pip install -e .
```

## What it checks

- **Format detection**: reads the first bytes (`MZ` for PE, `\x7fELF` for ELF) and picks the right parser.
- **Imports**: PE import table (DLL + function names); ELF `DT_NEEDED` libraries and undefined dynamic symbols. Imports reveal intent: `CreateRemoteThread`/`ptrace` vs. basic file I/O.
- **Strings**: printable ASCII and UTF-16 (common in Windows binaries) sequences. IOCs (URLs, IPs, paths, registry keys) are flagged.
- **Entropy per section**: Shannon entropy per section, not file-wide. A section above ~7.0 suggests packing/encryption; normal code sits lower.
- **Packing signs**: known packer section names (UPX0/UPX1, .aspack), very few imports, large virtual/raw size gap, UPX signature, high whole-file entropy for stripped binaries.
- **Other signals**: section count/names, entry point location (outside `.text` = packer stub), debug directory presence, compile timestamp (PE) / build ID (ELF).

## Notes

Static triage only: it does not execute the binary. Run unknown samples in an isolated VM.
