"""Detect binary format from magic bytes."""

PE_MAGIC = b"MZ"
ELF_MAGIC = b"\x7fELF"


def detect_format(path: str) -> str:
    with open(path, "rb") as f:
        head = f.read(4)
    if head[:2] == PE_MAGIC:
        return "PE"
    if head[:4] == ELF_MAGIC:
        return "ELF"
    return "UNKNOWN"
