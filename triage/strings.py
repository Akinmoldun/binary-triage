"""Printable string extraction and IOC flagging."""

import re


MIN_LEN_DEFAULT = 4

# Patterns used to flag indicators of compromise (IOCs).
IOC_PATTERNS = {
    "urls": re.compile(rb"(?:https?|ftp)://[^\s\"'<>]+", re.IGNORECASE),
    "ips": re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "windows_paths": re.compile(rb"[A-Za-z]:\\[^\s\"'<>]*"),
    "unix_paths": re.compile(rb"/(?:etc|usr|bin|tmp|var|home|root|opt|dev|proc|sys|lib)[^\s\"'<>]*"),
    "registry_keys": re.compile(rb"HK(?:LM|CU|CR|U|CC)\\[^\s\"'<>]*", re.IGNORECASE),
    "registry_keys2": re.compile(rb"HKEY_[A-Z_]+\\[^\s\"'<>]*", re.IGNORECASE),
}


def extract_strings(data: bytes, min_len: int = MIN_LEN_DEFAULT):
    """Return a list of (offset, text, encoding) for printable sequences."""
    results = []
    seen = set()

    # ASCII sequences
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        text = m.group().decode("ascii", errors="replace")
        if text in seen:
            continue
        seen.add(text)
        results.append({"offset": m.start(), "text": text, "encoding": "ascii"})

    # UTF-16 LE sequences (common in Windows binaries)
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data):
        raw = m.group()
        try:
            text = raw.decode("utf-16-le", errors="replace")
        except Exception:
            continue
        if text in seen:
            continue
        seen.add(text)
        results.append({"offset": m.start(), "text": text, "encoding": "utf16"})

    return results


def find_iocs(strings):
    """Given list of string dicts, return categorized IOC lists."""
    iocs = {"urls": [], "ips": [], "paths": [], "registry_keys": []}
    seen = {k: set() for k in iocs}

    for s in strings:
        text = s["text"]
        # urls
        for m in IOC_PATTERNS["urls"].finditer(text.encode("latin-1", errors="replace")):
            v = m.group().decode("latin-1", errors="replace")
            if v not in seen["urls"]:
                seen["urls"].add(v)
                iocs["urls"].append(v)
        # ips
        for m in IOC_PATTERNS["ips"].finditer(text.encode("latin-1", errors="replace")):
            v = m.group().decode("latin-1", errors="replace")
            if v not in seen["ips"]:
                seen["ips"].add(v)
                iocs["ips"].append(v)
        # windows paths
        for m in IOC_PATTERNS["windows_paths"].finditer(text.encode("latin-1", errors="replace")):
            v = m.group().decode("latin-1", errors="replace")
            if v not in seen["paths"]:
                seen["paths"].add(v)
                iocs["paths"].append(v)
        # unix paths
        for m in IOC_PATTERNS["unix_paths"].finditer(text.encode("latin-1", errors="replace")):
            v = m.group().decode("latin-1", errors="replace")
            if v not in seen["paths"]:
                seen["paths"].add(v)
                iocs["paths"].append(v)
        # registry
        for key in ("registry_keys", "registry_keys2"):
            for m in IOC_PATTERNS[key].finditer(text.encode("latin-1", errors="replace")):
                v = m.group().decode("latin-1", errors="replace")
                if v not in seen["registry_keys"]:
                    seen["registry_keys"].add(v)
                    iocs["registry_keys"].append(v)

    return iocs


def analyze_strings(data: bytes, min_len: int = MIN_LEN_DEFAULT):
    strings = extract_strings(data, min_len=min_len)
    iocs = find_iocs(strings)
    return {"count": len(strings), "strings": strings, "iocs": iocs}
