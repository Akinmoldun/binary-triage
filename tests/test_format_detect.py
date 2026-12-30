from triage.format_detect import detect_format


def test_pe(minimal_pe):
    assert detect_format(minimal_pe) == "PE"


def test_elf(elf_binary):
    assert detect_format(elf_binary) == "ELF"


def test_unknown(unknown_binary):
    assert detect_format(unknown_binary) == "UNKNOWN"
