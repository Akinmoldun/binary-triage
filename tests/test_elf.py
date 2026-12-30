from triage.elf import analyze_elf


def test_elf_analyze(elf_binary):
    r = analyze_elf(elf_binary)
    assert r["format"] == "ELF"
    assert r["num_sections"] > 0
    assert r["entry_point_section"] is not None


def test_elf_strings(elf_binary):
    r = analyze_elf(elf_binary)
    assert r["strings"]["count"] > 0
