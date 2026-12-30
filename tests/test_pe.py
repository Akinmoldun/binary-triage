from triage.cli import main
from triage.pe import analyze_pe


def test_pe_analyze(minimal_pe):
    r = analyze_pe(minimal_pe)
    assert r["format"] == "PE"
    assert r["machine_name"] == "i386"
    assert r["num_sections"] == 1
    assert r["sections"][0]["name"] == ".text"
    assert r["total_imports"] == 0
    assert any("No imports" in i for i in r["packing_indicators"])


def test_pe_cli_json(minimal_pe, capsys):
    import json

    rc = main([minimal_pe, "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["format"] == "PE"
