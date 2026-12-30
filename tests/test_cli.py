import json

from triage.cli import main


def test_unknown_cli(unknown_binary, capsys):
    rc = main([unknown_binary])
    assert rc == 0
    out = capsys.readouterr().out
    assert "UNKNOWN" in out


def test_missing_file(capsys):
    rc = main(["/no/such/file"])
    assert rc == 2


def test_min_string(minimal_pe, capsys):
    rc = main([minimal_pe, "--min-string", "6", "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["format"] == "PE"
