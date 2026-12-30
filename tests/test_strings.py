from triage.strings import extract_strings, analyze_strings


def test_extract_ascii():
    data = b"hello world\x00" + b"\x00" * 4
    res = extract_strings(data)
    assert any(s["text"] == "hello world" for s in res)


def test_ioc_url():
    info = analyze_strings(b"http://example.com/path")
    assert "http://example.com/path" in info["iocs"]["urls"]


def test_min_len():
    info = analyze_strings(b"ab cd", min_len=2)
    assert info["count"] >= 1
