from triage.entropy import shannon_entropy


def test_empty():
    assert shannon_entropy(b"") == 0.0


def test_uniform_zero():
    assert shannon_entropy(b"\x00" * 100) == 0.0


def test_high_entropy():
    data = bytes(range(256)) * 4
    e = shannon_entropy(data)
    assert 7.9 < e <= 8.0
