"""Shannon entropy helpers."""

import math
from collections import Counter


def shannon_entropy(data: bytes) -> float:
    """Return the Shannon entropy (bits per byte) of *data*."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        if count == 0:
            continue
        p = count / total
        entropy -= p * math.log2(p)
    return entropy
