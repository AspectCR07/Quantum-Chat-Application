"""Parameter estimation, finite-key length and privacy amplification.

The key length follows Eq. (2) of Tomamichel, Lim, Gisin and Renner, "Tight
finite-key analysis for quantum cryptography", Nat. Commun. 3, 634 (2012),
arXiv:1103.4130, with ideal qubit preparation (q = 1).
"""
from __future__ import annotations

import math

import numpy as np

ABORT_QBER = 0.11  # no one-way key can be distilled from BB84 above roughly 11 %
EPS_SEC = 1e-9
TAG_BITS = 64  # verification hash, so eps_cor = 2^-64
KEY_BITS = 256


def binary_entropy(p: float) -> float:
    if p <= 0.0 or p >= 1.0:
        return 0.0
    return -p * math.log2(p) - (1 - p) * math.log2(1 - p)


def sampling_margin(n: int, k: int) -> float:
    """How far the error rate of n unseen bits may exceed that of k tested bits."""
    return math.sqrt((n + k) / (n * k) * (k + 1) / k * math.log(4 / EPS_SEC))


def secret_length(n: int, k: int, qber: float, leaked: int) -> int:
    """Extractable secret bits from n key bits after k test bits and `leaked` parities."""
    if n <= 0 or k <= 0:
        return 0
    phase_error = min(0.5, qber + sampling_margin(n, k))
    security_cost = math.log2(2 / EPS_SEC**2) + TAG_BITS
    return max(0, math.floor(n * (1 - binary_entropy(phase_error)) - leaked - security_cost))


def toeplitz_hash(bits: np.ndarray, seed_bits: np.ndarray, out_len: int) -> np.ndarray:
    """Universal_2 hash: a random binary Toeplitz matrix times the input, mod 2."""
    n = len(bits)
    if len(seed_bits) != n + out_len - 1:
        raise ValueError("wrong Toeplitz seed length")
    rows = np.lib.stride_tricks.sliding_window_view(seed_bits, n)
    # Row i, column j holds seed[i + n - 1 - j].
    selected = rows[:, np.flatnonzero(bits[::-1])]
    return (selected.sum(axis=1, dtype=np.int64) & 1).astype(np.uint8)
