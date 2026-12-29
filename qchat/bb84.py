"""BB84 building blocks and the simulated quantum channel.

Bits are numpy uint8 arrays of 0/1. Bases use 0 for rectilinear (+) and 1 for
diagonal (x). Every choice made by Alice, Bob or Eve comes from the operating
system CSPRNG.
"""
from __future__ import annotations

import secrets

import numpy as np

RECTILINEAR, DIAGONAL = 0, 1


def random_bits(n: int) -> np.ndarray:
    raw = np.frombuffer(secrets.token_bytes((n + 7) // 8), dtype=np.uint8)
    return np.unpackbits(raw)[:n]


def bernoulli(n: int, p: float) -> np.ndarray:
    """n independent events of probability p, as a boolean array."""
    if not 0.0 <= p <= 1.0:
        raise ValueError("probability out of range")
    raw = np.frombuffer(secrets.token_bytes(8 * n), dtype=np.uint64)
    return (raw >> np.uint64(11)).astype(np.float64) / 2.0**53 < p


def random_subset_mask(n: int, k: int) -> np.ndarray:
    """A uniformly random k-element subset of range(n), as a 0/1 mask."""
    if not 0 <= k <= n:
        raise ValueError("subset larger than set")
    order = np.argsort(np.frombuffer(secrets.token_bytes(8 * n), dtype=np.uint64))
    mask = np.zeros(n, dtype=np.uint8)
    mask[order[:k]] = 1
    return mask


def measure(bits: np.ndarray, bases: np.ndarray, with_bases: np.ndarray) -> np.ndarray:
    """Ideal projective measurement of the states |bit, basis>.

    The same basis returns the encoded bit; a conjugate basis returns a coin flip.
    """
    return np.where(bases == with_bases, bits, random_bits(len(bits))).astype(np.uint8)


class PhotonBatch:
    """Qubits in flight. They can be measured once, after which they are gone."""

    def __init__(self, bits: np.ndarray, bases: np.ndarray):
        if len(bits) != len(bases):
            raise ValueError("bits and bases differ in length")
        self._state: tuple[np.ndarray, np.ndarray] | None = (bits, bases)
        self.n = len(bits)

    def measure(self, bases: np.ndarray) -> np.ndarray:
        if self._state is None:
            raise RuntimeError("these qubits were already measured")
        if len(bases) != self.n:
            raise ValueError("wrong number of measurement bases")
        (bits, prepared), self._state = self._state, None
        return measure(bits, prepared, bases)


def transmit(
    bits: np.ndarray, bases: np.ndarray, intercept: float = 0.0, noise: float = 0.0
) -> tuple[PhotonBatch, int]:
    """Send qubits through a channel with an optional intercept-resend attacker.

    Eve measures each qubit with probability `intercept` in a random basis and
    resends what she saw. The channel then flips each encoded bit with
    probability `noise`. Returns the batch and how many qubits Eve measured.
    The expected error rate on the sifted bits is noise + (1 - 2*noise) * intercept / 4.
    """
    n = len(bits)
    attacked = bernoulli(n, intercept)
    eve_bases = random_bits(n)
    eve_bits = measure(bits, bases, eve_bases)
    out_bits = np.where(attacked, eve_bits, bits).astype(np.uint8)
    out_bases = np.where(attacked, eve_bases, bases).astype(np.uint8)
    out_bits ^= bernoulli(n, noise).astype(np.uint8)
    return PhotonBatch(out_bits, out_bases), int(attacked.sum())
