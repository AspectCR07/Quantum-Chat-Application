"""Cascade error correction.

Bob corrects his sifted key towards Alice's by comparing block parities. Every
parity Alice discloses is counted, because privacy amplification has to remove
that much information again.

`correct` is a generator: it yields arrays of (pass, start, end) queries and is
sent the matching parities. That keeps the algorithm free of any networking.
"""
from __future__ import annotations

import hashlib
import math
from collections.abc import Generator

import numpy as np

GROWING_PASSES = 4
FINAL_PASSES = 12  # half-length blocks; each catches a leftover error pair with p >= 1/2
PASSES = GROWING_PASSES + FINAL_PASSES
MIN_QBER = 0.002  # keeps first-pass blocks short enough when no test bit was wrong


class ReconciliationError(Exception):
    pass


def permutation(seed: bytes, index: int, n: int) -> np.ndarray:
    """Public shuffle for one pass, identical on every platform and numpy version."""
    if index == 0:
        return np.arange(n)
    stream = hashlib.shake_256(b"qchat cascade" + bytes([index]) + seed).digest(8 * n)
    return np.argsort(np.frombuffer(stream, dtype="<u8"), kind="stable")


def _prefix_parity(bits: np.ndarray) -> np.ndarray:
    return np.concatenate(([0], np.bitwise_xor.accumulate(bits))).astype(np.uint8)


def _block_edges(n: int, qber: float) -> list[np.ndarray]:
    first = max(4, math.ceil(0.73 / max(qber, MIN_QBER)))
    half = max(1, math.ceil(n / 2))
    sizes = [min(first * 2**i, half) for i in range(GROWING_PASSES)] + [half] * FINAL_PASSES
    return [np.append(np.arange(0, n, size), n) for size in sizes]


class ParityOracle:
    """Alice's side: answers parity queries and counts what they disclose."""

    def __init__(self, bits: np.ndarray, seed: bytes):
        self._bits, self._seed = bits, seed
        self._prefix: dict[int, np.ndarray] = {}
        self.leaked = 0

    def answer(self, queries: np.ndarray) -> np.ndarray:
        n = len(self._bits)
        q = np.asarray(queries, dtype=np.int64)
        if q.ndim != 2 or q.shape[1] != 3 or len(q) == 0:
            raise ReconciliationError("malformed parity query")
        passes, start, end = q.T
        if passes.min() < 0 or passes.max() >= PASSES or start.min() < 0 or end.max() > n:
            raise ReconciliationError("parity query out of range")
        if (start >= end).any():
            raise ReconciliationError("empty parity query")
        self.leaked += len(q)
        if self.leaked > n:
            raise ReconciliationError("error correction would disclose the whole key")
        out = np.empty(len(q), dtype=np.uint8)
        for p in np.unique(passes).tolist():
            if p not in self._prefix:
                self._prefix[p] = _prefix_parity(self._bits[permutation(self._seed, p, n)])
            rows = passes == p
            out[rows] = self._prefix[p][end[rows]] ^ self._prefix[p][start[rows]]
        return out


def correct(
    bits: np.ndarray, seed: bytes, qber: float
) -> Generator[np.ndarray, np.ndarray, tuple[np.ndarray, int, int]]:
    """Bob's side. Returns (corrected bits, parities disclosed, bits flipped)."""
    n = len(bits)
    bits = bits.copy()
    edges = _block_edges(n, qber)
    perms = [permutation(seed, p, n) for p in range(PASSES)]

    top = np.concatenate(
        [np.column_stack((np.full(len(e) - 1, p), e[:-1], e[1:])) for p, e in enumerate(edges)]
    )
    answers = yield top
    leaked, flipped = len(top), 0
    theirs = np.split(answers, np.cumsum([len(e) - 1 for e in edges])[:-1])
    known: dict[tuple[int, int, int], int] = {}

    current = 0
    while current < PASSES:
        # Always work on the earliest pass with a mismatch: its blocks are the
        # shortest. Blocks within one pass are disjoint, so no error is hit twice.
        for p in range(current + 1):
            prefix = _prefix_parity(bits[perms[p]])
            mine = prefix[edges[p][1:]] ^ prefix[edges[p][:-1]]
            bad = np.flatnonzero(mine != theirs[p])
            if len(bad):
                break
        else:
            current += 1
            continue

        blocks = [(int(edges[p][i]), int(edges[p][i + 1])) for i in bad]
        for (s, e), i in zip(blocks, bad):
            known[p, s, e] = int(theirs[p][i])
        found: list[int] = []
        while blocks:
            wide = []
            for s, e in blocks:
                if e - s == 1:
                    found.append(s)
                else:
                    wide.append((s, (s + e) // 2, e))
            ask = [(p, s, m) for s, m, _ in wide if (p, s, m) not in known]
            if ask:
                leaked += len(ask)
                if leaked > n:
                    raise ReconciliationError("too many errors to correct")
                answers = yield np.array(ask)
                known.update(zip(ask, answers.tolist()))
            blocks = []
            for s, m, e in wide:
                left = known[p, s, m]
                known[p, m, e] = known[p, s, e] ^ left
                blocks.append((s, m) if int(prefix[m] ^ prefix[s]) != left else (m, e))
        bits[perms[p][found]] ^= 1
        flipped += len(found)
        if flipped > n:  # only reachable if the answers contradict each other
            raise ReconciliationError("inconsistent parities")
    return bits, leaked, flipped
