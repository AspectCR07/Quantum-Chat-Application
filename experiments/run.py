"""Reproduce the figures and numbers in docs/RESULTS.md. Takes about 30 seconds.

    python experiments/run.py

These run the same functions as the chat, without the network.
"""
from __future__ import annotations

import json
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from qchat import bb84, cascade, privacy  # noqa: E402

OUT = ROOT / "docs" / "figures"
BLOCKS = (16384, 32768, 65536, 131072)
INTERCEPTS = [0, 0.05, 0.1, 0.15, 0.2, 0.25, 0.3, 0.35, 0.4, 0.45, 0.5, 0.6, 0.8, 1.0]
QBERS = [0, 0.01, 0.02, 0.03, 0.04, 0.05, 0.06, 0.07, 0.08]


def exchange(n: int, intercept: float, noise: float, reconcile: bool = True) -> dict:
    """One BB84 exchange with the chat's parameters."""
    bits, bases, other = (bb84.random_bits(n) for _ in range(3))
    batch, _ = bb84.transmit(bits, bases, intercept, noise)
    result, same = batch.measure(other), bases == other
    alice, bob = bits[same], result[same]
    k = len(alice) // 4
    test = bb84.random_subset_mask(len(alice), k) == 1
    qber = float((alice[test] != bob[test]).mean())
    alice, bob = alice[~test], bob[~test]
    out = {"qber": qber, "secret": 0, "correct": None}
    if qber > privacy.ABORT_QBER or not reconcile:
        return out
    seed = bytes(np.packbits(bb84.random_bits(256)))
    oracle, search, rounds = cascade.ParityOracle(alice, seed), cascade.correct(bob, seed, qber), 0
    queries = next(search)
    try:
        while True:
            rounds += 1
            queries = search.send(oracle.answer(queries))
    except StopIteration as done:
        fixed, leaked, _ = done.value
    except cascade.ReconciliationError:
        return out
    out["correct"] = bool((fixed == alice).all())
    out["secret"] = privacy.secret_length(len(alice), k, qber, leaked)
    out["leaked"], out["n"], out["rounds"] = leaked, len(alice), rounds
    return out


def original_accepts(n: int, intercept: float) -> bool:
    """Acceptance rule of the first version: half the sifted bits, 10 % threshold."""
    bits, bases, other = (bb84.random_bits(n) for _ in range(3))
    result = bb84.transmit(bits, bases, intercept)[0].measure(other)
    wrong = (bits != result)[bases == other]
    k = min(len(wrong), max(20, len(wrong) // 2))
    test = bb84.random_subset_mask(len(wrong), k) == 1
    return bool(wrong[test].mean() <= 0.10)


def job(args: tuple) -> object:
    kind, *rest = args
    if kind == "original":
        n, f, runs = rest
        return sum(original_accepts(n, f) for _ in range(runs)) / runs
    n, f, e, runs = rest
    return [exchange(n, f, e) for _ in range(runs)]


def style(ax, title: str, x: str, y: str) -> None:
    ax.set_title(title, loc="left", fontsize=12, color="#1c1a40", pad=12)
    ax.set_xlabel(x, color="#565778")
    ax.set_ylabel(y, color="#565778")
    ax.tick_params(colors="#565778", length=0)
    ax.grid(axis="y", color="#dde3ef", linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color("#c3cadb")


def save(fig, name: str) -> None:
    fig.savefig(OUT / name, dpi=200, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    with ProcessPoolExecutor(max_workers=4) as pool:
        attack = pool.map(job, [("new", 32768, f, 0.0, 40) for f in INTERCEPTS])
        old = {
            n: pool.map(job, [("original", n, f, 4000) for f in INTERCEPTS]) for n in (128, 256)
        }
        rate = {n: pool.map(job, [("new", n, 0.0, q, 4) for q in QBERS]) for n in BLOCKS}
        reliability = pool.map(job, [("new", 32768, 0.0, 0.03, 50) for _ in range(20)])
        attack = list(attack)
        old = {n: list(v) for n, v in old.items()}
        rate = {n: list(v) for n, v in rate.items()}
        reliability = [r for part in reliability for r in part]

    # Figure 1: does the simulated channel follow the theory?
    qbers = np.array([[r["qber"] for r in runs] for runs in attack])
    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    x = np.array(INTERCEPTS) * 100
    ax.plot(x, x / 4, color="#1a5fc4", linewidth=2, label="Theory, f / 4")
    ax.errorbar(x, qbers.mean(1) * 100, qbers.std(1) * 200, fmt="o", ms=6, color="#b3216c",
                capsize=2, label="Simulated, mean ± 2 SD")
    ax.axhline(11, color="#1c1a40", linewidth=1, linestyle=(0, (4, 3)))
    ax.text(100, 11.4, "Abort limit, 11%", ha="right", va="bottom", color="#1c1a40", fontsize=9)
    ax.legend(frameon=False, loc="upper left")
    style(ax, "Eavesdropping raises the error rate as predicted",
          "Qubits intercepted (%)", "Error rate in test bits (%)")
    save(fig, "qber.png")

    # Figure 2: how often is an attacked exchange accepted?
    accepted = [np.mean([r["secret"] >= privacy.KEY_BITS for r in runs]) for runs in attack]
    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    for values, color, label in (
        (accepted, "#1a5fc4", "This version, 32,768 qubits"),
        (old[256], "#b3216c", "First version, 256 qubits"),
        (old[128], "#b26a00", "First version, 128 qubits"),
    ):
        ax.plot(x, np.array(values) * 100, color=color, linewidth=2, marker="o", ms=5, label=label)
    ax.legend(frameon=False, loc="upper right")
    style(ax, "How often an attacked exchange is accepted",
          "Qubits intercepted (%)", "Exchanges accepted (%)")
    save(fig, "acceptance.png")

    # Figure 3: finite-key rate.
    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    for n, color in zip(BLOCKS, ("#8fb8ee", "#5a93de", "#1a5fc4", "#0d3a80")):
        y = [100 * np.mean([r["secret"] for r in runs]) / n for runs in rate[n]]
        ax.plot(np.array(QBERS) * 100, y, color=color, linewidth=2, marker="o", ms=5,
                label=f"{n:,} qubits")
    ax.legend(frameon=False, loc="upper right")
    style(ax, "Larger blocks tolerate more noise",
          "Channel noise (%)", "Secret bits per 100 qubits")
    save(fig, "key_rate.png")

    h = privacy.binary_entropy
    summary = {
        "reconciliation_runs_at_3pct": len(reliability),
        "reconciliation_failures": sum(r["correct"] is not True for r in reliability),
        "reconciliation_efficiency": round(
            float(np.mean([r["leaked"] / (r["n"] * h(0.03)) for r in reliability if "n" in r])), 3),
        "parity_round_trips_mean": round(
            float(np.mean([r["rounds"] for r in reliability if "n" in r])), 1),
        "full_intercept_qber_mean": round(float(qbers[-1].mean()), 4),
        "acceptance_by_intercept": {
            str(f): {"now": float(a), "first_256": o2, "first_128": o1}
            for f, a, o2, o1 in zip(INTERCEPTS, accepted, old[256], old[128])
        },
        "secret_bits_mean": {
            str(n): {str(q): round(float(np.mean([r["secret"] for r in runs])))
                     for q, runs in zip(QBERS, rate[n])}
            for n in BLOCKS
        },
    }
    (OUT / "results.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
