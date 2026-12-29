"""Optional Qiskit view of the first qubits of an exchange."""
from __future__ import annotations

import base64
import importlib.util
import io
import threading

_lock = threading.Lock()  # matplotlib is not thread safe

AVAILABLE = all(importlib.util.find_spec(m) for m in ("qiskit", "matplotlib", "pylatexenc"))


def bb84_circuit(bits: list[int], bases: list[int], measure_bases: list[int]):
    """Prepare |bit, basis> on each qubit and measure it in the receiver's basis."""
    from qiskit import QuantumCircuit

    n = len(bits)
    qc = QuantumCircuit(n, n)
    for i in range(n):
        if bits[i]:
            qc.x(i)
        if bases[i]:
            qc.h(i)
    qc.barrier()
    for i in range(n):
        if measure_bases[i]:
            qc.h(i)
    qc.barrier()
    qc.measure(range(n), range(n))
    return qc


def circuit_png(bits: list[int], bases: list[int], measure_bases: list[int]) -> str:
    """The circuit as a data: URL."""
    with _lock:
        import matplotlib

        matplotlib.use("Agg")
        from matplotlib.figure import Figure

        figure: Figure = bb84_circuit(bits, bases, measure_bases).draw(output="mpl", scale=0.8)
        out = io.BytesIO()
        figure.savefig(out, format="png", dpi=130, bbox_inches="tight")
        import matplotlib.pyplot as plt

        plt.close(figure)
    return "data:image/png;base64," + base64.b64encode(out.getvalue()).decode()
