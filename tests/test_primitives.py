import math

import numpy as np
import pytest

from qchat import bb84, cascade, privacy
from qchat.crypto import Invite, MessageChain, SealedStream, pad, unpad


# ---- quantum channel ---------------------------------------------------------


@pytest.mark.parametrize("intercept,noise", [(0, 0), (1, 0), (0.4, 0), (0, 0.05), (1, 0.05)])
def test_error_rate_matches_theory(intercept, noise):
    n = 400_000
    bits, bases, other = (bb84.random_bits(n) for _ in range(3))
    batch, measured = bb84.transmit(bits, bases, intercept, noise)
    result = batch.measure(other)
    same = bases == other
    expected = noise + (1 - 2 * noise) * intercept / 4
    assert abs((bits != result)[same].mean() - expected) < 0.005
    assert abs((bits != result)[~same].mean() - 0.5) < 0.005  # wrong basis: coin flip
    assert abs(measured / n - intercept) < 0.005


def test_qubits_can_only_be_measured_once():
    batch, _ = bb84.transmit(bb84.random_bits(8), bb84.random_bits(8))
    batch.measure(bb84.random_bits(8))
    with pytest.raises(RuntimeError):
        batch.measure(bb84.random_bits(8))


def test_random_subset_size():
    for k in (0, 1, 500, 1000):
        assert bb84.random_subset_mask(1000, k).sum() == k


def test_channel_agrees_with_qiskit():
    """Every (bit, preparation, measurement) case gives the distribution Qiskit computes."""
    pytest.importorskip("qiskit_aer")
    from qiskit import transpile
    from qiskit_aer import AerSimulator

    from qchat.circuits import bb84_circuit

    simulator, shots = AerSimulator(), 20_000
    for case in range(8):
        bit, basis, measure = case & 1, case >> 1 & 1, case >> 2 & 1
        circuit = transpile(bb84_circuit([bit], [basis], [measure]), simulator)
        qiskit_p = simulator.run(circuit, shots=shots).result().get_counts().get("1", 0) / shots
        full = lambda v: np.full(shots, v, dtype=np.uint8)
        ours = bb84.measure(full(bit), full(basis), full(measure)).mean()
        assert abs(qiskit_p - ours) < 0.03, (bit, basis, measure)


# ---- error correction --------------------------------------------------------


def reconcile(alice, bob, qber, seed=b"s" * 32):
    oracle = cascade.ParityOracle(alice, seed)
    search = cascade.correct(bob, seed, qber)
    queries = next(search)
    while True:
        try:
            queries = search.send(oracle.answer(queries))
        except StopIteration as done:
            fixed, leaked, flipped = done.value
            assert leaked == oracle.leaked  # both sides must charge the same leakage
            return fixed, leaked, flipped


@pytest.mark.parametrize(
    "n,qber", [(n, 0.0) for n in (1, 2, 7, 100)] + [(n, q) for n in (6001, 12288) for q in (0, 0.01, 0.05)]
)
def test_cascade_corrects(n, qber):
    alice = bb84.random_bits(n)
    errors = bb84.bernoulli(n, qber)
    bob = alice ^ errors.astype(np.uint8)
    try:
        fixed, _, flipped = reconcile(alice, bob, qber)
    except cascade.ReconciliationError:
        assert n < 100  # would disclose the whole key
        return
    assert (fixed == alice).all()
    assert flipped == errors.sum()


def test_cascade_is_reliable_and_efficient():
    n, qber = 12288, 0.03
    ratios = []
    for i in range(60):
        alice = bb84.random_bits(n)
        bob = alice ^ bb84.bernoulli(n, qber).astype(np.uint8)
        fixed, leaked, _ = reconcile(alice, bob, qber, bytes([i]) * 32)
        assert (fixed == alice).all()
        ratios.append(leaked / (n * privacy.binary_entropy(qber)))
    assert 1.0 < np.mean(ratios) < 1.25  # the Shannon limit is 1


def test_oracle_rejects_bad_queries():
    oracle = cascade.ParityOracle(bb84.random_bits(100), b"s" * 32)
    for bad in ([[0, 0, 101]], [[99, 0, 5]], [[0, 5, 5]], [[0, 6, 5]], [[0, 1]]):
        with pytest.raises(cascade.ReconciliationError):
            oracle.answer(np.array(bad))
    with pytest.raises(cascade.ReconciliationError):
        oracle.answer(np.array([[0, i, i + 1] for i in range(100)] + [[0, 0, 2]]))


# ---- privacy amplification -----------------------------------------------------


def test_toeplitz_matches_explicit_matrix():
    n, m = 37, 11
    bits, seed = bb84.random_bits(n), bb84.random_bits(n + m - 1)
    matrix = np.array([[seed[i - j + n - 1] for j in range(n)] for i in range(m)], dtype=int)
    assert (privacy.toeplitz_hash(bits, seed, m) == matrix @ bits % 2).all()


def test_secret_length():
    length = privacy.secret_length
    # Value worked out by hand from the formula in the module docstring.
    n, k = 12288, 4096
    mu = math.sqrt((n + k) / (n * k) * (k + 1) / k * math.log(4e9))
    h = -mu * math.log2(mu) - (1 - mu) * math.log2(1 - mu)
    assert length(n, k, 0.0, 100) == math.floor(n * (1 - h) - 100 - math.log2(2e18) - 64)
    assert length(n, k, 0.02, 0) < length(n, k, 0.01, 0)
    assert length(n, k, 0.01, 500) == length(n, k, 0.01, 0) - 500
    correction = round(n * privacy.binary_entropy(0.25))
    assert length(n, k, 0.25, correction) == length(0, 0, 0, 0) == 0


# ---- cryptography ----------------------------------------------------------------


def test_invite_round_trip():
    invite = Invite.new()
    again = Invite.parse("  " + invite.text.lower().replace("-", " ") + "\n")
    assert (again.room, again.psk) == (invite.room, invite.psk)
    assert invite.psk.hex() not in invite.room
    for bad in ("", "ABCD", invite.text[:-1], invite.text + "AAAA", "!" * 32, "é" * 32):
        with pytest.raises(ValueError):
            Invite.parse(bad)


def test_padding_hides_length():
    assert len(pad(b"")) == len(pad(b"x" * 252)) == 256
    for size in (0, 1, 251, 252, 253, 5000):
        assert unpad(pad(b"x" * size)) == b"x" * size
    with pytest.raises(ValueError):
        unpad(b"\xff\xff\xff\xff1234")


def test_sealed_stream_rejects_replay_and_reorder():
    out, into = SealedStream(b"k" * 32, b"c"), SealedStream(b"k" * 32, b"c")
    first, second = out.seal(b"1"), out.seal(b"2")
    assert into.open(first) == b"1"
    with pytest.raises(Exception):
        into.open(first)
    late = SealedStream(b"k" * 32, b"c")
    with pytest.raises(Exception):
        late.open(second)


def test_message_key_needs_every_secret():
    def chains():
        return MessageChain(b"c" * 32, b"x"), MessageChain(b"c" * 32, b"x")

    for kem, qkd, xid in [(b"X", b"q", "A1"), (b"k", b"X", "A1"), (b"k", b"q", "A2")]:
        out, into = chains()
        with pytest.raises(Exception):
            into.decrypt(kem, qkd, xid, out.encrypt(b"k", b"q", "A1", "hi"))
    out, into = chains()
    one, two = (out.encrypt(b"k", b"q", "A1", "hi") for _ in range(2))
    assert one != two  # the chain moved even with identical inputs
    assert into.decrypt(b"k", b"q", "A1", one) == into.decrypt(b"k", b"q", "A1", two) == "hi"
