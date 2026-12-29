# Quantum Secure Chat

A two-person, end-to-end encrypted chat that runs a BB84 quantum key exchange for every message. If the exchange shows signs of eavesdropping, the message is never sent.

![A message held back because the error rate reached about 25%](docs/images/blocked.png)

> **The quantum channel is simulated.** The protection you can rely on today comes from post-quantum cryptography: ML-KEM-768 combined with X25519. BB84 is layered on top, so it can only add security. This is a research demonstration and has not been independently audited. See the [security model](docs/SECURITY.md).

**Contents:** [Quick start](#quick-start) | [Live attack demo](#live-attack-demo) | [Two computers](#use-it-on-two-computers) | [How it works](#how-it-works) | [Results](#results) | [Limitations](#limitations) | [Development](#development)

## Features

- **A new key for every message**, made from a full BB84 exchange, a fresh ML-KEM secret and the previous key.
- **Complete BB84 processing:** sifting, error estimation, Cascade error correction, verification and privacy amplification with a finite-key bound.
- **Fails closed.** Too many errors, too short a key or a mismatch stops the message before it is encrypted.
- **An untrusted relay.** It forwards sealed data and never sees the invite, the keys or the messages.
- **A console for Eve**, to intercept qubits, add noise and see exactly what an attacker sees.
- **An inspector for every key:** the qubits, the error rate, the bits lost at each step and the Qiskit circuit.

## Quick start

You need Python 3.11 or newer.

```bash
git clone https://github.com/AspectCR07/Quantum-Chat-Application.git
cd Quantum-Chat-Application
python -m venv venv
venv\Scripts\activate          # Linux and macOS: source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Three browser tabs open: Alice, Bob, and Eve, who controls the network between them. After installation, no internet connection is needed.

## Live attack demo

1. Send a message from Alice to Bob. The side panel shows how its key was made.
2. In Eve's tab, choose **Intercept everything**.
3. Send another message. The error rate jumps to about 25% and the message is held back.
4. Choose **Stop attacking**, then **Send again** in Alice's tab. The message arrives.

![Eve's console with all qubits intercepted and only sealed traffic captured](docs/images/eve.png)

## Use it on two computers

One person runs the relay. Both people run their own client:

```bash
python app.py relay
python app.py chat --relay ws://RELAY-ADDRESS:8765/ws
```

One of them creates an invite and gives it to the other over a channel they already trust. **Verify contact** shows a 60-digit code to compare if the invite might have leaked.

If the clients cannot connect, check that the relay computer's firewall allows port 8765.

## How it works

```mermaid
flowchart LR
    A["Alice's client<br>holds her keys"] <-->|sealed frames| R["Untrusted relay"]
    R <-->|sealed frames| B["Bob's client<br>holds his keys"]
    A -->|qubits| Q["Simulated quantum channel<br>noise and Eve"]
    Q -->|qubits| B
```

The relay process also runs the simulated quantum channel.

When the chat opens, both clients agree on a root key from ML-KEM-768, X25519 and the invite. Then, for each message:

| Step | What happens |
| --- | --- |
| 1. Qubits | The sender prepares 32,768 random qubits. The receiver measures each in a random basis. |
| 2. Sifting | They compare bases and keep the half that match. |
| 3. Error test | They compare a random quarter of those bits. Above 11% errors, both stop. |
| 4. Correction | Cascade makes both keys identical and counts every parity bit it reveals. |
| 5. Verification | A 64-bit universal hash confirms that the keys match. |
| 6. Amplification | A Toeplitz hash compresses the result to 256 bits. If fewer than 256 bits are safe, both stop. |
| 7. Encryption | The BB84 key, a fresh ML-KEM secret and the previous chain key derive a one-time AES-256-GCM key. |

![A delivered message and the key exchange behind it](docs/images/chat.png)

Intercepting a qubit means measuring it without knowing its basis. A wrong guess disturbs it, so an attacker who intercepts everything causes errors in about a quarter of the sifted bits.

## Results

| Measurement | Result |
| --- | --- |
| Error rate under full interception (theory: 25%) | 24.9% |
| Exchanges accepted with 25% or more intercepted | 0 of 40 at each level tested |
| Keys left different after correction, at 3% noise | 0 of 1,000 |
| Bits revealed by error correction, relative to the Shannon limit | 1.17 |
| Delivery time on one computer, no noise | About 0.1 s |

![The simulated error rate follows the theoretical line](docs/figures/qber.png)

[docs/RESULTS.md](docs/RESULTS.md) has the method, the other figures and a comparison with the first version of this project. Reproduce the figures with `python experiments/run.py`.

## Limitations

- The simulator knows every qubit, so BB84 adds no protection against the relay itself. ML-KEM, X25519 and the invite do.
- The simulation assumes ideal single photons, no loss and perfect detectors. Attacks on quantum hardware are not modelled.
- The key-length formula follows a published bound, but it is an estimate for this protocol, not a proof.
- The relay can see IP addresses, timing and approximate sizes, and can interrupt a chat.
- Chat history is kept in memory only and is gone when you close the client.

[docs/SECURITY.md](docs/SECURITY.md) covers the attackers considered, the handshake and all parameters.

## Development

```bash
pip install -r requirements-dev.txt
pytest
```

The tests cover active attacks on the protocol (tampering, replay, reflection, a wrong invite), the real relay and clients over sockets, and a comparison of the simulated channel with Qiskit Aer.

| Path | Contents |
| --- | --- |
| [`app.py`](app.py) | Command line |
| [`qchat/bb84.py`](qchat/bb84.py) | Qubits, measurement, the simulated channel and Eve |
| [`qchat/cascade.py`](qchat/cascade.py) | Error correction |
| [`qchat/privacy.py`](qchat/privacy.py) | Finite-key length and privacy amplification |
| [`qchat/crypto.py`](qchat/crypto.py) | Invites, key schedule, authenticated encryption |
| [`qchat/session.py`](qchat/session.py) | The protocol between the two clients |
| [`qchat/relay.py`](qchat/relay.py) | Relay and Eve's console |
| [`qchat/node.py`](qchat/node.py) | A person's local client and its interface |
| [`qchat/circuits.py`](qchat/circuits.py) | Qiskit circuit view |
| [`experiments/run.py`](experiments/run.py) | Reproduces the results |

## References

- C. H. Bennett and G. Brassard, "Quantum cryptography: Public key distribution and coin tossing", 1984.
- G. Brassard and L. Salvail, "Secret-key reconciliation by public discussion", EUROCRYPT 1993. The Cascade protocol.
- M. Tomamichel, C. C. W. Lim, N. Gisin and R. Renner, "Tight finite-key analysis for quantum cryptography", Nature Communications 3, 634 (2012). [arXiv:1103.4130](https://arxiv.org/abs/1103.4130)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final), 2024.

## License

[MIT](LICENSE) © 2026 Mitthilesh
