# Quantum Secure Chat

A two-person, end-to-end encrypted chat that runs a BB84 quantum key exchange for every message, and holds the message back if the exchange shows signs of eavesdropping.

The quantum channel is **simulated**. The confidentiality you can rely on today comes from post-quantum cryptography (ML-KEM-768 with X25519). BB84 is layered on top, so its key can only add security and never weaken it. [docs/SECURITY.md](docs/SECURITY.md) states exactly what is and is not protected.

## Try it

Python 3.11 or newer.

```bash
python -m venv venv
venv\Scripts\activate          # Linux and macOS: source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Three browser tabs open: Alice, Bob, and Eve, who controls the network between them.

1. Send a message from Alice to Bob. The side panel shows how its key was made.
2. In Eve's tab, choose **Intercept everything**.
3. Send another message. The error rate jumps to about 25% and the message is never transmitted.
4. Choose **Stop attacking**, then **Send again** in Alice's tab.

## Use it on two computers

One person runs the relay, and both run their own client:

```bash
python app.py relay
python app.py chat --relay ws://RELAY-ADDRESS:8765/ws
```

One person creates an invite and gives it to the other over a channel they already trust. The relay never sees the invite, the keys or the messages.

## What happens when you press Send

1. **Qubits.** The sender prepares 32,768 random qubits. The receiver measures each in a random basis.
2. **Sifting.** They compare bases and keep the half that match.
3. **Error test.** A random quarter of those bits is compared. Above 11% errors, both sides stop.
4. **Error correction.** Cascade makes both keys identical and counts every parity bit it reveals.
5. **Verification.** A 64-bit universal hash confirms the keys match.
6. **Privacy amplification.** A Toeplitz hash compresses the result to 256 bits. If the finite-key bound says fewer than 256 bits are safe, both sides stop.
7. **Encryption.** That key, a fresh ML-KEM secret and the previous chain key together derive a one-time AES-256-GCM key.

## Code

| Path | Contents |
| --- | --- |
| `app.py` | Command line |
| `qchat/bb84.py` | Qubits, measurement, the simulated channel and Eve |
| `qchat/cascade.py` | Error correction |
| `qchat/privacy.py` | Finite-key length and privacy amplification |
| `qchat/crypto.py` | Invites, key schedule, authenticated encryption |
| `qchat/session.py` | The protocol between the two peers |
| `qchat/relay.py` | Untrusted relay and Eve's console |
| `qchat/node.py` | A person's local client and its interface |
| `experiments/run.py` | Reproduces [docs/RESULTS.md](docs/RESULTS.md) |

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

The tests cover the protocol under active attack (tampering, replay, reflection, a wrong invite), the real relay and clients over sockets, and a comparison of the simulated channel with Qiskit Aer.
