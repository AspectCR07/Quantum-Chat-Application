# Security model

## Summary

| Attacker | Message contents protected? | By what |
| --- | --- | --- |
| Someone recording the network, with a quantum computer later | Yes | ML-KEM-768, and the invite secret |
| A malicious relay that alters, replays, reorders or drops traffic | Yes; it can only interrupt | Invite-authenticated handshake, AES-256-GCM |
| Someone who breaks ML-KEM but not X25519, or the reverse | Yes | Both feed the same key derivation |
| Someone who later obtains the invite | Past chats yes; future chats no | Ephemeral keys |
| Eve on the simulated quantum channel | Yes, and detected above the limits below | BB84 |
| Malware on Alice's or Bob's computer | **No** | Out of scope |

## What BB84 contributes here

A simulator must know the state of every qubit it carries. The relay plays that role, so **against the relay itself, the simulated BB84 key adds nothing**. That is why the design does not depend on it: each message key is

```
HKDF(salt = previous chain key,
     input = fresh ML-KEM-768 secret || BB84 key,
     info  = session transcript, direction, exchange number)
```

An attacker who knows the BB84 key completely still faces ML-KEM, X25519 and the invite secret. With real quantum hardware in place of the simulator, the BB84 key would become an independent layer that does not rest on computational assumptions about key exchange. AES-256-GCM and HKDF would still be computational.

## Handshake

Both peers hold a 160-bit invite secret `S`, exchanged out of band. The relay sees only `HKDF(S, "room id")`.

1. Each sends a nonce, an ephemeral X25519 key and an ephemeral ML-KEM-768 key, with an HMAC keyed from `S`.
2. The peer with the larger nonce encapsulates to the other's ML-KEM key, also under HMAC.
3. The root key is `HKDF(salt = S, ML-KEM secret || X25519 secret, SHA-256 of all handshake bytes)`.
4. Both prove possession of the root key before any other traffic is accepted.

QKD needs an authenticated classical channel to resist a machine in the middle. The invite provides it. If the invite may have leaked before the chat, comparing the 60-digit safety code detects an active interceptor.

## BB84 parameters

| Parameter | Value |
| --- | --- |
| Qubits per message | 16,384 to 131,072 (default 32,768) |
| Bits tested | 25% of the sifted bits, chosen at random after measurement |
| Abort threshold | 11% error rate |
| Secrecy parameter | 10⁻⁹ |
| Verification hash | 64 bits |
| Key extracted | 256 bits, or none |

The extractable length follows Eq. (2) of Tomamichel, Lim, Gisin and Renner, *Tight finite-key analysis for quantum cryptography*, Nature Communications 3, 634 (2012), [arXiv:1103.4130](https://arxiv.org/abs/1103.4130):

```
l = n (1 - h(Q + mu)) - leak - log2(2 / (eps_sec^2 * eps_cor))
mu = sqrt((n + k) / (n k) * (k + 1) / k * ln(4 / eps_sec))
```

Two differences from that paper matter to a specialist. It tests in one basis and takes the key from the other with a tolerance fixed in advance. This code samples test bits from both bases and uses the observed error rate. Treat the length as an engineering estimate in the form of that bound, not as a proof for this exact protocol.

An intercepted fraction that is too small to trigger an abort is not reported as an attack. It is treated as noise, and what it could reveal is removed by privacy amplification. Eavesdropping and noise cannot be told apart by their error rate.

## Limitations

- **Simulation.** Ideal single photons, no loss, no dark counts, perfect detectors. Photon-number splitting, detector blinding, trojan-horse light and other hardware attacks are not modelled. Eve performs intercept-resend only, although the key length bound is not specific to that attack.
- **Metadata.** The relay learns IP addresses, timing, message sizes in 256-byte steps, and which rooms are active. Message sizes are further blurred by exchange traffic.
- **Transport.** `ws://` is enough for message contents. Put the relay behind TLS and use `wss://` to hide room ids and frame boundaries from the network.
- **Availability.** A relay or anyone on the path can stop the chat. Noise above the limit does too, by design.
- **Memory.** Keys are dropped after use, but Python cannot guarantee they are erased from memory. Chat history is held in memory only, and never written to disk.
- **Endpoints.** The local interface accepts only this computer, the right origin and a random token. Other software running as the same user can still read it.
- **Relay control.** The relay operator can change the simulated noise and interception. That is the point of the demonstration and is safe under this model, since the relay is not trusted.
- **Review.** This is a research demonstration. It has not been independently audited.
