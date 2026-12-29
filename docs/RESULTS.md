# Results

Regenerate with `python experiments/run.py` (about 30 seconds). Raw numbers are in [figures/results.json](figures/results.json). Runs use fresh randomness, so values vary slightly.

## Eavesdropping is visible

![Error rate against interception](figures/qber.png)

Intercept-resend on a fraction *f* of the qubits should give an error rate of *f*/4. The simulated channel agrees (40 exchanges per point, 32,768 qubits each). Full interception gave a mean of 24.9%.

## Attacked exchanges are refused

![Acceptance against interception](figures/acceptance.png)

The first version of this project tested a few dozen bits against a 10% threshold. It accepted a fully intercepted exchange in 2.1% of runs at 128 qubits and 0.18% at 256 (4,000 runs per point), and accepted 25% interception most of the time.

This version accepted none of the 40 exchanges at each point from 25% interception upwards. It does accept lighter interception, and there it matters that the key is shortened by more than Eve could have learned. The first version had no such step.

## The cost of a finite block

![Key rate against noise](figures/key_rate.png)

Four exchanges per point. A 256-bit key needs at least 256 secret bits from the block. The default block delivers that up to about 5% noise, and 131,072 qubits up to about 7%.

## Error correction

At 3% noise and 32,768 qubits, over 1,000 exchanges:

| Measure | Value |
| --- | --- |
| Keys left different after correction | 0 |
| Bits revealed, relative to the Shannon limit | 1.17 |
| Round trips | 45.7 on average |

The round trips set the delay on a real network: at 50 ms per round trip, a noisy message takes roughly 2.5 seconds. On one computer, a message without noise takes about 0.1 seconds.

In the first version, both people used one shared key object, so mismatched keys went unnoticed. Comparing the two sides' bits at 3% noise showed that they differed in 87% of accepted exchanges (3,000 runs of the original code at 256 qubits, commit `f53187a`; not part of the script above).
