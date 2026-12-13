# Man-in-the-Middle Attacks and Secure Communication Using Symmetric Key Distribution

**Diego Quinones** (802-22-4049) and **Eric Rivera** (802-20-5547)

This project compares plaintext TCP with KDC-issued AES-128-GCM sessions on loopback. The assignment defines six experiments. The file `benchmark.csv` contains both endpoints’ observations and the Table 4 summaries.

## Run the benchmark

From the project directory, run both commands. Install dependencies only once.

```sh
python3 -m pip install -r requirements-benchmark.txt
python3 -B benchmark.py
```

Each run starts all services, runs 30 trials per experiment, and replaces `benchmark.csv` and the three graphs.

## Tasks 1–4 — Implementation and evidence

| Task | What to check |
| --- | --- |
| 1. Plaintext TCP | The driver sends `100`, `0` and `-3.50`. The server logs each value and the client verifies the echo before acknowledging it. |
| 2. Interception and modification | E1 forwards the value. E2 shows the relay display. In E3, compare the server’s receipt with the client’s echo in the terminal or CSV. |
| 3. Symmetric key distribution | The encrypted driver verifies that two connections using the same pair of master keys obtain different session keys. Both endpoints confirm possession before exchanging values. |
| 4. Encrypted communication | Compare E5 and E6 to E2 and E3. The separate receiver checks show what happens with a damaged tag and a wrong key. |

The client and server each share a different 128-bit master key with the KDC. The KDC wraps a fresh session key for each recipient. The client forwards the server’s sealed ticket. The handshake binds the exchange to the server’s session identifier. AES-GCM application records use separate direction prefixes and counters for their nonces. No keys appear in the CSV.

For a custom exchange, run `python3 -B driver.py --kdc -manual 100 0 -3.50`. Use `--no-kdc` for plaintext. The driver also supports `--connect` for existing services.

## Task 5 — Experimental evaluation and performance analysis

The included run contains six summaries, 180 live messages, one control summary and 30 separate receiver checks. Each connection carries one measured value. The order reverses each round. Plaintext connections use a readiness round trip before timing. Encrypted connections use the project’s handshake. The benchmark checks session keys for reuse across the run.

### Table 4 — Results from the included run

| Experiment | Mode | Messages | Attack success β | Mean latency t_c (ms) | Mean key time t_k (ms) |
| --- | --- | ---: | ---: | ---: | ---: |
| E1 | Plaintext forwarding | 30 | — | 0.2486 | — |
| E2 | Plaintext interception | 30 | — | 0.2570 | — |
| E3 | Plaintext modification | 30 | 100% | 0.2698 | — |
| E4 | KDC + AES forwarding | 30 | — | 0.3428 | 1.5654 |
| E5 | KDC + AES interception | 30 | — | 0.3036 | 1.4357 |
| E6 | KDC + AES modification | 30 | 0% | 0.3239 | 1.3738 |

A dash or empty CSV field means that a measurement does not apply or no acknowledgment arrived. Zero is a measured result. After a rerun, use the new `summary` rows for Table 4.

