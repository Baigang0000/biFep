# Evaluation profiles

`default.json` is the concrete baseline. It fixes protocol and schedule
parameters, deterministic seed, logical run bound, TCP receive deadline, and
timed-mode clock parameters.

The baseline uses AES-256-GCM through the implementation constants; 4-byte
inner lengths, 1-byte frame tags, 1,024-byte DATA chunks, 4,096-byte lower
records, and a `2^32` per-direction record limit. It caps sender lower
plaintext at 8 MiB, input to one receive call at 8 MiB, incomplete residual
wrapper plaintext at 1 MiB, and an unchanged incomplete object at 64 receive
calls. These caps are explicit implementation-safety/adapter policies, not
theorem-level construction parameters.

`Gamma_A(t)=1200` and `Gamma_B(t)=1000` are constant for every live epoch.
Visible close is allowed every fourth epoch through the 64-epoch run bound.
The TCP receive timeout is 1,000 ms. Timed mode uses a public 20 ms epoch and
2 ms clock-skew tolerance.

The full evaluator expands that profile into the predeclared matrix:

- reliable delivery: direct, one-byte, deterministic random fragmentation,
  exact boundary splits, delayed delivery, and coalescing;
- schedules: one-byte minimum, overhead-adjacent, record-adjacent,
  MTU-adjacent, constant asymmetric, and varying;
- workloads: idle, one-directional, symmetric/asymmetric full duplex,
  alternating request/response, bursts, and below/above-capacity load;
- active transformations: bit flips, insertion, deletion, truncation,
  duplication, replay, injection, and reflection, independently in both
  directions and simultaneously;
- close: no close, both one-sided roles, simultaneous, both staggered orders,
  backlog, boundary placement, sparse/dense/no-future buckets, and active
  mutations around FIN;
- implementation observations: real TCP, PCAP when capture permission is
  available, timed epochs, and performance baselines.

Each active scenario uses paired control and mutation runs with the same
schedule, application history, and seed. The baseline repetition policy is 30
pairs. Any runtime-motivated reduction is recorded in `manifest.json`.

The evaluator writes evaluation schema version 1 and shared trace schema
version 2. Its useful-input measurement is DATA atomically admitted by the
sender, not merely offered by the workload. Offered/admitted bytes, generated
and authenticated DUMMY payload, pre-MiTM BD-FEP API output, post-MiTM bytes,
delivered bytes, socket writes, and captured TCP segment payload are separate
fields. Control/instrumentation traffic is excluded.

`evaluate` covers deterministic conformance, passive sanity checks, and
in-memory performance. Real TCP, PktMon capture, and independently timed
experiments are separate commands documented in `docs/reproduction.md`.
PktMon capture requires administrator access on the evaluated Windows host.
If permission or any capture stage fails, the runner emits a structured
failure artifact; no PCAP or packet-level observation may be fabricated.

The separate `datagram` command evaluates the UDP construction. It exhausts
chaff payload lengths 0 through 1,500 plus 65,507, checks authenticated DATA
boundaries, rotates active modifications across both directions, verifies
independent recovery, replay rejection, out-of-order delivery, and
loss-delayed close, runs finite passive byte diagnostics and repeated atomic
performance trials, and performs a real one-host UDP loopback run. Socket
payload accounting is not packet capture: UDP/IP headers, path fragmentation,
and Internet-path behavior remain unmeasured.
