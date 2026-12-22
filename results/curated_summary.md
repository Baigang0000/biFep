# BD-FEP evaluation: curated artifact audit

> **Current NDSS snapshot (2026-08-13).** The paper cites source hash
> `2a5b6020bd76672eaf7d6a6dbe7c0956597adabda6d3e9fea50ac556533c2ac5`
> and runs `full-20260813-perf-v1`, `tcp-20260813-perf-v1`,
> `timed-{5,10,20,50,100}ms-20260813-perf-v1`,
> `datagram-20260813-perf-v1`, and `sweeps-20260813-perf-v1`. The set has
> 62,119 stream + 3,328 datagram + 240 sweep assertions, zero failures, and
> 75 passing tests in debug and release. The generator verifies the common
> source hash and all available manifest digests. The material below is
> retained only as a historical audit.
>
> **Superseded (2026-08-04).** This audit describes the July 28 run set and
> executable-source hash `4d90b7bd…f7f72`. The NDSS 2027 draft in
> [`../NDSS_2027/`](../NDSS_2027/) cites the refreshed run set with source
> hash `da5bc25663d98e9afb54a3e4fb9a6f698f58d5ba7c162c0761db5fdd20f5b6ca`:
> `full-20260803-ndss-v2`, `tcp-20260803-ndss-v2`, `timed-20260803-ndss-v2`,
> `timed-sweep-{5,10,50,100}ms-20260803`, `datagram-20260803-ndss-v2`,
> `sweeps-20260803`, and `criterion-20260804-ndss`. Headlines of the
> refreshed set: 62,119 stream + 3,328 datagram + 231 sweep assertions, zero
> failures; 74 tests pass in debug and release; wall-clock medians differ
> from the table below because they are per-run measurements. Every number in
> the NDSS draft is generated from those artifacts by
> `tools/make_numbers.py`; this file remains as the audit of the earlier
> frozen set and its per-value derivations below were not recomputed.

This document reports only values observed in the frozen evaluation artifacts. It
does not treat finite tests as a proof of correctness or computational
indistinguishability.

## Evidence labels and frozen artifact set

- **[D] Authoritative deterministic conformance:** exact logical epochs, direct
  byte-stream delivery, protocol assertions, state transitions, and active
  mutation semantics.
- **[T] TCP adapter observation:** loopback socket behavior and length
  accounting. Deterministic conformance remains authoritative.
- **[W] Timed systems observation:** optional wall-clock implementation
  behavior; timing is not normative BD-FEP semantics.
- **[B] Blocked observation:** an intended measurement that could not be
  collected and is not replaced with synthetic evidence.
- **[Derived]** A statistic recomputed from artifact rows rather than copied
  from a summary field.

| Evidence | Frozen directory | Internal artifact hashes | Executable-source SHA-256 |
|---|---|---:|---|
| [D] | `results/runs/full-20260728-canonical` | 15/15 matched | `4d90b7bd7e5a69ee2b6421e1b0782da8bff0f11113aa4c4ae0a35aea391f7f72` |
| [T] | `results/runs/tcp-20260728-final` | 6/6 matched | same |
| [W] | `results/runs/timed-20260728-canonical` | 32/32 matched | same |
| [B] | `results/runs/tcp-capture-20260728-final` | 2/2 matched | same |
| [D] Supplemental microbenchmarks | `results/runs/criterion-20260728-canonical` | 54-file tree hash matched | same |

The source-hash scope is executable/reproducibility input: `src/**`,
`tests/**`, `benches/**`, `Cargo.toml`, `Cargo.lock`,
`rust-toolchain.toml`, `evaluation/*.json`, and
`tools/cargo-msvc.cmd`. Narrative documentation and paper files are excluded
to avoid circular invalidation when observed results are written up. The
recorded environment is Windows 11 build 26200 on x86-64 with 16 logical CPUs
and Rust 1.94.0.

## Artifact integrity and cardinality

**[D]** Run `bd-fep-0edcecb11f97a8c3` reports 398,293,417 bytes of
immutable hashed payload files; the recomputed sum is exactly 398,293,417
bytes. All 5,321 complete epoch traces parse, match their digest-row identity
and epoch, match their recorded serialized byte count, and reproduce their
SHA-256 digest. No embedded trace assertion failed.

| Artifact | Data rows or JSONL objects |
|---|---:|
| `assertion_results.csv` | 62,119 |
| `raw_measurements.csv` | 10,642 = 2 directions × 5,321 epochs |
| `traces.jsonl` / `trace_digests.jsonl` | 5,321 / 5,321 |
| `transcripts.jsonl` | 844 |
| `mutation_plans.jsonl` | 720 |
| `semantic_probes.jsonl` | 7 |
| `passive_bytes.jsonl` / `passive_samples.csv` | 1,024 / 1,024 |
| `performance.csv` | 150 |

**[T]** The TCP directory contains 602,902,273 hashed payload bytes.
**[W]** All 30 trial files parse, every trial summary matches its
`index.jsonl` entry, all 300 epoch numbers are consecutive, and every timed
oracle comparison passes.

## Deterministic conformance

**[D]** The run executed 143 scenarios, 491 classified trials, 360 paired
active-mutation repetitions, and 5,321 logical epochs in 23.460 seconds.
All 62,119 assertions passed. There were zero integrity failures, conformance
failures, exact-length failures, transcript failures, wrapper-progression
failures, and lower fail-stop failures.

| Category | Scenarios | Trials | Ordinary pass | Permitted DoS | Failures |
|---|---:|---:|---:|---:|---:|
| Correctness and delivery shape | 54 | 54 | 54 | 0 | 0 |
| Exact scheduled length | 43 | 43 | 43 | 0 | 0 |
| Close behavior | 19 | 19 | 19 | 0 | 0 |
| Workloads | 9 | 9 | 9 | 0 | 0 |
| Wrapper progression | 5 | 5 | 5 | 0 | 0 |
| Lower fail-stop | 1 | 1 | 1 | 0 | 0 |
| Active integrity | 12 | 360 | 0 | 360 | 0 |

For active trials, `passed_trials=0` means that no mutated session delivered as
an ordinary pass; all 360 were classified as the explicitly permitted denial
of service outcome. It does not mean that the active-attack assertions failed.
The 844 retained transcripts classify as 484 ordinary passes and 360
permitted denials of service.

### Correctness, shaping, and resource observations

**[D]** Correctness exercised application lengths 0, 1, 1,023, 1,024,
1,025, 4,011, 4,012, 4,013, and 16,507 bytes under direct delivery,
one-byte fragments, boundary fragments, deterministic random fragments,
one-epoch delay, and coalescing after a hold. All 54 combinations passed.

All 10,642 direction rows matched the public scheduled BD-FEP API length.
The 43 exact-length scenarios covered selected idle/data boundary lengths
between 1 and 8,192 bytes, asymmetric schedules, and a varying asymmetric
schedule; all passed. Closed endpoints have a nullable schedule entry and
zero output in later epochs.

Across the mixed conformance suite:

| [Derived] measurement | Observed bytes |
|---|---:|
| BD-FEP API output | 10,820,076 |
| Post-MiTM / delivered stream | 10,796,196 / 10,796,196 |
| Offered / admitted application input | 2,775,567 / 2,775,503 |
| Delivered application data | 2,341,392 |
| Generated / authenticated DUMMY payload | 7,142,433 / 5,345,548 |

These totals combine controls, active mutations, close tests, and ordinary
trials; they are accounting checks, not a workload throughput claim.

The maximum observed sender lower-plaintext queue was 25,248 bytes, sender
lower-ciphertext queue 3,996 bytes, receiver residual wrapper buffer 961
bytes, and deterministic MiTM delivery queue 1,200 bytes. These are observed
maxima, not configured limits.

### Active attacks and bidirectional isolation

**[D]** Each of the following matrices had 30 paired repetitions and
30/30 permitted DoS classifications with zero integrity or conformance
failure:

- byte insertion, byte deletion, truncation, duplication, replay, and
  reflection;
- injection before, within, and after the selected stream;
- single-bit and multi-bit modification of DATA traffic; and
- single-bit modification around close/FIN behavior.

The repetition schedule rotated A-to-B, B-to-A, and simultaneous targeting and
included pre-FIN, FIN-epoch, and post-FIN placements. No assertion reported
forged DATA, FIN, or visible close, and the non-targeted direction continued
according to its independent state.

### Literal failure and close semantics

**[D]** The seven semantic probes establish the implemented behavior:

- a complete wrapper authentication failure sets sticky `bad`, consumes the
  failed object, and does not advance the expected wrapper sequence; a later
  valid object at that exact sequence was accepted and delivered while `bad`
  remained set;
- presenting a higher-sequence object did not scan, skip, or resynchronize;
  the missing expected sequence could still be accepted later;
- an authenticated unknown tag followed the same no-advance behavior;
- authenticated DATA after FIN was rejected and set `bad`;
- DATA-to-FIN and FIN-to-DATA tag substitution attempts authenticated as
  neither object and produced neither DATA nor close;
- a lower-record authentication failure was permanent fail-stop and a later
  valid lower record was not accepted; and
- after the incomplete-object epoch limit, the safety quarantine retained its
  trigger metadata (`declared=1041`, `buffered=4`, `epochs=3`) but cleared the
  active wrapper buffer and incomplete counter to zero while leaving the
  wrapper sequence at zero.

Thus ordinary wrapper failure is sticky-bad but can accept a later exact
expected object; lower failure and explicit resource quarantine are
permanently non-delivering. No resynchronization mechanism was introduced.

All 19 close scenarios passed, including one-sided half close, simultaneous
and staggered close, sparse/dense close buckets, heavy backlog, duplicate
close, cutoff and FIN-boundary placement, no future close bucket, post-FIN
write, and the no-close control. A close becoming visible in epoch \(t\) did
not shorten that epoch's output; empty output began in later epochs. Peer FIN
is internal endpoint state rather than application-data EOF. The TCP adapter
maps full visible protocol close to socket write shutdown.

## Passive sanity checks

**[D]** Each sample class contains 256 independent observations. A-to-B
samples contain 307,200 bytes per class and B-to-A samples 256,000 bytes per
class.

| Class | Entropy (bits/byte) | Chi-square raw \(p\) | Bit-one-rate range | Max. absolute lag-1..16 correlation | Repeated 16-byte blocks |
|---|---:|---:|---:|---:|---:|
| DATA A-to-B | 7.999343 | 0.140286 | 0.498636–0.500814 | 0.004071 | 0 |
| DATA B-to-A | 7.999279 | 0.467692 | 0.498695–0.501727 | 0.004668 | 0 |
| DUMMY A-to-B | 7.999457 | 0.855675 | 0.498646–0.501569 | 0.003168 | 0 |
| DUMMY B-to-A | 7.999294 | 0.562747 | 0.498629–0.501684 | 0.003974 | 0 |

Across the 106-test Bonferroni family, the minimum adjusted \(p\)-value was
1.0. No class had a duplicate 16-byte prefix. Mean A/B cross-correlation was
0.001257 for DATA and 0.001494 for DUMMY.

| Held-out classifier | ROC AUC | Approximate 95% CI |
|---|---:|---:|
| BD-FEP DATA vs. equal-length ChaCha20 CSPRNG | 0.484894 | [0.427690, 0.542098] |
| BD-FEP DATA-bearing vs. all-DUMMY, same schedule | 0.459152 | [0.402150, 0.516155] |

Each classifier used 256 positive and 256 negative training examples and the
same counts for held-out testing. Near-uniform diagnostics or AUC near 0.5
only mean that these tests did not detect an obvious implementation artifact;
they are not evidence of computational indistinguishability.

## In-memory performance diagnostics

**[D]** Each variant has 30 repetitions of 256 operations. Throughput counts
protocol output, goodput counts useful input, and latency is elapsed
wall-clock time divided by operations. These measurements use the in-memory
logical coordinator and exclude TCP, capture, and timed-epoch waiting.

| Variant | Median throughput / goodput (MiB/s) | Median / p95 latency (µs/op) | Median process CPU delta (ms) | Median / max RSS delta (KiB) | Median expansion | Final queue (bytes) | Close delay (epochs) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Plain in-memory copy | 30,211.480 / 30,211.480 | 0.128 / 0.234 | 32 | 8 / 1,228 | 1.000000 | — | — |
| Lower FEP, one direction | 1,881.016 / 1,864.628 | 2.046 / 3.426 | 47 | 0 / 40 | 1.008789 | — | — |
| Lower FEP, two directions | 1,984.438 / 1,967.149 | 3.960 / 5.956 | 46 | -4 / 216 | 1.008789 | — | — |
| Full-duplex BD-FEP | 43.279 / 21.640 | 48.437 / 68.819 | 47 | 560 / 836 | 2.000000 | 0 | — |
| Close-aware BD-FEP | 16.131 / 7.813 | 16.078 / 23.890 | 47 | 136 / 416 | 2.064516 | 0 | 0 |

The signed RSS delta can be negative when the process releases memory during a
sample. CPU is a process-wide `sysinfo::accumulated_cpu_time` delta and is
coarse relative to these short trials; it is an implementation diagnostic,
not a precise per-operation CPU measurement.

### Criterion microbenchmarks

**[D] Supplemental diagnostic.** The Criterion 0.8.2 run used 100 samples per
benchmark. Its 54 raw result files contain 40,755 bytes and reproduce the
declared tree SHA-256
`11bbc2996ac806cf5eb9a3517f421c39ed22eeba1ab63d5bf1f4fe15cae6635c`.

| Benchmark | Median estimate |
|---|---:|
| Wrapper AES-256-GCM encrypt, 1,024 bytes | 606.623 ns |
| Wrapper AES-256-GCM decrypt, 1,024 bytes | 687.515 ns |
| Lower-record encrypt, 4,096-byte payload | 2,158.160 ns |
| Lower-record receive, 4,096-byte payload | 3,270.533 ns |
| Endpoint epoch send, 600-byte application input | 12,239.583 ns |
| Full-duplex identity coordinator epoch | 60,921.187 ns |

These are primitive-scale implementation diagnostics. The repeated
protocol-level measurements above and deterministic conformance have separate
evidentiary roles.

## TCP loopback evaluation

### Plain TCP, identity, and close

**[T]** The plain TCP baseline has 100 loopback exchanges of 1,200 bytes in
each direction (240,000 total socket-payload bytes). Median round-trip time
was 69.5 µs, p95 was 125.8 µs, and mean aggregate throughput was
33,875,196 bytes/s.

| Trial | Epochs | BD-FEP API / endpoint socket / proxy collection / receiver read (bytes) | Useful / delivered application bytes | Authenticated DUMMY payload | DoS or timeout |
|---|---:|---:|---:|---:|---:|
| Identity | 10 | 22,000 / 22,000 / 22,000 / 22,000 | 11,000 / 11,000 | 8,720 | 0 / 0 |
| Simultaneous close | 8 | 8,800 / 8,800 / 8,800 / 8,800 | 1,100 / 1,100 | 6,845 | 0 / 0 |

In the close trial both applications requested close in epoch 2. Each endpoint
still emitted 1,200 or 1,000 scheduled bytes through the closing epoch 4,
became visibly closed in epoch 4, and emitted zero in epochs 5–8. The adapter
log records two endpoint write shutdowns, two proxy-observed EOFs, two
proxy-propagated FINs, and two endpoint-observed EOFs. Trial teardown is
logged separately. No RST event was logged.

### Section-9-style active suite

**[T]** The suite contains 30 paired control/mutation trials:
2 directions × 5 target emissions (1, 2, 3, 5, 10) × 3 offsets
(beginning, middle, end). Every mutation flips one bit with XOR mask 1.

- Controls: 30/30 completed with no DoS and no failed assertion.
- Mutations: 30/30 produced an authentication/parsing DoS and no failed
  assertion.
- The non-target direction delivered its complete workload in all 30 pairs.
- The targeted direction delivered only epochs strictly before the mutation:
  0, 600, 1,200, 2,400, or 5,400 A-to-B bytes; and 0, 500, 1,000, 2,000, or
  4,500 B-to-A bytes.
- No receive deadline, premature EOF, or I/O-error classification occurred.

### Three length layers and length-changing attacks

**[T]** The harness kept BD-FEP API length, accepted socket-write length, and
post-MiTM delivered stream length distinct. All endpoint-to-proxy collections
were exactly the 22,000-byte BD-FEP API output. Mutations changed only the
subsequent post-MiTM/delivery layer:

| Paired attack | BD-FEP API and proxy-collected bytes | Post-MiTM = proxy-delivered = receiver-read bytes | Classification |
|---|---:|---:|---|
| Insert 3 bytes, either direction | 22,000 | 22,003 | authentication/parsing DoS |
| Delete 3 bytes, either direction | 22,000 | 21,997 | authentication/parsing DoS |
| Truncate A-to-B | 22,000 | 21,400 | protocol-buffering-stall DoS |
| Truncate B-to-A | 22,000 | 21,600 | protocol-buffering-stall DoS |

All six mutation runs preserved complete delivery in the non-target
direction, had zero failed assertions, and logged zero deadline expiry,
premature EOF, or I/O error. Every proxy collection and receiver read had an
explicit 1,000 ms deadline. The truncation outcome was a protocol buffering
stall after all available bytes were read, not an expired socket read.

### Packet segments, FIN/RST evidence, and capture failure

**[B]** TCP segment payload lengths are unavailable. The retained trace
`tcp_segments` arrays are empty because no PCAP was attached; this means
“unobserved,” not “zero TCP segments on the wire.” Consequently:

- BD-FEP API and socket-write lengths are measured;
- TCP segment payload-length distribution is not measured; and
- FIN/RST statements above are adapter event-log observations, not packet-level
  confirmation.

The frozen PktMon plan selected only proxy ports 48180 and 48181 and requested
full packets (`--pkt-size 0`). Capture failed during the first preparation
command, `pktmon filter remove`, with exit code 5 and “Access is denied.”
No ETL or PCAPNG file exists, and no synthetic packet evidence was substituted.

## Optional timed-epoch systems run

**[W]** The corrected timed run contains 30 trials × 10 logical epochs. It
uses a public 20 ms epoch, a synchronized start with 10 ms lead time,
monotonic Tokio instants, 2 ms allowed skew, and
`run_late_without_skipping_or_merging_logical_epochs`. Coordinator control
messages use an in-memory Tokio channel and are excluded from measured traffic.

The clock-offset matrix contains 8 trials at (A=0, B=0), 8 at
(A=+1 ms, B=0), 7 at (A=0, B=+3 ms), and 7 at
(A=-3 ms, B=0). Therefore each endpoint has exactly 70/300 (23.33%) recorded
skew violations, all from its seven ±3 ms trials.

| Endpoint | Deadline misses | Median / p95 / max jitter | Median / p95 send | Median / p95 TCP exchange | Median / p95 receive |
|---|---:|---:|---:|---:|---:|
| A | 233/300 (77.67%) | 3.499 / 6.987 / 11.371 ms | 25.1 / 43.1 µs | 77.0 / 170.7 µs | 8.8 / 17.3 µs |
| B | 220/300 (73.33%) | 3.409 / 6.688 / 15.694 ms | 21.8 / 46.4 µs | 90.2 / 206.4 µs | 11.6 / 20.3 µs |

The artifact defines a deadline miss as jitter greater than the 2 ms
tolerance; recomputation produced no mismatch. All 600 endpoint epochs still
completed before the next 20 ms epoch boundary, with zero overrun. Every live
scheduled length, socket accepted length, and opposite peer-read length
matched. The 120 nullable post-close schedule rows all emitted zero bytes with
no socket write. All oracle comparisons passed.

Each endpoint performed one clean protocol-close write shutdown in every
trial (30/30 per endpoint); the combined median shutdown-call duration was
35.6 µs. These values characterize this Windows loopback implementation and
do not give wall-clock time normative meaning in BD-FEP.

## Bottom line

**[D]** The authoritative harness found no correctness, shaping, transcript,
integrity, close-state, wrapper-progression, or lower fail-stop assertion
failure. All active mutations reduced to the allowed denial-of-service
outcome, with independent non-target-direction progress.

**[T/W]** The TCP and timed adapters preserved logical-epoch and length
accounting, while showing substantial scheduler jitter in the optional 20 ms
timed experiment. **[B]** Packet segmentation and packet-level FIN/RST
behavior remain unmeasured because PktMon access was denied.
