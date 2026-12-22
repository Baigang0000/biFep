# Reproducing the BD-FEP evaluation

Run every command from the repository root. The commands below are PowerShell/
`cmd.exe` compatible and use Windows path syntax; no Unix continuation
characters are required.

## Build and test

The package MSRV is Rust 1.85, but the evaluated toolchain is exactly Rust
1.94.0 (`x86_64-pc-windows-msvc`) as pinned by `rust-toolchain.toml`.

```text
rustc --version --verbose
tools\cargo-msvc.cmd --version
tools\cargo-msvc.cmd fmt --all -- --check
tools\cargo-msvc.cmd check --locked --all-features
tools\cargo-msvc.cmd test --locked --all-features
tools\cargo-msvc.cmd test --release --locked --all-features
tools\cargo-msvc.cmd clippy --locked --all-targets --all-features -- -D warnings
```

`--all-features` includes `endpoint_state_machine`, whose direct endpoint
inspection requires the non-default `test-instrumentation` feature. Ordinary
harness runs do not need that feature. `Cargo.lock` is authoritative; do not
label output evidentiary after an unlocked dependency update without recording
a new manifest and result set.

The evaluated Windows host uses Visual Studio Build Tools 2022 17.14.37 with
the MSVC x64 tools and Windows SDK 10.0.26100.0. The helper locates the
installation through `vswhere`, initializes the x64 environment, and defaults
`CARGO_TARGET_DIR` to `%TEMP%\bd-fep-target`. This avoids OneDrive reparse-point
failures and changes only build-artifact placement, never source or measured
traffic.

The recorded host is Windows 11 Home 25H2, build `10.0.26200.8875`, on an AMD
Ryzen 7 7735HS. Treat performance and timed results from another host as a new
environment, even when protocol conformance is unchanged.

## Authoritative deterministic conformance

Use a quick run to verify the complete pipeline:

```text
tools\cargo-msvc.cmd run --release --locked -- conformance --suite all --quick --profile evaluation/default.json --output results/runs/conformance-quick
```

Use the predeclared full scale for evidentiary conformance:

```text
tools\cargo-msvc.cmd run --release --locked -- conformance --suite all --profile evaluation/default.json --output results/runs/conformance-full
```

The deterministic harness is authoritative for protocol assertions. Full
traces retain ciphertext and can be large; inspect the planning budget emitted
in the manifest/summary before starting. `--active-repetitions N` is available
for an explicitly labeled reduced run. `--quick` changes sample counts, not
pass/fail rules, and must not be relabeled as the full matrix.

## Full local evaluation

The evaluator adds passive implementation sanity checks and in-memory
performance diagnostics to deterministic conformance:

```text
tools\cargo-msvc.cmd run --release --locked -- evaluate --profile evaluation/default.json --output results/runs/evaluation-full
```

Its `--quick` and `--active-repetitions N` flags have the same disclosure
requirements as conformance. This command does not run TCP, packet capture, or
independently timed experiments; those have separate evidentiary roles and
commands below.

## TCP loopback

The TCP adapter uses two measured loopback data connections through a
byte-mutating proxy plus an excluded control path. API output length,
OS-accepted socket-write length, and captured TCP-segment payload length are
different measurements.

```text
tools\cargo-msvc.cmd run --release --locked -- tcp --mode full --profile evaluation/default.json --output results/runs/tcp-full
```

`--mode` may instead be `section9`, `identity`, `close`, `length-attacks`, or
`baseline`. Full and multi-trial modes use ephemeral ports. A single
`identity` or `close` run may specify both `--proxy-a-port PORT_A` and
`--proxy-b-port PORT_B`; supplying only one is rejected. Length-changing
attacks use the profile's receive deadline and classify timeout/stall as
denial of service. They do not make TCP timing authoritative for exact
datastream mutation.

## PktMon capture and offline analysis

The combined command owns filter setup, capture, fixed-port TCP execution,
cleanup, ETL-to-PCAPNG conversion, analysis, and segment attachment:

```text
tools\cargo-msvc.cmd run --release --locked -- tcp-capture --mode identity --profile evaluation/default.json --proxy-a-port 48180 --proxy-b-port 48181 --output results/runs/tcp-capture-identity
```

Run it in an administrator PowerShell. Valid modes are `identity`, `close`,
and `single-bit-flip`; `--component-id ID` can select one PktMon component.
The command always writes `capture_plan.json` first. On success it writes the
real `capture.etl`, converted `capture.pcapng`, `captured_trial.json`, and
`summary.json`. On any failure it exits nonzero and retains
`capture_failure.json` with the failed stage and command output. The evaluated
host returned `Access denied` even when its execution environment requested
elevation; that limitation must be reported as such.

Never create a replacement PCAP or segment list from API output, proxy reads,
socket writes, or deterministic traces. Without a real successfully parsed
capture there is no PCAP-based segmentation or FIN/RST claim.

To record the exact commands without changing PktMon state:

```text
tools\cargo-msvc.cmd run --release --locked -- pktmon-plan --proxy-a-port 48180 --proxy-b-port 48181 --etl results/runs/tcp-capture-identity/capture.etl --pcapng results/runs/tcp-capture-identity/capture.pcapng --output results/runs/tcp-capture-identity/capture_plan.json
```

To analyze an independently obtained PCAP or PCAPNG:

```text
tools\cargo-msvc.cmd run --release --locked -- analyze-pcap --input results/runs/tcp-capture-identity/capture.pcapng --proxy-a-port 48180 --proxy-b-port 48181 --output results/runs/tcp-capture-identity/pcap-analysis.json
```

The analyzer accepts supported link-layer formats, extracts TCP payload and
FIN/RST observations, and by default removes near-time duplicate PktMon
component observations in a 1,000,000 ns window. Packet boundaries never
define BD-FEP epochs or records.

## Independently timed systems mode

```text
tools\cargo-msvc.cmd run --release --locked -- timed --profile evaluation/default.json --epochs 10 --repetitions 30 --output results/runs/timed
```

The profile fixes a public 20 ms epoch and 2 ms clock-skew tolerance. The
harness logs synchronized monotonic start, scheduled/actual times, simulated
clock offsets, jitter, overruns, deadline misses, and the run-late-without-
skip-or-merge catch-up rule. Every trial is compared with a fresh logical
coordinator oracle. `--quick` caps the request at four epochs and two
repetitions. Timed results are implementation behavior, not normative
wall-clock protocol semantics.

## Primitive microbenchmarks

```text
tools\cargo-msvc.cmd bench --locked --bench protocol -- --noplot
```

Criterion output is a primitive implementation diagnostic. The evaluator's
`performance.csv` is the auditable repeated protocol-level table; neither
source replaces conformance results. Copy the resulting
`%TEMP%\bd-fep-target\criterion` tree into the retained run directory and
record its executable-source hash, file count, byte count, and tree digest as
shown by the canonical Criterion manifest.

## Datagram construction

```text
tools\cargo-msvc.cmd run --release --locked -- datagram --profile evaluation\default.json --output results\runs\datagram
```

Use `--quick` for a smoke run. The output directory contains `summary.json`,
`report.md`, `conformance.csv`, and `performance.csv`. The command fails if a
protocol assertion, UDP socket length, or identity-delivery check fails. The
UDP experiment uses ordinary loopback sockets and does not claim packet
capture, path-MTU, fragmentation, or Internet-path evidence.

## Artifact layout

A deterministic conformance/evaluation directory contains:

```text
manifest.json
summary.json
traces.jsonl
trace_digests.jsonl
mutation_plans.jsonl
transcripts.jsonl
semantic_probes.jsonl
assertion_results.csv
raw_measurements.csv
passive_samples.csv
passive_bytes.jsonl
passive_summary.json
performance.csv
performance_summary.json
plots/
  exact_lengths.svg
  passive_byte_frequencies.svg
  performance.svg
```

Conformance-only runs may omit performance outputs. A TCP `full` directory
contains `summary.json`, `plain_tcp_baseline.json`,
`section9_tcp_suite.json`, `identity_trial.json`,
`simultaneous_close_trial.json`, and `length_attack_pairs.json`. A timed
directory contains `manifest.json`, `summary.json`, `index.jsonl`, and
`trial_NNN.json`. TCP and capture directories also contain `manifest.json`;
their manifests bind the full session configuration and harness details to
the executable-input source hash and SHA-256 of every other retained file.
Capture artifacts are listed in the capture section above.

The evaluator records evaluation schema version 1 and shared trace schema
version 2, source/config/environment identity, deterministic seeds, scenario
order, byte-accounting rule, planning budget, and artifact SHA-256 values.
Every CSV/JSONL row carries scenario/trial/epoch identifiers as applicable.
Raw run directories are ignored by Git; retain any curated result together
with its manifest, summary, hashes, and disclosure of reduced settings or
capture limitations.
