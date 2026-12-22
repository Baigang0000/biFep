# BD-FEP final verification log

> **Current NDSS snapshot (2026-08-13).** The paper cites source hash
> `2a5b6020bd76672eaf7d6a6dbe7c0956597adabda6d3e9fea50ac556533c2ac5`
> and runs `full-20260813-perf-v1`, `tcp-20260813-perf-v1`,
> `timed-{5,10,20,50,100}ms-20260813-perf-v1`,
> `datagram-20260813-perf-v1`, and `sweeps-20260813-perf-v1`. All 75 tests
> pass in debug and release, Clippy passes with warnings denied, and the core
> artifacts contain 62,119 + 3,328 + 240 = 65,687 passing assertions. The
> dated material below is retained only as a historical audit.
>
> **Superseded (2026-08-04).** This log covers the July 28 run set (source
> hash `4d90b7bd…f7f72`). The NDSS 2027 draft cites the refreshed 2026-08-03/04
> run set with source hash
> `da5bc25663d98e9afb54a3e4fb9a6f698f58d5ba7c162c0761db5fdd20f5b6ca`, produced
> after adding the `sweeps` harness and the `timed --epoch-duration-ms`
> option. For that set: all 74 tests pass in debug and release; Clippy passes
> with `-D warnings`; `evaluate`, `tcp --mode full`, `timed` (5/10/20/50/100
> ms), `datagram`, and `sweeps` all completed with zero failed assertions
> (`full-20260803-ndss-v2`, `tcp-20260803-ndss-v2`, `timed-20260803-ndss-v2`,
> `timed-sweep-*-20260803`, `datagram-20260803-ndss-v2`, `sweeps-20260803`,
> `criterion-20260804-ndss`). The cargo-audit snapshot remains the cached
> 2026-07-28 database (188 dependencies, 1,172 advisories, no findings).

Date: 2026-07-28  
Host: Windows 11 Home 25H2, build 26200.8875; AMD Ryzen 7 7735HS; 16 logical CPUs  
Toolchain: Rust/Cargo 1.94.0, `x86_64-pc-windows-msvc`

## Frozen source identity

Executable/reproducibility input SHA-256:
`4d90b7bd7e5a69ee2b6421e1b0782da8bff0f11113aa4c4ae0a35aea391f7f72`.

The deterministic, TCP, timed, and capture-attempt manifests independently
record this same value. Its scope is `src/**`, `tests/**`, `benches/**`,
`Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `evaluation/*.json`, and
`tools/cargo-msvc.cmd`. Narrative documentation, results, and paper files are
excluded to avoid circular invalidation during result write-up.

## Build, test, lint, and dependency checks

The following final commands completed successfully:

```text
tools\cargo-msvc.cmd fmt --all -- --check
tools\cargo-msvc.cmd check --locked --all-features
tools\cargo-msvc.cmd test --locked --all-features
tools\cargo-msvc.cmd test --release --locked --all-features
tools\cargo-msvc.cmd clippy --locked --all-targets --all-features -- -D warnings
cargo audit --no-fetch --json
```

Both debug and release suites passed 63 tests with zero failures:
35 library tests, one binary clock-matrix regression, 17 endpoint integration
tests, and 10 MiTM/trace integration tests. Doc tests also passed. Clippy
reported zero warnings. Cargo Audit 0.22.2 checked the 188-package lock graph
against the locally retained 1,172-advisory database and found zero known
vulnerabilities or informational warnings. The fetched audit with database
commit identity is retained in `results/security/cargo-audit.json`.

## Canonical experiment commands and outcomes

```text
tools\cargo-msvc.cmd run --release --locked -- evaluate --profile evaluation\default.json --output results\runs\full-20260728-canonical
tools\cargo-msvc.cmd run --release --locked -- tcp --profile evaluation\default.json --output results\runs\tcp-20260728-final --mode full
tools\cargo-msvc.cmd run --release --locked -- timed --profile evaluation\default.json --output results\runs\timed-20260728-canonical --epochs 10 --repetitions 30
tools\cargo-msvc.cmd run --release --locked -- tcp-capture --profile evaluation\default.json --output results\runs\tcp-capture-20260728-final --mode identity --proxy-a-port 48180 --proxy-b-port 48181
tools\cargo-msvc.cmd bench --locked --bench protocol -- --noplot
```

- Deterministic run `bd-fep-0edcecb11f97a8c3`: 143 scenarios, 491
  classified trials, 5,321 epoch traces, and 62,119/62,119 passing assertions.
  All 15 payload hashes and every trace digest/serialized length matched.
- TCP: the full real-loopback suite completed. All six top-level payload
  hashes matched; protocol assertions and three-layer byte accounting had no
  failure.
- Timed: all 30 ten-epoch trials matched the logical oracle, with zero
  overrun. Deadline misses were 233/300 at A and 220/300 at B; intended
  out-of-tolerance clock offsets produced 70/300 skew violations at each
  endpoint. All 32 payload hashes matched.
- Capture: PktMon failed at the first preparation command with exit code 5
  and `Access is denied`. The plan and structured failure are retained and
  both hashes match. No ETL, PCAPNG, segment list, or packet-level FIN/RST
  result was fabricated.
- Criterion: 100 samples for each of six microbenchmarks. The canonical copy
  contains 54 raw files (40,755 bytes) with tree SHA-256
  `11bbc2996ac806cf5eb9a3517f421c39ed22eeba1ab63d5bf1f4fe15cae6635c`.

The complete independently recomputed audit and numerical tables are in
`results/curated_summary.md`.

## Paper build

The final sequence `pdflatex`, `bibtex`, `pdflatex`, `pdflatex` completed.
`BD_FEP_paper/main.pdf` has 42 pages and no undefined references.
`Evaluation.tex` produces no overfull boxes. Seven overfull warnings remain in
pre-existing paper sections outside `Evaluation.tex`.

## Superseded-but-retained runs

Earlier smoke and review runs remain under `results/runs/` as requested.
They are not canonical:

- `full-20260728` exposed a stale self-index byte count;
- `full-20260728-v2` narrowed that issue but still used a circular narrative-
  documentation source-hash scope;
- `full-20260728-final` preceded the incomplete-quarantine buffer-clear fix;
- `tcp-20260728` used a misleading singular summary port field;
- `timed-20260728` exposed the negative-offset precedence bug;
- `timed-20260728-final` fixed the offset matrix but preceded top-level
  provenance manifests; and
- `criterion-20260728` predates the frozen-source benchmark rerun.

Each discovered issue was fixed, regression-tested, and followed by a new
artifact directory. Only directories explicitly labeled canonical/final in
`results/curated_summary.md` should be cited.
