# Bi-FEP: Bidirectional Fully Encrypted Protocols

Reference implementation and evaluation harness for **Bi-FEP**, a research
construction for bidirectional fully encrypted protocols: two-way encrypted
channels whose protocol bytes are computationally indistinguishable from
uniform random in both directions, with jointly scheduled traffic, encrypted
DATA/DUMMY/FIN control, private half-close, and visible close only at public
close epochs.

Two constructions are implemented:

- **Datastream** (`src/endpoint.rs`, `src/coordinator.rs`, `src/lower.rs`):
  an authenticated wrapper over an inner unidirectional datastream FEP, with
  exact per-epoch shaping and a FIN-drain close discipline.
- **Datagram** (`src/datagram.rs`): an atomic shaped channel with persistent,
  authenticated FIN/ACK close state and a public linger phase that preserves
  close liveness under packet loss.

This is a research prototype accompanying an academic paper under submission.
It provides only the FEP data path: key establishment, schedule negotiation,
congestion control, and NAT traversal are out of scope. **Do not use it to
protect real traffic.**

## Build and test

Requires Rust 1.85+ (MSVC toolchain on Windows; `tools\cargo-msvc.cmd` wraps
`cargo` with the pinned environment used for the recorded runs).

```
cargo test --locked --all-features
```

## Evaluation

Each suite writes a manifested artifact directory under `results/runs/`
(generated locally; git-ignored):

```
cargo run --release --locked -- evaluate --profile evaluation/default.json --output results/runs/full-<date>
cargo run --release --locked -- datagram --output results/runs/datagram-<date>
cargo run --release --locked -- sweeps   --output results/runs/sweeps-<date>
cargo run --release --locked -- tcp --mode full --output results/runs/tcp-<date>
cargo run --release --locked -- timed --epochs 10 --repetitions 30 --epoch-duration-ms <N> --output results/runs/timed-<N>ms-<date>
```

`tools/make_numbers.py` regenerates the paper's numbers from recorded runs and
refuses to mix runs built from different source trees. See
`docs/reproduction.md` for the full pipeline and
`evaluation/predeclared_assertions.md` for the assertion inventory.

## Layout

- `src/`, `tests/`, `benches/` — protocol implementations and harness
- `evaluation/` — evaluation profiles and predeclared assertions
- `docs/` — implementation notes, datagram details, reproduction guide
- `results/` — curated audit summaries (raw run directories are regenerated)
- `tools/` — Windows cargo wrapper and the numbers generator

## License

Baigang Chen’s contributions to Bi-FEP are licensed under [MITNC-1.0](LICENSE).
Third-party materials retain their own terms.
