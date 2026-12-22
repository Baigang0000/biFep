# Dependency and reusable-implementation audit

Audit date: 2026-07-28. The evaluation baseline is Rust 1.94.0 on Windows.
Direct dependencies are exactly pinned in `Cargo.toml`; `Cargo.lock` freezes
the complete transitive graph and all reproducible commands use `--locked`.
`rust-toolchain.toml` pins Rust 1.94.0.

The locked graph was scanned with RustSec `cargo-audit` 0.22.2 on
2026-07-28. Advisory database commit
`7003e463338e95aae16b7d97f5712e72a0771d6e` contained 1,172 advisories;
the 188-node lockfile graph produced zero known vulnerabilities and zero
informational warnings. The machine-readable output is retained at
`results/security/cargo-audit.json`. This is a point-in-time known-advisory
check, not a proof that dependencies are vulnerability-free.

The selection rule was to use the smallest dependency set that supplies a
well-scoped primitive or systems facility, require a recognized open-source
license, prefer pure-Rust/cross-platform code where practical, pin the exact
reviewed release, and keep protocol framing and state in this repository. A
package's presence below does not delegate BD-FEP correctness; the
construction-specific behavior is exercised by this repository's
deterministic tests and versioned traces.

## Lower-FEP implementation search

No reusable implementation of the Section 5.1 lower datastream FEP was
located in the authors' material, GitHub code search, or package registries.
The only author repository associated with the paper is
[`efenske/bytes_to_schlep`](https://github.com/efenske/bytes_to_schlep), fixed
at commit `d687b5293a10ae2fdc80327b87dbeb06e8ca0243` (2024-08-09). It contains
roughly 1,000 lines of experiment drivers, while the proxy sources and
binaries are explicitly excluded. It has two commits, no release, no CI,
no conformance tests, no dependency lock file, and no detected license.
It is Linux/Bash/TShark-oriented and is neither a complete nor legally
reusable implementation of the construction.

Shadowsocks, VMess, obfs4, kcptun, OpenVPN-XOR, obfuscated OpenSSH, and
InterMAC implementations were examined only as related systems. They do not
implement the paper's exact encrypted length/payload pair, output shaping,
and receive-failure state machine. TLS libraries and generic AEAD byte streams
were rejected categorically: encryption alone is not a fully encrypted
datastream protocol.

Consequently, `src/lower.rs` implements the paper's real two-ciphertext
record format directly from the published pseudocode and proof, rather than
substituting a different encrypted transport.

## Selected Rust dependencies

| Package | Exact version | License | Role and selection basis |
|---|---:|---|---|
| [`aes-gcm`](https://github.com/RustCrypto/AEADs/tree/master/aes-gcm) | 0.11.0 | MIT OR Apache-2.0 | RustCrypto AES-256-GCM with a fixed 16-byte tag and 12-byte nonce. Pure Rust avoids a platform crypto ABI; this repository still owns nonce allocation and framing. |
| [`tokio`](https://github.com/tokio-rs/tokio) | 1.53.1 | MIT | Cross-platform async TCP, timers, tasks, and control channels. It is used only by adapter harnesses; byte reads remain non-semantic. |
| [`serde`](https://github.com/serde-rs/serde) / [`serde_json`](https://github.com/serde-rs/json) | 1.0.229 / 1.0.151 | MIT OR Apache-2.0 | Typed, deny-unknown-field configuration and versioned JSON/JSONL evidence. |
| [`csv`](https://github.com/BurntSushi/rust-csv) | 1.4.0 | MIT OR Unlicense | Streaming raw measurement and assertion tables without a dataframe/runtime dependency. |
| [`clap`](https://github.com/clap-rs/clap) | 4.6.4 | MIT OR Apache-2.0 | Derive-checked, self-documenting command-line interface. |
| [`rand`](https://github.com/rust-random/rand) / [`rand_chacha`](https://github.com/rust-random/rand) | 0.10.2 / 0.10.0 | MIT OR Apache-2.0 | OS randomness for non-test keys and portable deterministic ChaCha20 trial streams. Every evidentiary seed is recorded. |
| [`thiserror`](https://github.com/dtolnay/thiserror) / [`anyhow`](https://github.com/dtolnay/anyhow) | 2.0.19 / 1.0.104 | MIT OR Apache-2.0 | Typed library errors plus CLI context; error handling does not define protocol recovery. |
| [`sha2`](https://github.com/RustCrypto/hashes/tree/master/sha2) / [`hex`](https://github.com/KokaKiwi/rust-hex) | 0.10.9 / 0.4.3 | MIT OR Apache-2.0 | SHA-256 artifact/digest identifiers and printable byte evidence; neither is the protocol AEAD. |
| [`plotters`](https://github.com/plotters-rs/plotters) | 0.3.7 | MIT | Native PNG/SVG generation without Python. Default features are disabled and only required backends/series are enabled. |
| [`sysinfo`](https://github.com/GuillaumeGomez/sysinfo) | 0.38.3 | MIT | Cross-platform process CPU/RSS diagnostics. Version 0.39 requires Rust 1.95 and was rejected for the pinned Rust 1.94 baseline. |
| [`pcap-parser`](https://github.com/rusticata/pcap-parser) | 0.17.0 | MIT OR Apache-2.0 | Pure-Rust offline PCAP/PCAPNG parsing with no Npcap/libpcap runtime or driver. |
| [`etherparse`](https://github.com/JulianSchmid/etherparse) | 0.21.0 | MIT OR Apache-2.0 | Bounds-checked Ethernet/IP/TCP header, flag, sequence, and payload parsing. Packet boundaries remain observational. |
| [`proptest`](https://github.com/proptest-rs/proptest) | 1.11.0 | MIT OR Apache-2.0 | Development-only fixed-seed state and fragmentation properties. Minimized cases are also ordinary regression tests. |
| [`criterion`](https://github.com/bheisler/criterion.rs) | 0.8.2 | MIT OR Apache-2.0 | Development-only primitive microbenchmarks; never used to redefine logical trial counts or conformance. |

For every selected row, the audit followed the package's Cargo metadata to
the upstream repository and checked the tagged/released source, API
documentation, license files, test or example coverage, CI configuration
where present, recent issue/release activity, and advertised target support.
The cryptographic, serialization, CLI, random, hashing, plotting, and offline
parser dependencies are pure Rust in this configuration. Tokio explicitly
supports Windows IOCP as well as Unix event backends; `sysinfo` has
platform-specific implementations; and the selected PCAP path is offline, so
it introduces no native capture-driver dependency. The exact locked graph was
then built, tested, and linted on the evaluated Windows target.

Most selected upstreams have ongoing release and CI activity. `hex` 0.4.3 is
the notable stable, low-churn exception: its small encoding surface has not
needed a recent feature release, so it was retained only for artifact
presentation and is not on a protocol security boundary. The repository's own
known-answer AEAD test, round-trip/failure tests, state-machine regressions,
property test, TCP tests, and Criterion benchmarks validate the precise subset
of each dependency exercised here; upstream tests alone are not treated as
BD-FEP evidence.

`pcap-file` 3.0 was rejected because the available version was a release
candidate; `pcap-file` 2.0 was older than the selected maintained parser.
The native `pcap` crate would require an Npcap/libpcap installation and
driver licensing. Scapy and PyShark were rejected because Python is not
usable on the evaluation host, and PyShark would add a TShark dependency.
mitmproxy and Toxiproxy do not supply the required exact, seeded,
epoch-addressable datastream mutations, so the project uses a small Tokio TCP
proxy around the same mutation engine as deterministic conformance.

## Packet capture

The Windows baseline uses Microsoft's in-box
[`pktmon`](https://learn.microsoft.com/windows-server/administration/windows-commands/pktmon).
The evaluated host provides PktMon file version `10.0.26100.3624` with
SHA-256
`155195F7564E24D0093111E30B66EAB82596A4FEC7F82B4674EA286CE33F2F53`.
Capture configuration is:

```text
pktmon filter remove
pktmon filter add -t TCP -p DATA_PORT
pktmon start --capture --pkt-size 0 --file-name capture.etl
... run trial ...
pktmon stop
pktmon etl2pcap capture.etl --out capture.pcapng
```

`--pkt-size 0` is mandatory because the default snapshot is truncated.
PktMon can observe the same packet at multiple networking-stack components;
the capture manifest records the selected component, filter, Windows build,
PktMon file version and SHA-256, snap length, and conversion command. Analysis
deduplicates repeated component observations before treating them as TCP
segments. Capture generally requires administrator privileges; lack of
capture privilege does not prevent the TCP functional harness from running.
On the evaluated host the capture attempt returned `Access denied`, including
when the execution environment requested elevation. The harness retains that
as a structured capture-failure artifact. It never fabricates a PCAP, TCP
segment result, or FIN/RST capture claim from API output or socket-write
traces.

The parser extracts TCP payload lengths and FIN/RST flags. It does not infer
BD-FEP record or epoch boundaries from packet boundaries.

## Host build prerequisites

The Windows Rust target needs a native linker and Windows import libraries.
The evaluated host uses Microsoft Visual Studio Build Tools 2022 17.14.37
(Microsoft proprietary license) with the C++ x64 tools and Windows SDK
10.0.26100.0. These are host build prerequisites, not linked or redistributed
BD-FEP dependencies. `tools/cargo-msvc.cmd` locates them using the installed
`vswhere.exe`, initializes the build environment, and keeps transient Cargo
artifacts outside the OneDrive-backed source directory.
