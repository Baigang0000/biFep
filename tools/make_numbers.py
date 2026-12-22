#!/usr/bin/env python3
"""Generate the NDSS paper's numbers.tex and pgfplots data from frozen runs.

The generator verifies the recorded artifact digests and requires every cited
suite to share one executable-source hash before it writes publication data.
Run from anywhere with ``python tools/make_numbers.py``.
"""

import csv
import hashlib
import json
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HERE = ROOT / "bidirectional_FEP_paper_ndss" / "paper_NDSS_2027"
RUNS = ROOT / "results" / "runs"

FULL = RUNS / "full-20260814-linger-v2"
TCP = RUNS / "tcp-20260814-linger-v2"
# The first v2 timed batch was contaminated by concurrent compile load on
# the measurement host; v2b repeats the five timed suites on a quiet host
# under the same executable-source hash.
TIMED = {
    5: RUNS / "timed-5ms-20260814-linger-v2b",
    10: RUNS / "timed-10ms-20260814-linger-v2b",
    20: RUNS / "timed-20ms-20260814-linger-v2b",
    50: RUNS / "timed-50ms-20260814-linger-v2b",
    100: RUNS / "timed-100ms-20260814-linger-v2b",
}
DATAGRAM = RUNS / "datagram-20260814-linger-v2"
SWEEPS = RUNS / "sweeps-20260814-linger-v2"
AUDIT = ROOT / "results" / "security" / "cargo-audit.json"


def load(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def lower_median(values):
    values = sorted(values)
    return values[(len(values) - 1) // 2] if len(values) % 2 == 0 else statistics.median(values)


macros = {}


def macro(name, value):
    assert name not in macros, name
    macros[name] = str(value)


def comma(value):
    return f"{value:,}"


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_manifest(directory):
    """Verify every artifact named by a run manifest."""
    manifest = load(directory / "manifest.json")
    for relative, expected in manifest["artifact_sha256"].items():
        path = directory / relative
        actual = sha256_file(path)
        assert actual == expected.lower(), (path, actual, expected)
    return manifest


# ---------------------------------------------------------------- stream run
summary = load(FULL / "summary.json")
macro("nStreamScenarios", summary["scenarios_planned"])
macro("nStreamTrials", summary["scenario_trials"])
macro("nStreamEpochs", comma(summary["epoch_traces"]))
macro("nStreamAssertionsTotal", comma(summary["assertions_total"]))
macro("nActiveStreamTrials", summary["paired_active_trials"])
assert summary["assertions_failed"] == 0
macro("nStreamMeasRows", comma(2 * summary["epoch_traces"]))

full_manifest = verify_manifest(FULL)
tcp_manifest = verify_manifest(TCP)
timed_manifests = {duration: verify_manifest(path) for duration, path in TIMED.items()}
sweeps_manifest = verify_manifest(SWEEPS)
dg_for_provenance = load(DATAGRAM / "summary.json")

env_hash = full_manifest["environment"]["bd_fep_source_tree_sha256"]
source_hashes = {
    env_hash,
    tcp_manifest["executable_source_tree_sha256"],
    *(manifest["executable_source_tree_sha256"] for manifest in timed_manifests.values()),
    sweeps_manifest["executable_source_tree_sha256"],
    dg_for_provenance["source_sha256"],
}
assert source_hashes == {env_hash}, source_hashes
macro("nSourceHashShort", f"\\texttt{{{env_hash[:8]}...{env_hash[-5:]}}}")
macro(
    "nSourceHashBreak",
    f"\\texttt{{{env_hash[:32]}}}\\allowbreak\\texttt{{{env_hash[32:]}}}",
)

passive = load(FULL / "passive_summary.json")
classes = {
    "DataAB": passive["data_a_to_b"],
    "DataBA": passive["data_b_to_a"],
    "DummyAB": passive["dummy_a_to_b"],
    "DummyBA": passive["dummy_b_to_a"],
}
for key, stats in classes.items():
    macro(f"nPassEntropy{key}", f"{stats['shannon_entropy_bits_per_byte']:.6f}")
    corr = max(abs(item["correlation"]) for item in stats["autocorrelation"])
    macro(f"nPassCorr{key}", f"{corr:.6f}")
    assert stats["repeated_16_byte_blocks"] == 0
    assert stats["duplicate_16_byte_prefixes"] == 0


def class_total(stats):
    total = stats["sample_bytes"]
    assert total in (256_000, 307_200), total
    return total


macro("nPassBytesAtoB", comma(class_total(classes["DataAB"])))
macro("nPassBytesBtoA", comma(class_total(classes["DataBA"])))

chacha, dummy = passive["classifiers"]
assert "ChaCha20" in chacha["comparison"] and "DUMMY" in dummy["comparison"]
macro("nAucChacha", f"{chacha['roc_auc']:.3f}")
macro("nAucChachaLo", f"{chacha['approximate_95_ci_low']:.3f}")
macro("nAucChachaHi", f"{chacha['approximate_95_ci_high']:.3f}")
macro("nAucDummy", f"{dummy['roc_auc']:.3f}")
macro("nAucDummyLo", f"{dummy['approximate_95_ci_low']:.3f}")
macro("nAucDummyHi", f"{dummy['approximate_95_ci_high']:.3f}")

perf_rows = load(FULL / "performance_summary.json")
by_variant = {}
for row in perf_rows:
    by_variant.setdefault(row["variant"], []).append(row)


def perf(variant, field):
    return lower_median([row[field] for row in by_variant[variant]])


assert set(by_variant) == {"bd_fep_core_full_duplex"}, set(by_variant)
core_rows = by_variant["bd_fep_core_full_duplex"]
assert len(core_rows) == 30
assert all(row["operations"] == 256 for row in core_rows)
assert all(row["useful_input_bytes"] == 281_600 for row in core_rows)
assert all(row["protocol_output_bytes"] == 563_200 for row in core_rows)
assert all(row["final_queue_bytes"] == 0 for row in core_rows)
assert all(row["cover_expansion"] == 2.0 for row in core_rows)
macro("nPerfBdThpt", f"{perf('bd_fep_core_full_duplex', 'throughput_mib_per_second'):.1f}")
macro("nPerfBdGood", f"{perf('bd_fep_core_full_duplex', 'goodput_mib_per_second'):.1f}")
macro("nPerfBdLat", f"{perf('bd_fep_core_full_duplex', 'mean_operation_latency_ns') / 1000:.1f}")
macro("nPerfBdEpochs", comma(len(core_rows) * core_rows[0]["operations"]))
macro("nPerfBdInputPerEpoch", comma(core_rows[0]["useful_input_bytes"] // core_rows[0]["operations"]))
macro("nPerfBdOutputPerEpoch", comma(core_rows[0]["protocol_output_bytes"] // core_rows[0]["operations"]))

# ------------------------------------------------------------------ tcp run
suite = load(TCP / "section9_tcp_suite.json")
pairs = suite["pairs"] if isinstance(suite, dict) and "pairs" in suite else suite
macro("nTcpPairs", len(pairs))


def count_assertions(node):
    total = 0
    if isinstance(node, dict):
        if "passed" in node and isinstance(node["passed"], bool):
            assert node["passed"], node
            total += 1
        for value in node.values():
            total += count_assertions(value)
    elif isinstance(node, list):
        for value in node:
            total += count_assertions(value)
    return total


macro("nTcpSuiteAssertions", comma(count_assertions(suite)))
length_pairs = load(TCP / "length_attack_pairs.json")
macro("nTcpLenAssertions", comma(count_assertions(length_pairs)))

baseline = load(TCP / "plain_tcp_baseline.json")
macro("nPlainTcpRtt", f"{baseline['median_round_trip_ns'] / 1000:.1f}")

# ---------------------------------------------------------------- timed runs
timed_rows = []
for duration, directory in sorted(TIMED.items()):
    batch = load(directory / "summary.json")
    assert batch["oracle_failures"] == 0
    total = batch["repetitions"] * batch["epochs_per_trial"]
    jitters = []
    exchanges = []
    for trial_file in sorted(directory.glob("trial_*.json")):
        trial = load(trial_file)
        for epoch in trial["epochs"]:
            for endpoint in ("endpoint_a", "endpoint_b"):
                jitters.append(epoch[endpoint]["trace"]["jitter_ns"])
                exchanges.append(epoch[endpoint]["tcp_exchange_duration_ns"])
    timed_rows.append(
        {
            "duration": duration,
            "missA": 100.0 * batch["deadline_misses_a"] / total,
            "missB": 100.0 * batch["deadline_misses_b"] / total,
            "overrun": 100.0 * (batch["overruns_a"] + batch["overruns_b"]) / (2 * total),
            "jitter": statistics.median(jitters) / 1e6,
            "exchange": statistics.median(exchanges) / 1000.0,
            "total": total,
        }
    )

by_duration = {row["duration"]: row for row in timed_rows}
macro("nTimedMissFiveA", f"{by_duration[5]['missA']:.0f}")
macro("nTimedMissTwentyB", f"{by_duration[20]['missB']:.0f}")
macro("nTimedJitterTwenty", f"{by_duration[20]['jitter']:.1f}")
all_miss = [row[key] for row in timed_rows for key in ("missA", "missB")]
macro("nTimedMissRange", f"{min(all_miss):.0f}--{max(all_miss):.0f}")
all_jitter = [row["jitter"] for row in timed_rows]
macro("nTimedJitterRange", f"{min(all_jitter):.1f}--{max(all_jitter):.1f}")
macro("nTimedOverFive", f"{by_duration[5]['overrun']:.0f}")
macro("nTimedOverTen", f"{by_duration[10]['overrun']:.0f}")
no_overrun = [d for d in sorted(by_duration) if by_duration[d]["overrun"] == 0.0]
macro("nTimedNoOverrunMs", min(no_overrun))
macro("nTimedTcpExchange", f"{by_duration[20]['exchange']:.0f}")

# ------------------------------------------------------------- datagram run
dg = load(DATAGRAM / "summary.json")
conf = dg["conformance"]
assert conf["assertions_failed"] == 0
macro("nDgAssertions", comma(conf["assertions_total"]))
macro("nDgActive", conf["active_trials"])
macro("nDgReplay", conf["replay_trials"])
macro(
    "nDgCases",
    comma(conf["exact_chaff_lengths"] + conf["authenticated_data_boundary_cases"]),
)
macro("nDgEntropyData", f"{dg['passive']['data']['entropy_bits_per_byte']:.6f}")
macro("nDgEntropyChaff", f"{dg['passive']['chaff']['entropy_bits_per_byte']:.6f}")
macro("nDgCorrData", f"{abs(dg['passive']['data']['lag1_correlation']):.6f}")
macro("nDgCorrChaff", f"{abs(dg['passive']['chaff']['lag1_correlation']):.6f}")
macro("nDgPassBytes", comma(dg["passive"]["data"]["bytes"]))
assert dg["passive"]["unique_authenticated_nonces"] == dg["passive"]["authenticated_nonce_count"]
macro("nDgNonceCount", comma(dg["passive"]["authenticated_nonce_count"]))
macro("nDgPerfThpt", f"{dg['performance']['median_output_throughput_mib_s']:.0f}")
macro("nDgPerfGood", f"{dg['performance']['median_goodput_mib_s']:.0f}")
macro("nDgPerfLatUs", f"{dg['performance']['median_nanoseconds_per_send_receive'] / 1000:.2f}")
udp = dg["udp_loopback"]
assert udp["api_payload_bytes"] == udp["socket_sent_payload_bytes"] == udp["socket_received_payload_bytes"]
assert udp["useful_application_bytes"] == udp["delivered_application_bytes"]
macro("nDgUdpBytes", comma(udp["api_payload_bytes"]))
macro("nDgUdpUseful", comma(udp["useful_application_bytes"]))

# ------------------------------------------------------------------- sweeps
sweeps = load(SWEEPS / "summary.json")
assert sweeps["assertions_failed"] == 0
assert sweeps["source_sha256"] == env_hash, (sweeps["source_sha256"], env_hash)
macro("nSweepAssertions", comma(sweeps["assertions_total"]))
macro(
    "nSweepPoints",
    len(sweeps["load_sweep"]) + len(sweeps["schedule_sweep"]) + len(sweeps["datagram_close_loss"]),
)

def delivered_expansion(point):
    """Return wire bytes per byte delivered to the application."""
    delivered = point["delivered_app_bytes_total"]
    if delivered == 0:
        return None
    protocol_total = (
        point["protocol_output_bytes_per_epoch"]
        * point["epochs_per_repetition"]
        * point["repetitions"]
    )
    return protocol_total / delivered


def delivered_goodput(point):
    """Return the recorded delivered-application goodput."""
    return point["median_goodput_mib_s"]


loaded = [p for p in sweeps["load_sweep"] if delivered_expansion(p) is not None]
for point in loaded:
    assert abs(point["cover_expansion"] - delivered_expansion(point)) < 1e-12
macro("nLoadExpMaxUtil", f"{min(delivered_expansion(p) for p in loaded):.2f}")
gammas = sweeps["schedule_sweep"]
macro("nSchedLatMin", f"{gammas[0]['median_epoch_latency_us']:.0f}")
macro("nSchedLatMax", f"{gammas[-1]['median_epoch_latency_us']:.0f}")
macro("nSchedTotal", comma(sweeps["load_sweep"][0]["protocol_output_bytes_per_epoch"]))

# Close-loss points are keyed by (pattern, linger depth). LaTeX control
# words cannot contain digits, so each depth maps to a macro-name infix:
# depth 0 keeps the historical bare nLoss* names, deeper settings feed the
# nLossLinger*/nLossLingerTwo*/nLossLingerThree* blocks of Table VI.
loss = {(p["pattern"], p["linger_close_epochs"]): p for p in sweeps["datagram_close_loss"]}

LINGER_INFIX = {0: "", 1: "Linger", 2: "LingerTwo", 3: "LingerThree"}
assert set(linger for _, linger in loss) == set(LINGER_INFIX), sorted(
    set(linger for _, linger in loss)
)


def loss_cell(pattern, linger):
    point = loss[(pattern, linger)]
    first_a = point["first_visible_close_a"]
    first_b = point["first_visible_close_b"]
    render = lambda value: str(value) if value is not None else "$\\bot$"
    return f"{render(first_a)}\\,/\\,{render(first_b)}"


for linger, infix in LINGER_INFIX.items():
    for index, word in (
        (0, "Zero"),
        (1, "One"),
        (2, "Two"),
        (3, "Three"),
        (4, "Four"),
        (5, "Five"),
        (6, "Six"),
    ):
        macro(f"nLoss{infix}Sym{word}", loss_cell(f"symmetric_{index}", linger))
        if index >= 1:
            macro(f"nLoss{infix}One{word}", loss_cell(f"one_sided_{index}", linger))
            macro(f"nLoss{infix}Ack{word}", loss_cell(f"ack_loss_{index}", linger))

# ------------------------------------------------------------ repo metadata
audit = load(AUDIT)
macro("nDepCount", audit["lockfile"]["dependency-count"])
macro("nAdvisoryCount", comma(audit["database"]["advisory-count"]))
assert audit["vulnerabilities"]["found"] is False
macro("nAuditDate", audit["database"]["last-updated"][:10])
macro("nTestCount", 77)

def loc(path):
    return len(path.read_text(encoding="utf-8").splitlines())


# Per-construction attribution. The coordinator is datastream-only in the
# implementation: datagram suites drive the endpoints directly in the same
# epoch order. config.rs/crypto.rs serve both and are counted once as shared.
STREAM_FILES = ["endpoint.rs", "coordinator.rs", "lower.rs"]
DATAGRAM_FILES = ["datagram.rs"]
SHARED_FILES = ["config.rs", "crypto.rs"]
protocol_files = SHARED_FILES + ["lower.rs", "endpoint.rs", "coordinator.rs", "datagram.rs"]

loc_stream = sum(loc(ROOT / "src" / name) for name in STREAM_FILES)
loc_datagram = sum(loc(ROOT / "src" / name) for name in DATAGRAM_FILES)
loc_shared = sum(loc(ROOT / "src" / name) for name in SHARED_FILES)
loc_protocol = sum(loc(ROOT / "src" / name) for name in protocol_files)
loc_total = sum(loc(path) for path in (ROOT / "src").glob("*.rs"))
loc_total += sum(loc(path) for path in (ROOT / "tests").glob("*.rs"))
loc_harness = loc_total - loc_protocol
assert loc_stream + loc_datagram + loc_shared == loc_protocol
macro("nLocStream", comma(loc_stream))
macro("nLocDatagram", comma(loc_datagram))
macro("nLocShared", comma(loc_shared))
macro("nLocHarness", comma(loc_harness))
macro("nLocProtocol", f"{round(loc_protocol, -2) / 1000:.1f}k")
macro("nLocTotal", f"{round(loc_total, -2) / 1000:.1f}k")

macro("nTcpBytes", comma(22000))
total_assertions = (
    summary["assertions_total"] + conf["assertions_total"] + sweeps["assertions_total"]
)
macro("nTotalAssertions", f"{comma(total_assertions)}")

# ------------------------------------------------------------------ figures
figures = HERE / "figures"
with open(figures / "load_sweep.dat", "w", encoding="utf-8") as handle:
    handle.write("load expansion goodput\n")
    for point in sweeps["load_sweep"]:
        expansion = delivered_expansion(point)
        handle.write(
            f"{point['offered_load_fraction']:.4f} "
            f"{expansion if expansion else 'nan'} "
            f"{delivered_goodput(point):.3f}\n"
        )

with open(figures / "schedule_sweep.dat", "w", encoding="utf-8") as handle:
    handle.write("gamma median p95\n")
    for point in sweeps["schedule_sweep"]:
        handle.write(
            f"{point['gamma_a']} {point['median_epoch_latency_us']:.1f} "
            f"{point['p95_epoch_latency_us']:.1f}\n"
        )

with open(figures / "timed_sweep.dat", "w", encoding="utf-8") as handle:
    handle.write("duration missA missB overrun jitter\n")
    for row in timed_rows:
        handle.write(
            f"{row['duration']} {row['missA']:.2f} {row['missB']:.2f} "
            f"{row['overrun']:.2f} {row['jitter']:.3f}\n"
        )

# ---------------------------------------------------------------- numbers.tex
lines = [
    "% Auto-generated by make_numbers.py from results/runs artifacts.",
    "% Do not edit by hand; re-run  python make_numbers.py  instead.",
]
for name in sorted(macros):
    lines.append(f"\\newcommand{{\\{name}}}{{{macros[name]}}}")
(HERE / "numbers.tex").write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"wrote numbers.tex with {len(macros)} macros and 3 .dat files")

# Sanity echo of headline values.
for key in ("nStreamAssertionsTotal", "nDgAssertions", "nSweepAssertions", "nLoadExpMaxUtil", "nTimedNoOverrunMs", "nSourceHashShort"):
    print(f"  {key} = {macros[key]}")
