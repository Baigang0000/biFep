//! Reproducible conformance and evaluation scenario runner.
//!
//! This module is deliberately an *experiment driver*, not an alternate
//! implementation of the protocol.  Every protocol-level trial below owns an
//! [`EpochCoordinator`](crate::coordinator::EpochCoordinator), and therefore
//! exercises the same endpoint state machines and the authoritative
//! send-A/send-B/receive-B/receive-A ordering as the rest of the crate.
//!
//! The evaluator writes append-only evidence tables and complete JSONL epoch
//! traces into a caller-selected run directory.  Coordinator controls,
//! instrumentation snapshots, manifests, and logs are never passed through a
//! BD-FEP endpoint and are excluded from all byte accounting.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::hint::black_box;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use plotters::prelude::*;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sysinfo::{ProcessesToUpdate, System, get_current_pid};
use thiserror::Error;

use crate::config::{ByteSchedule, Direction, EndpointId, ProtocolParams, SessionConfig};
use crate::coordinator::{CoordinatorError, EpochCoordinator, EpochInput};
use crate::crypto::{KeyMaterial, aead_encrypt};
use crate::endpoint::{
    ApplicationInput, Endpoint, EndpointError, EndpointSnapshot, InputDisposition,
};
use crate::lower::{LowerError, encrypt_record};
use crate::mitm::{BidirectionalMitmConfig, DeliveryPlan, EpochMitmPlan, Mutation, ReplayStage};
use crate::trace::{EpochTrace, HarnessKind, TRACE_SCHEMA_VERSION};

/// Schema version for the evaluation-level manifest and tabular artifacts.
pub const EVALUATION_SCHEMA_VERSION: u32 = 1;

/// Files covered by [`executable_source_tree_sha256`].
pub const EXECUTABLE_SOURCE_HASH_SCOPE: &str = "Executable/reproducibility inputs only: src/**, tests/**, benches/**, Cargo.toml, Cargo.lock, rust-toolchain.toml, evaluation/*.json, and tools/cargo-msvc.cmd. Narrative documentation and paper files are excluded to avoid circularly invalidating a run when its observed results are written up.";

/// The default number of paired repetitions for each active scenario.
pub const DEFAULT_ACTIVE_REPETITIONS: u32 = 30;

/// How much of the predeclared matrix to execute.
///
/// `Quick` never changes a pass/fail rule.  It reduces sample counts and the
/// number of large correctness points so developers can exercise the complete
/// code path before committing to an evidentiary run.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvaluationScale {
    Quick,
    Full,
}

/// Options for the authoritative deterministic conformance suite.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConformanceOptions {
    pub output_dir: PathBuf,
    pub session: SessionConfig,
    pub scale: EvaluationScale,
    pub active_repetitions: u32,
    pub passive_sessions: u32,
    pub passive_epochs_per_session: u64,
    pub max_drain_epochs: u64,
    pub include_passive_sanity: bool,
    /// Full epoch traces contain ciphertext bytes (and consequently can be
    /// large).  This remains enabled by default for evidentiary runs.
    pub retain_complete_epoch_traces: bool,
}

impl Default for ConformanceOptions {
    fn default() -> Self {
        Self {
            output_dir: PathBuf::from("results/runs/conformance"),
            session: SessionConfig::default(),
            scale: EvaluationScale::Full,
            active_repetitions: DEFAULT_ACTIVE_REPETITIONS,
            passive_sessions: 32,
            passive_epochs_per_session: 8,
            max_drain_epochs: 48,
            include_passive_sanity: true,
            retain_complete_epoch_traces: true,
        }
    }
}

impl ConformanceOptions {
    /// A small developer profile which still touches every active mutation
    /// family and every close category.
    pub fn quick(output_dir: impl Into<PathBuf>) -> Self {
        Self {
            output_dir: output_dir.into(),
            scale: EvaluationScale::Quick,
            active_repetitions: 1,
            passive_sessions: 4,
            passive_epochs_per_session: 3,
            max_drain_epochs: 20,
            ..Self::default()
        }
    }

    fn validate(&self) -> Result<(), EvaluationError> {
        self.session
            .validate()
            .map_err(|error| EvaluationError::InvalidOptions(error.to_string()))?;
        if self.active_repetitions == 0 {
            return Err(EvaluationError::InvalidOptions(
                "active_repetitions must be positive".to_owned(),
            ));
        }
        if self.passive_sessions < 2 && self.include_passive_sanity {
            return Err(EvaluationError::InvalidOptions(
                "passive_sessions must be at least two".to_owned(),
            ));
        }
        if self.passive_epochs_per_session == 0 && self.include_passive_sanity {
            return Err(EvaluationError::InvalidOptions(
                "passive_epochs_per_session must be positive".to_owned(),
            ));
        }
        if self.max_drain_epochs == 0 {
            return Err(EvaluationError::InvalidOptions(
                "max_drain_epochs must be positive".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Options for the complete local evaluation.  TCP and independently timed
/// harnesses have their own public runners because they are asynchronous and
/// may require packet-capture privileges; this call adds deterministic
/// protocol evidence, passive sanity checks, and in-memory performance
/// diagnostics in one artifact directory.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationOptions {
    pub conformance: ConformanceOptions,
    pub include_in_memory_performance: bool,
    pub performance_repetitions: u32,
    pub performance_operations_per_repetition: u32,
}

impl Default for EvaluationOptions {
    fn default() -> Self {
        Self {
            conformance: ConformanceOptions::default(),
            include_in_memory_performance: true,
            performance_repetitions: 30,
            performance_operations_per_repetition: 256,
        }
    }
}

impl EvaluationOptions {
    pub fn quick(output_dir: impl Into<PathBuf>) -> Self {
        Self {
            conformance: ConformanceOptions::quick(output_dir),
            include_in_memory_performance: true,
            performance_repetitions: 3,
            performance_operations_per_repetition: 16,
        }
    }

    fn validate(&self) -> Result<(), EvaluationError> {
        self.conformance.validate()?;
        if self.include_in_memory_performance
            && (self.performance_repetitions == 0
                || self.performance_operations_per_repetition == 0)
        {
            return Err(EvaluationError::InvalidOptions(
                "performance repetition counts must be positive".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScenarioCategory {
    Correctness,
    ExactLength,
    Workload,
    ActiveIntegrity,
    WrapperProgression,
    LowerFailStop,
    BidirectionalIsolation,
    Close,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioDescriptor {
    pub id: String,
    pub category: ScenarioCategory,
    pub description: String,
    pub paired: bool,
    pub repetitions: u32,
    pub evidentiary_role: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairRole {
    Unpaired,
    Control,
    Mutation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrialClassification {
    Pass,
    PermittedDenialOfService,
    IntegrityFailure,
    ConformanceFailure,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioResult {
    pub scenario_id: String,
    pub category: ScenarioCategory,
    pub trials: u32,
    pub passed_trials: u32,
    pub denial_of_service_trials: u32,
    pub integrity_failures: u32,
    pub conformance_failures: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConformanceSummary {
    pub run_id: String,
    pub artifact_dir: PathBuf,
    pub scenarios_planned: usize,
    pub scenario_trials: u64,
    pub paired_active_trials: u64,
    pub epoch_traces: u64,
    pub assertions_total: u64,
    pub assertions_passed: u64,
    pub assertions_failed: u64,
    pub integrity_failures: u64,
    pub conformance_failures: u64,
    pub permitted_denial_of_service_trials: u64,
    pub exact_length_failures: u64,
    pub transcript_failures: u64,
    pub wrapper_progression_failures: u64,
    pub lower_fail_stop_failures: u64,
    pub scenario_results: Vec<ScenarioResult>,
    pub passive: Option<PassiveSuiteSummary>,
    pub all_protocol_assertions_passed: bool,
    pub elapsed_ms: u128,
    /// Total bytes in immutable, SHA-256-indexed payload artifacts.  The
    /// self-describing `manifest.json` and `summary.json` are excluded so this
    /// value cannot become stale when either index is finalized.
    pub artifact_bytes: u64,
    pub planning_budget: PlanningBudget,
    pub artifact_sha256: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationSummary {
    pub conformance: ConformanceSummary,
    pub performance: Vec<PerformanceMeasurement>,
    pub caveats: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanningBudget {
    pub protocol_scenarios: usize,
    pub semantic_probe_scenarios: usize,
    pub paired_active_repetitions: u64,
    pub endpoint_session_executions: u64,
    pub conservative_max_epoch_traces: u64,
    pub estimated_artifact_bytes: u64,
    pub estimated_runtime_seconds_low: u64,
    pub estimated_runtime_seconds_high: u64,
    pub basis: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitBalanceStatistic {
    pub bit_position_msb_zero: usize,
    pub ones: u64,
    pub total: u64,
    pub one_rate: f64,
    pub wilson_95_low: f64,
    pub wilson_95_high: f64,
    pub normal_approx_p_value: f64,
    pub bonferroni_adjusted_p_value: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutocorrelationStatistic {
    pub lag: usize,
    pub correlation: f64,
    pub normal_approx_p_value: f64,
    pub bonferroni_adjusted_p_value: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByteSanityStatistics {
    pub label: String,
    pub sample_bytes: u64,
    pub observations: usize,
    pub byte_counts: Vec<u64>,
    pub chi_square_uniform: f64,
    pub chi_square_normal_approx_p_value: f64,
    pub chi_square_bonferroni_adjusted_p_value: f64,
    pub shannon_entropy_bits_per_byte: f64,
    pub bit_balance: Vec<BitBalanceStatistic>,
    pub byte_runs: u64,
    pub expected_byte_runs_under_uniform: f64,
    pub runs_normal_approx_p_value: f64,
    pub autocorrelation: Vec<AutocorrelationStatistic>,
    /// Size of a deterministic PackBits-like run encoding divided by input
    /// size.  This is only a dependency-free compression proxy.
    pub rle_compression_proxy_ratio: f64,
    pub repeated_16_byte_blocks: u64,
    pub duplicate_16_byte_prefixes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassifierResult {
    pub comparison: String,
    pub classifier: String,
    pub train_positive: usize,
    pub train_negative: usize,
    pub test_positive: usize,
    pub test_negative: usize,
    pub roc_auc: f64,
    pub approximate_95_ci_low: f64,
    pub approximate_95_ci_high: f64,
    pub multiple_testing_family: usize,
    pub caveat: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassiveSuiteSummary {
    pub data_a_to_b: ByteSanityStatistics,
    pub data_b_to_a: ByteSanityStatistics,
    pub dummy_a_to_b: ByteSanityStatistics,
    pub dummy_b_to_a: ByteSanityStatistics,
    pub mean_a_b_cross_correlation_data: f64,
    pub mean_a_b_cross_correlation_dummy: f64,
    pub classifiers: Vec<ClassifierResult>,
    pub bonferroni_family_size: usize,
    pub caveat: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerformanceMeasurement {
    pub variant: String,
    pub repetition: u32,
    pub operations: u32,
    pub useful_input_bytes: u64,
    pub protocol_output_bytes: u64,
    pub elapsed_ns: u64,
    pub cpu_time_ms: Option<u64>,
    pub rss_before_bytes: Option<u64>,
    pub rss_after_bytes: Option<u64>,
    pub throughput_mib_per_second: f64,
    pub goodput_mib_per_second: f64,
    pub cover_expansion: f64,
    pub mean_operation_latency_ns: f64,
    pub final_queue_bytes: Option<u64>,
    pub close_delay_epochs: Option<u64>,
    pub note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EvaluationManifest {
    evaluation_schema_version: u32,
    trace_schema_version: u32,
    run_id: String,
    started_unix_ms: u128,
    harness: HarnessKind,
    options: Value,
    scenario_order: Vec<ScenarioDescriptor>,
    environment: Value,
    code_revision: Option<String>,
    coordinator_control_traffic_excluded: bool,
    traffic_accounting_rule: String,
    active_pairing_rule: String,
    planning_budget: PlanningBudget,
    artifact_sha256: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize)]
struct TraceArtifact<'a> {
    scenario_id: &'a str,
    trial_index: u32,
    pair_role: PairRole,
    trial_seed: u64,
    trace: &'a EpochTrace,
}

#[derive(Clone, Debug, Serialize)]
struct TraceDigestArtifact {
    scenario_id: String,
    trial_index: u32,
    pair_role: PairRole,
    trial_seed: u64,
    epoch: u64,
    trace_sha256: String,
    serialized_trace_bytes: usize,
    note: String,
}

#[derive(Clone, Debug, Serialize)]
struct TranscriptArtifact {
    scenario_id: String,
    trial_index: u32,
    pair_role: PairRole,
    trial_seed: u64,
    offered_a_to_b_hex: String,
    offered_b_to_a_hex: String,
    offered_data_calls_a_to_b: u64,
    offered_data_calls_b_to_a: u64,
    admitted_data_calls_a_to_b: u64,
    admitted_data_calls_b_to_a: u64,
    submitted_a_to_b_hex: String,
    submitted_b_to_a_hex: String,
    delivered_a_to_b_hex: String,
    delivered_b_to_a_hex: String,
    final_a: EndpointSnapshot,
    final_b: EndpointSnapshot,
    classification: TrialClassification,
}

#[derive(Clone, Debug, Serialize)]
struct MutationPlanArtifact {
    scenario_id: String,
    trial_index: u32,
    pair_role: PairRole,
    trial_seed: u64,
    mitm: BidirectionalMitmConfig,
}

#[derive(Clone, Debug, Serialize)]
struct SemanticProbeArtifact {
    scenario_id: String,
    trial_seed: u64,
    steps: Vec<Value>,
    final_snapshot: EndpointSnapshot,
}

#[derive(Clone, Debug, Serialize)]
struct AssertionCsvRow {
    scenario_id: String,
    trial_index: u32,
    pair_role: String,
    trial_seed: u64,
    epoch: Option<u64>,
    name: String,
    passed: bool,
    expected_json: String,
    actual_json: String,
    classification: String,
    detail: String,
}

#[derive(Clone, Debug, Serialize)]
struct MeasurementCsvRow {
    scenario_id: String,
    trial_index: u32,
    pair_role: String,
    trial_seed: u64,
    epoch: u64,
    direction: String,
    scheduled_bd_fep_api_bytes: Option<usize>,
    bd_fep_api_output_bytes: usize,
    post_mitm_bytes: usize,
    delivered_bytes: usize,
    queued_after_delivery_bytes: usize,
    offered_application_input_bytes: usize,
    admitted_application_input_bytes: usize,
    delivered_application_bytes: usize,
    generated_dummy_payload_bytes: u64,
    authenticated_dummy_payload_bytes: usize,
    cover_expansion: Option<f64>,
    sender_lower_plaintext_queue_bytes: usize,
    sender_lower_ciphertext_queue_bytes: usize,
    receiver_wrapper_buffer_bytes: usize,
    receiver_bad: bool,
    receiver_lower_failed: bool,
    endpoint_closed_after_epoch: bool,
    epoch_duration_ns: u64,
}

#[derive(Clone, Debug, Serialize)]
struct PassiveCsvRow {
    sample_class: String,
    session_index: u32,
    epoch: u64,
    direction: String,
    bytes: usize,
    sha256: String,
    bit_one_rate: f64,
    lag_one_correlation: f64,
    rle_proxy_ratio: f64,
}

#[derive(Clone, Debug, Serialize)]
struct PassiveSampleArtifact {
    sample_class: String,
    session_index: u32,
    epoch: u64,
    direction: Direction,
    session_seed: u64,
    bytes_hex: String,
}

#[derive(Clone, Debug)]
struct AssertionRecord {
    scenario_id: String,
    trial_index: u32,
    pair_role: PairRole,
    trial_seed: u64,
    epoch: Option<u64>,
    name: String,
    passed: bool,
    expected: Value,
    actual: Value,
    classification: TrialClassification,
    detail: String,
}

impl AssertionRecord {
    #[allow(clippy::too_many_arguments)]
    fn new(
        scenario_id: impl Into<String>,
        trial_index: u32,
        pair_role: PairRole,
        trial_seed: u64,
        epoch: Option<u64>,
        name: impl Into<String>,
        passed: bool,
        expected: Value,
        actual: Value,
        classification: TrialClassification,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            scenario_id: scenario_id.into(),
            trial_index,
            pair_role,
            trial_seed,
            epoch,
            name: name.into(),
            passed,
            expected,
            actual,
            classification,
            detail: detail.into(),
        }
    }

    fn csv_row(&self) -> AssertionCsvRow {
        AssertionCsvRow {
            scenario_id: self.scenario_id.clone(),
            trial_index: self.trial_index,
            pair_role: format!("{:?}", self.pair_role).to_lowercase(),
            trial_seed: self.trial_seed,
            epoch: self.epoch,
            name: self.name.clone(),
            passed: self.passed,
            expected_json: self.expected.to_string(),
            actual_json: self.actual.to_string(),
            classification: format!("{:?}", self.classification).to_lowercase(),
            detail: self.detail.clone(),
        }
    }
}

struct ArtifactWriter {
    traces: BufWriter<File>,
    trace_digests: BufWriter<File>,
    mutations: BufWriter<File>,
    transcripts: BufWriter<File>,
    semantic_probes: BufWriter<File>,
    assertions: csv::Writer<File>,
    measurements: csv::Writer<File>,
    passive: csv::Writer<File>,
    passive_bytes: BufWriter<File>,
    performance: csv::Writer<File>,
    retain_complete_traces: bool,
}

impl ArtifactWriter {
    fn new(output_dir: &Path, retain_complete_traces: bool) -> Result<Self, EvaluationError> {
        fs::create_dir_all(output_dir)?;
        fs::create_dir_all(output_dir.join("plots"))?;
        Ok(Self {
            traces: jsonl_writer(output_dir.join("traces.jsonl"))?,
            trace_digests: jsonl_writer(output_dir.join("trace_digests.jsonl"))?,
            mutations: jsonl_writer(output_dir.join("mutation_plans.jsonl"))?,
            transcripts: jsonl_writer(output_dir.join("transcripts.jsonl"))?,
            semantic_probes: jsonl_writer(output_dir.join("semantic_probes.jsonl"))?,
            assertions: csv::Writer::from_path(output_dir.join("assertion_results.csv"))?,
            measurements: csv::Writer::from_path(output_dir.join("raw_measurements.csv"))?,
            passive: csv::Writer::from_path(output_dir.join("passive_samples.csv"))?,
            passive_bytes: jsonl_writer(output_dir.join("passive_bytes.jsonl"))?,
            performance: csv::Writer::from_path(output_dir.join("performance.csv"))?,
            retain_complete_traces,
        })
    }

    fn write_trace(
        &mut self,
        scenario_id: &str,
        trial_index: u32,
        pair_role: PairRole,
        trial_seed: u64,
        trace: &EpochTrace,
    ) -> Result<(), EvaluationError> {
        let serialized = serde_json::to_vec(trace)?;
        if self.retain_complete_traces {
            write_json_line(
                &mut self.traces,
                &TraceArtifact {
                    scenario_id,
                    trial_index,
                    pair_role,
                    trial_seed,
                    trace,
                },
            )?;
        }
        write_json_line(
            &mut self.trace_digests,
            &TraceDigestArtifact {
                scenario_id: scenario_id.to_owned(),
                trial_index,
                pair_role,
                trial_seed,
                epoch: trace.epoch,
                trace_sha256: sha256_hex(&serialized),
                serialized_trace_bytes: serialized.len(),
                note: if self.retain_complete_traces {
                    "Complete trace retained in traces.jsonl.".to_owned()
                } else {
                    "Developer mode retained a digest only; this is not an evidentiary run."
                        .to_owned()
                },
            },
        )
    }

    fn write_assertion(&mut self, assertion: &AssertionRecord) -> Result<(), EvaluationError> {
        self.assertions.serialize(assertion.csv_row())?;
        Ok(())
    }

    fn write_measurements(
        &mut self,
        scenario_id: &str,
        trial_index: u32,
        pair_role: PairRole,
        trial_seed: u64,
        trace: &EpochTrace,
    ) -> Result<(), EvaluationError> {
        let rows = measurement_rows(scenario_id, trial_index, pair_role, trial_seed, trace);
        for row in rows {
            self.measurements.serialize(row)?;
        }
        Ok(())
    }

    fn write_transcript(&mut self, transcript: &TranscriptArtifact) -> Result<(), EvaluationError> {
        write_json_line(&mut self.transcripts, transcript)
    }

    fn write_mutation(&mut self, mutation: &MutationPlanArtifact) -> Result<(), EvaluationError> {
        write_json_line(&mut self.mutations, mutation)
    }

    fn write_semantic_probe(
        &mut self,
        probe: &SemanticProbeArtifact,
    ) -> Result<(), EvaluationError> {
        write_json_line(&mut self.semantic_probes, probe)
    }

    fn flush(&mut self) -> Result<(), EvaluationError> {
        self.traces.flush()?;
        self.trace_digests.flush()?;
        self.mutations.flush()?;
        self.transcripts.flush()?;
        self.semantic_probes.flush()?;
        self.assertions.flush()?;
        self.measurements.flush()?;
        self.passive.flush()?;
        self.passive_bytes.flush()?;
        self.performance.flush()?;
        Ok(())
    }
}

fn jsonl_writer(path: PathBuf) -> Result<BufWriter<File>, EvaluationError> {
    Ok(BufWriter::new(File::create(path)?))
}

fn write_json_line<T: Serialize>(
    writer: &mut BufWriter<File>,
    value: &T,
) -> Result<(), EvaluationError> {
    serde_json::to_writer(&mut *writer, value)?;
    writer.write_all(b"\n")?;
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum DeliveryProfile {
    Direct,
    OneByteFragments,
    DeterministicRandomFragments,
    BoundaryFragments,
    DelayedOneEpoch,
    CoalescedAfterHold,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum WorkloadProfile {
    Idle,
    AOnly,
    BOnly,
    SymmetricFullDuplex,
    AsymmetricFullDuplex,
    AlternatingRequestResponse,
    IndependentBursts,
    BelowCapacity,
    AboveCapacity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum MutationProfile {
    SingleBitFlip,
    MultiBitFlip,
    ByteInsertion,
    ByteDeletion,
    Truncation,
    Duplication,
    Replay,
    InjectBefore,
    InjectWithin,
    InjectAfter,
    Reflection,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum MutationTarget {
    AToB,
    BToA,
    Both,
    /// Deterministic repetition-index rotation through A-to-B, B-to-A, and
    /// simultaneous mutation.  This avoids a combinatorial artifact explosion
    /// while retaining a predeclared balanced target matrix.
    Matrix,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum CloseProfile {
    NoClose,
    AHalfClose,
    BHalfClose,
    Simultaneous,
    StaggeredAThenB,
    StaggeredBThenA,
    HeavyBacklog,
    DenseBuckets,
    SparseBuckets,
    NoFutureBucket,
    FinBoundaryBefore,
    FinBoundaryAt,
    FinBoundaryAfter,
    CutoffBefore,
    CutoffAt,
    CutoffAfter,
    DuplicateClose,
    PostFinWrite,
}

#[derive(Clone, Debug)]
enum ScenarioCase {
    Correctness {
        message_len: usize,
        delivery: DeliveryProfile,
    },
    ExactLength {
        gamma_a: usize,
        gamma_b: usize,
        data_bearing: bool,
    },
    VaryingLength,
    Workload(WorkloadProfile),
    Active {
        profile: MutationProfile,
        target: MutationTarget,
        close_aware: bool,
    },
    Close(CloseProfile),
}

impl ScenarioCase {
    fn descriptor(&self, repetitions: u32) -> ScenarioDescriptor {
        let (id, category, description, paired) = match self {
            Self::Correctness {
                message_len,
                delivery,
            } => (
                format!("correctness_len_{message_len}_{}", enum_name(delivery)),
                ScenarioCategory::Correctness,
                format!(
                    "Bidirectional in-order transcript for {message_len}-byte messages under {} delivery.",
                    enum_name(delivery)
                ),
                false,
            ),
            Self::ExactLength {
                gamma_a,
                gamma_b,
                data_bearing,
            } => (
                format!(
                    "length_a_{gamma_a}_b_{gamma_b}_{}",
                    if *data_bearing { "data" } else { "idle" }
                ),
                ScenarioCategory::ExactLength,
                format!(
                    "Exact live API lengths Gamma_A={gamma_a}, Gamma_B={gamma_b}, {} workload.",
                    if *data_bearing {
                        "data-bearing"
                    } else {
                        "idle"
                    }
                ),
                false,
            ),
            Self::VaryingLength => (
                "length_varying_asymmetric".to_owned(),
                ScenarioCategory::ExactLength,
                "Independent varying public schedules in both directions.".to_owned(),
                false,
            ),
            Self::Workload(profile) => (
                format!("workload_{}", enum_name(profile)),
                ScenarioCategory::Workload,
                format!(
                    "{} workload under the unchanged asymmetric public schedule.",
                    enum_name(profile)
                ),
                false,
            ),
            Self::Active {
                profile,
                target,
                close_aware,
            } => (
                format!(
                    "active_{}_{}_{}",
                    enum_name(profile),
                    enum_name(target),
                    if *close_aware { "close" } else { "data" }
                ),
                if matches!(target, MutationTarget::Both) {
                    ScenarioCategory::BidirectionalIsolation
                } else {
                    ScenarioCategory::ActiveIntegrity
                },
                format!(
                    "Paired {} mutation in {}{}.",
                    enum_name(profile),
                    enum_name(target),
                    if *close_aware {
                        " during an honest two-sided close"
                    } else {
                        " during full-duplex DATA"
                    }
                ),
                true,
            ),
            Self::Close(profile) => (
                format!("close_{}", enum_name(profile)),
                ScenarioCategory::Close,
                format!("Honest close-state case {}.", enum_name(profile)),
                false,
            ),
        };
        ScenarioDescriptor {
            id,
            category,
            description,
            paired,
            repetitions: if paired { repetitions } else { 1 },
            evidentiary_role: "Authoritative deterministic logical-epoch protocol conformance."
                .to_owned(),
        }
    }
}

fn enum_name<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "unknown".to_owned())
}

#[derive(Clone)]
struct BuiltScenario {
    config: SessionConfig,
    mitm: BidirectionalMitmConfig,
    inputs: Vec<EpochInput>,
    min_epochs: u64,
    drain_until_transcript: bool,
    overload: bool,
}

struct TrialExecution {
    traces: Vec<EpochTrace>,
    offered_a_to_b: Vec<u8>,
    offered_b_to_a: Vec<u8>,
    submitted_a_to_b: Vec<u8>,
    submitted_b_to_a: Vec<u8>,
    delivered_a_to_b: Vec<u8>,
    delivered_b_to_a: Vec<u8>,
    offered_data_calls_a_to_b: u64,
    offered_data_calls_b_to_a: u64,
    admitted_data_calls_a_to_b: u64,
    admitted_data_calls_b_to_a: u64,
    final_a: EndpointSnapshot,
    final_b: EndpointSnapshot,
    assertions: Vec<AssertionRecord>,
    classification: TrialClassification,
}

#[derive(Default)]
struct SummaryAccumulator {
    scenario_trials: u64,
    paired_active_trials: u64,
    epoch_traces: u64,
    assertions_total: u64,
    assertions_passed: u64,
    assertions_failed: u64,
    integrity_failures: u64,
    conformance_failures: u64,
    dos_trials: u64,
    exact_length_failures: u64,
    transcript_failures: u64,
    wrapper_progression_failures: u64,
    lower_fail_stop_failures: u64,
    scenario_results: BTreeMap<String, ScenarioResult>,
}

impl SummaryAccumulator {
    fn record_assertion(&mut self, assertion: &AssertionRecord) {
        self.assertions_total += 1;
        if assertion.passed {
            self.assertions_passed += 1;
        } else {
            self.assertions_failed += 1;
            match assertion.classification {
                TrialClassification::IntegrityFailure => self.integrity_failures += 1,
                TrialClassification::ConformanceFailure => self.conformance_failures += 1,
                TrialClassification::Pass | TrialClassification::PermittedDenialOfService => {}
            }
            if assertion.name.contains("exact_schedule") {
                self.exact_length_failures += 1;
            }
            if assertion.name.contains("transcript") {
                self.transcript_failures += 1;
            }
            if assertion.name.contains("wrapper_progression") {
                self.wrapper_progression_failures += 1;
            }
            if assertion.name.contains("lower_fail_stop") {
                self.lower_fail_stop_failures += 1;
            }
        }
    }

    fn record_trial(
        &mut self,
        descriptor: &ScenarioDescriptor,
        classification: TrialClassification,
    ) {
        self.scenario_trials += 1;
        let entry = self
            .scenario_results
            .entry(descriptor.id.clone())
            .or_insert_with(|| ScenarioResult {
                scenario_id: descriptor.id.clone(),
                category: descriptor.category,
                trials: 0,
                passed_trials: 0,
                denial_of_service_trials: 0,
                integrity_failures: 0,
                conformance_failures: 0,
            });
        entry.trials += 1;
        match classification {
            TrialClassification::Pass => entry.passed_trials += 1,
            TrialClassification::PermittedDenialOfService => {
                entry.denial_of_service_trials += 1;
                self.dos_trials += 1;
            }
            TrialClassification::IntegrityFailure => entry.integrity_failures += 1,
            TrialClassification::ConformanceFailure => entry.conformance_failures += 1,
        }
    }
}

/// Execute the authoritative logical-epoch suite and write its complete
/// artifact set.
pub fn run_conformance(
    options: &ConformanceOptions,
) -> Result<ConformanceSummary, EvaluationError> {
    options.validate()?;
    run_internal(options, None).map(|result| result.conformance)
}

/// Execute conformance, passive sanity checks, and the local in-memory
/// performance baselines.
pub fn run_evaluation(options: &EvaluationOptions) -> Result<EvaluationSummary, EvaluationError> {
    options.validate()?;
    let performance = options.include_in_memory_performance.then_some((
        options.performance_repetitions,
        options.performance_operations_per_repetition,
    ));
    run_internal(&options.conformance, performance)
}

fn run_internal(
    options: &ConformanceOptions,
    performance_options: Option<(u32, u32)>,
) -> Result<EvaluationSummary, EvaluationError> {
    let evaluation_started = Instant::now();
    let cases = scenario_matrix(options);
    let descriptors: Vec<_> = cases
        .iter()
        .map(|case| case.descriptor(options.active_repetitions))
        .collect();
    let run_id = reproducible_run_id(options, &descriptors)?;
    let planning_budget = planning_budget(&cases, &descriptors, options)?;
    let started_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();

    let mut writer =
        ArtifactWriter::new(&options.output_dir, options.retain_complete_epoch_traces)?;
    let mut accumulator = SummaryAccumulator::default();

    let mut manifest = EvaluationManifest {
        evaluation_schema_version: EVALUATION_SCHEMA_VERSION,
        trace_schema_version: TRACE_SCHEMA_VERSION,
        run_id: run_id.clone(),
        started_unix_ms,
        harness: HarnessKind::DeterministicConformance,
        options: serde_json::to_value(options)?,
        scenario_order: descriptors.clone(),
        environment: environment_manifest(),
        // The directory is untracked inside a broader user repository.  A
        // repository HEAD would misidentify this source tree.
        code_revision: None,
        coordinator_control_traffic_excluded: true,
        traffic_accounting_rule:
            "Only pre-MiTM BD-FEP API output bytes in EpochTrace direction records are protocol traffic; coordinator controls, instrumentation, logs, and artifact I/O are excluded."
                .to_owned(),
        active_pairing_rule:
            "Each active repetition uses the same SessionConfig, workload, deterministic key/dummy seed, and public schedule in a control and mutation run. Repetition index rotates target A-to-B, B-to-A, both."
                .to_owned(),
        planning_budget: planning_budget.clone(),
        artifact_sha256: BTreeMap::new(),
    };
    if let Value::Object(environment) = &mut manifest.environment {
        environment.insert(
            "bd_fep_source_tree_sha256".to_owned(),
            executable_source_tree_sha256(Path::new(env!("CARGO_MANIFEST_DIR")))?
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        environment.insert(
            "bd_fep_source_tree_sha256_scope".to_owned(),
            Value::String(EXECUTABLE_SOURCE_HASH_SCOPE.to_owned()),
        );
        environment.insert(
            "git_revision_note".to_owned(),
            Value::String(
                "BD_FEP is untracked in a broader repository; repository HEAD is intentionally not used."
                    .to_owned(),
            ),
        );
    }
    write_pretty_json(options.output_dir.join("manifest.json"), &manifest)?;

    let mut length_plot_rows = Vec::new();

    for (case_index, case) in cases.iter().enumerate() {
        let descriptor = &descriptors[case_index];
        if descriptor.paired {
            for repetition in 0..options.active_repetitions {
                let seed = labeled_u64(
                    options.session.deterministic_seed,
                    &format!("{}:{repetition}", descriptor.id),
                );
                let resolved_target = target_for_repetition(repetition);
                let resolved_profile = mutation_for_repetition(case, repetition);
                let control_built = build_scenario(
                    case,
                    options,
                    seed,
                    repetition,
                    PairRole::Control,
                    resolved_target,
                    resolved_profile,
                )?;
                let mutation_built = build_scenario(
                    case,
                    options,
                    seed,
                    repetition,
                    PairRole::Mutation,
                    resolved_target,
                    resolved_profile,
                )?;

                writer.write_mutation(&MutationPlanArtifact {
                    scenario_id: descriptor.id.clone(),
                    trial_index: repetition,
                    pair_role: PairRole::Control,
                    trial_seed: seed,
                    mitm: control_built.mitm.clone(),
                })?;
                writer.write_mutation(&MutationPlanArtifact {
                    scenario_id: descriptor.id.clone(),
                    trial_index: repetition,
                    pair_role: PairRole::Mutation,
                    trial_seed: seed,
                    mitm: mutation_built.mitm.clone(),
                })?;

                let control = execute_trial(
                    descriptor,
                    repetition,
                    PairRole::Control,
                    seed,
                    &control_built,
                    options,
                    &mut writer,
                )?;
                let mut mutation = execute_trial(
                    descriptor,
                    repetition,
                    PairRole::Mutation,
                    seed,
                    &mutation_built,
                    options,
                    &mut writer,
                )?;
                let pair_assertions = compare_active_pair(
                    descriptor,
                    repetition,
                    seed,
                    resolved_target,
                    &control,
                    &mutation,
                );
                let pair_has_integrity_failure = pair_assertions.iter().any(|item| {
                    !item.passed && item.classification == TrialClassification::IntegrityFailure
                });
                let pair_has_conformance_failure = control
                    .assertions
                    .iter()
                    .chain(&mutation.assertions)
                    .chain(&pair_assertions)
                    .any(|item| {
                        !item.passed
                            && item.classification == TrialClassification::ConformanceFailure
                    });
                for assertion in pair_assertions {
                    writer.write_assertion(&assertion)?;
                    accumulator.record_assertion(&assertion);
                    mutation.assertions.push(assertion);
                }
                for assertion in control.assertions.iter().chain(mutation.assertions.iter()) {
                    // Pair assertions have already been counted above.
                    if assertion.name.starts_with("paired_") {
                        continue;
                    }
                    accumulator.record_assertion(assertion);
                }

                let availability_loss = mutation.delivered_a_to_b != mutation.submitted_a_to_b
                    || mutation.delivered_b_to_a != mutation.submitted_b_to_a
                    || mutation.final_a.lower_receive_failed
                    || mutation.final_b.lower_receive_failed
                    || mutation.final_a.wrapper_receive_buffer_bytes > 0
                    || mutation.final_b.wrapper_receive_buffer_bytes > 0;
                let classification = if pair_has_integrity_failure {
                    TrialClassification::IntegrityFailure
                } else if pair_has_conformance_failure {
                    TrialClassification::ConformanceFailure
                } else if availability_loss {
                    TrialClassification::PermittedDenialOfService
                } else {
                    TrialClassification::Pass
                };
                mutation.classification = classification;
                write_transcript_artifact(
                    &mut writer,
                    descriptor,
                    repetition,
                    PairRole::Control,
                    seed,
                    &control,
                )?;
                write_transcript_artifact(
                    &mut writer,
                    descriptor,
                    repetition,
                    PairRole::Mutation,
                    seed,
                    &mutation,
                )?;
                accumulator.paired_active_trials += 1;
                accumulator.record_trial(descriptor, classification);
            }
        } else {
            let seed = labeled_u64(
                options.session.deterministic_seed,
                &format!("{}:0", descriptor.id),
            );
            let built = build_scenario(
                case,
                options,
                seed,
                0,
                PairRole::Unpaired,
                MutationTarget::AToB,
                MutationProfile::SingleBitFlip,
            )?;
            let execution = execute_trial(
                descriptor,
                0,
                PairRole::Unpaired,
                seed,
                &built,
                options,
                &mut writer,
            )?;
            for assertion in &execution.assertions {
                accumulator.record_assertion(assertion);
            }
            if descriptor.category == ScenarioCategory::ExactLength {
                for trace in &execution.traces {
                    length_plot_rows.push((
                        trace.epoch,
                        trace.a_to_b.scheduled_bd_fep_api_bytes.unwrap_or(0),
                        trace.a_to_b.bd_fep_api_output_bytes(),
                        Direction::AToB,
                    ));
                    length_plot_rows.push((
                        trace.epoch,
                        trace.b_to_a.scheduled_bd_fep_api_bytes.unwrap_or(0),
                        trace.b_to_a.bd_fep_api_output_bytes(),
                        Direction::BToA,
                    ));
                }
            }
            write_transcript_artifact(
                &mut writer,
                descriptor,
                0,
                PairRole::Unpaired,
                seed,
                &execution,
            )?;
            accumulator.record_trial(descriptor, execution.classification);
        }
    }

    run_semantic_probes(options, &mut writer, &mut accumulator)?;

    let passive = if options.include_passive_sanity {
        Some(run_passive_suite(options, &mut writer)?)
    } else {
        None
    };

    let performance = if let Some((repetitions, records)) = performance_options {
        run_performance_suite(options, repetitions, records, &mut writer)?
    } else {
        Vec::new()
    };

    writer.flush()?;
    plot_exact_lengths(
        &options.output_dir.join("plots/exact_lengths.svg"),
        &length_plot_rows,
    )?;
    if let Some(passive) = &passive {
        plot_byte_frequencies(
            &options
                .output_dir
                .join("plots/passive_byte_frequencies.svg"),
            passive,
        )?;
    }
    if !performance.is_empty() {
        plot_performance(
            &options.output_dir.join("plots/performance.svg"),
            &performance,
        )?;
    }

    accumulator.epoch_traces = count_jsonl_lines(&options.output_dir.join("trace_digests.jsonl"))?;

    let mut summary = ConformanceSummary {
        run_id,
        artifact_dir: options.output_dir.clone(),
        scenarios_planned: descriptors.len() + 7,
        scenario_trials: accumulator.scenario_trials,
        paired_active_trials: accumulator.paired_active_trials,
        epoch_traces: accumulator.epoch_traces,
        assertions_total: accumulator.assertions_total,
        assertions_passed: accumulator.assertions_passed,
        assertions_failed: accumulator.assertions_failed,
        integrity_failures: accumulator.integrity_failures,
        conformance_failures: accumulator.conformance_failures,
        permitted_denial_of_service_trials: accumulator.dos_trials,
        exact_length_failures: accumulator.exact_length_failures,
        transcript_failures: accumulator.transcript_failures,
        wrapper_progression_failures: accumulator.wrapper_progression_failures,
        lower_fail_stop_failures: accumulator.lower_fail_stop_failures,
        scenario_results: accumulator.scenario_results.into_values().collect(),
        passive,
        all_protocol_assertions_passed: accumulator.integrity_failures == 0
            && accumulator.conformance_failures == 0
            && accumulator.assertions_failed == 0,
        elapsed_ms: evaluation_started.elapsed().as_millis(),
        artifact_bytes: 0,
        planning_budget,
        artifact_sha256: BTreeMap::new(),
    };
    write_pretty_json(options.output_dir.join("summary.json"), &summary)?;
    let hashes = artifact_hashes(&options.output_dir)?;
    summary.artifact_sha256 = hashes.clone();
    summary.artifact_bytes = artifact_total_bytes(&options.output_dir)?;
    summary.elapsed_ms = evaluation_started.elapsed().as_millis();
    write_pretty_json(options.output_dir.join("summary.json"), &summary)?;
    manifest.artifact_sha256 = hashes;
    write_pretty_json(options.output_dir.join("manifest.json"), &manifest)?;

    Ok(EvaluationSummary {
        conformance: summary,
        performance,
        caveats: vec![
            "Passive statistics and classifiers are implementation sanity checks, not proofs of computational indistinguishability.".to_owned(),
            "In-memory timing is an implementation diagnostic. TCP, packet-capture, and independently timed results are emitted by their dedicated harnesses and must be reported separately.".to_owned(),
            "Length-changing active faults may cause permanent non-delivery or an incomplete-record stall; those outcomes are denial of service unless they forge DATA, FIN, or close.".to_owned(),
        ],
    })
}

fn scenario_matrix(options: &ConformanceOptions) -> Vec<ScenarioCase> {
    let params = &options.session.protocol;
    let boundary_center = message_len_near_record_boundary(params);
    let message_lengths = match options.scale {
        EvaluationScale::Quick => vec![
            0,
            1,
            params.l_max + 1,
            boundary_center,
            params.b_rec * 2 + 137,
        ],
        EvaluationScale::Full => vec![
            0,
            1,
            params.l_max.saturating_sub(1),
            params.l_max,
            params.l_max + 1,
            boundary_center.saturating_sub(1),
            boundary_center,
            boundary_center + 1,
            params.b_rec * 4 + 123,
        ],
    };
    let deliveries = match options.scale {
        EvaluationScale::Quick => vec![
            DeliveryProfile::Direct,
            DeliveryProfile::OneByteFragments,
            DeliveryProfile::CoalescedAfterHold,
        ],
        EvaluationScale::Full => vec![
            DeliveryProfile::Direct,
            DeliveryProfile::OneByteFragments,
            DeliveryProfile::DeterministicRandomFragments,
            DeliveryProfile::BoundaryFragments,
            DeliveryProfile::DelayedOneEpoch,
            DeliveryProfile::CoalescedAfterHold,
        ],
    };
    let mut cases = Vec::new();
    for message_len in message_lengths {
        for delivery in &deliveries {
            cases.push(ScenarioCase::Correctness {
                message_len,
                delivery: *delivery,
            });
        }
    }

    let min_object = params.min_protected_object();
    let min_lower = min_object + params.c_enc;
    let lower_boundary = params.b_rec + params.c_enc;
    let full_lengths: BTreeSet<usize> = [
        1,
        min_object.saturating_sub(1).max(1),
        min_object,
        min_object + 1,
        params.c_enc.saturating_sub(1).max(1),
        params.c_enc,
        params.c_enc + 1,
        min_lower.saturating_sub(1).max(1),
        min_lower,
        min_lower + 1,
        1279,
        1280,
        1281,
        1499,
        1500,
        1501,
        lower_boundary.saturating_sub(1),
        lower_boundary,
        lower_boundary + 1,
        params.b_rec * 2,
    ]
    .into_iter()
    .filter(|value| *value > 0)
    .collect();
    let quick_lengths: BTreeSet<usize> =
        [1, min_object, params.c_enc, min_lower, 1500, lower_boundary]
            .into_iter()
            .collect();
    let sweep = if options.scale == EvaluationScale::Full {
        full_lengths
    } else {
        quick_lengths
    };
    for gamma in sweep {
        for data_bearing in [false, true] {
            cases.push(ScenarioCase::ExactLength {
                gamma_a: gamma,
                gamma_b: gamma,
                data_bearing,
            });
        }
    }
    cases.extend([
        ScenarioCase::ExactLength {
            gamma_a: 1200,
            gamma_b: 1000,
            data_bearing: false,
        },
        ScenarioCase::ExactLength {
            gamma_a: 1501,
            gamma_b: 1279,
            data_bearing: true,
        },
        ScenarioCase::VaryingLength,
    ]);

    cases.extend(
        [
            WorkloadProfile::Idle,
            WorkloadProfile::AOnly,
            WorkloadProfile::BOnly,
            WorkloadProfile::SymmetricFullDuplex,
            WorkloadProfile::AsymmetricFullDuplex,
            WorkloadProfile::AlternatingRequestResponse,
            WorkloadProfile::IndependentBursts,
            WorkloadProfile::BelowCapacity,
            WorkloadProfile::AboveCapacity,
        ]
        .into_iter()
        .map(ScenarioCase::Workload),
    );

    // Each active scenario has 30 paired repetitions by default.  The
    // repetition index rotates A->B, B->A, and simultaneous targets, avoiding
    // a redundant target cross-product while retaining all three target
    // conditions for every mutation family.
    cases.extend(
        [
            MutationProfile::SingleBitFlip,
            MutationProfile::MultiBitFlip,
            MutationProfile::ByteInsertion,
            MutationProfile::ByteDeletion,
            MutationProfile::Truncation,
            MutationProfile::Duplication,
            MutationProfile::Replay,
            MutationProfile::InjectBefore,
            MutationProfile::InjectWithin,
            MutationProfile::InjectAfter,
            MutationProfile::Reflection,
        ]
        .into_iter()
        .map(|profile| ScenarioCase::Active {
            profile,
            target: MutationTarget::Matrix,
            close_aware: false,
        }),
    );
    // One close-aware matrix rotates tamper, truncate, injection, replay, and
    // duplication, as well as all three directional targets.
    cases.push(ScenarioCase::Active {
        profile: MutationProfile::SingleBitFlip,
        target: MutationTarget::Matrix,
        close_aware: true,
    });

    cases.extend(
        [
            CloseProfile::NoClose,
            CloseProfile::AHalfClose,
            CloseProfile::BHalfClose,
            CloseProfile::Simultaneous,
            CloseProfile::StaggeredAThenB,
            CloseProfile::StaggeredBThenA,
            CloseProfile::HeavyBacklog,
            CloseProfile::DenseBuckets,
            CloseProfile::SparseBuckets,
            CloseProfile::NoFutureBucket,
            CloseProfile::FinBoundaryBefore,
            CloseProfile::FinBoundaryAt,
            CloseProfile::FinBoundaryAfter,
            CloseProfile::CutoffBefore,
            CloseProfile::CutoffAt,
            CloseProfile::CutoffAfter,
            CloseProfile::DuplicateClose,
            CloseProfile::PostFinWrite,
        ]
        .into_iter()
        .map(ScenarioCase::Close),
    );

    cases.sort_by_key(|case| {
        let id = case.descriptor(options.active_repetitions).id;
        labeled_u64(options.session.deterministic_seed, &format!("order:{id}"))
    });
    cases
}

fn planning_budget(
    cases: &[ScenarioCase],
    descriptors: &[ScenarioDescriptor],
    options: &ConformanceOptions,
) -> Result<PlanningBudget, EvaluationError> {
    let mut max_epoch_traces = 0_u64;
    let mut endpoint_sessions = 0_u64;
    let mut paired_repetitions = 0_u64;
    for (case, descriptor) in cases.iter().zip(descriptors) {
        let built = build_scenario(
            case,
            options,
            options.session.deterministic_seed,
            0,
            PairRole::Control,
            MutationTarget::AToB,
            MutationProfile::SingleBitFlip,
        )?;
        let per_execution = built.inputs.len() as u64
            + if built.drain_until_transcript && !built.overload {
                options.max_drain_epochs
            } else {
                0
            };
        if descriptor.paired {
            let repetitions = descriptor.repetitions as u64;
            paired_repetitions += repetitions;
            endpoint_sessions += repetitions * 2;
            max_epoch_traces += per_execution * repetitions * 2;
        } else {
            endpoint_sessions += 1;
            max_epoch_traces += per_execution;
        }
    }
    // Passive DATA and DUMMY sessions use independent keys. Semantic probes
    // are endpoint executions but do not produce EpochTrace records.
    endpoint_sessions += if options.include_passive_sanity {
        options.passive_sessions as u64 * 2
    } else {
        0
    };
    endpoint_sessions += 7;
    let passive_bytes = if options.include_passive_sanity {
        let per_epoch = options
            .session
            .schedule
            .gamma(EndpointId::A, 1)
            .unwrap_or(0)
            .saturating_add(
                options
                    .session
                    .schedule
                    .gamma(EndpointId::B, 1)
                    .unwrap_or(0),
            ) as u64;
        // passive_bytes.jsonl hex-encodes complete samples.
        per_epoch
            .saturating_mul(options.passive_epochs_per_session)
            .saturating_mul(options.passive_sessions as u64)
            .saturating_mul(2)
            .saturating_mul(2)
    } else {
        0
    };
    let trace_bytes_each = if options.retain_complete_epoch_traces {
        110_000_u64
    } else {
        600
    };
    let estimated_artifact_bytes = max_epoch_traces
        .saturating_mul(trace_bytes_each)
        .saturating_add(passive_bytes)
        .saturating_add(16 * 1024 * 1024);
    Ok(PlanningBudget {
        protocol_scenarios: cases.len(),
        semantic_probe_scenarios: 7,
        paired_active_repetitions: paired_repetitions,
        endpoint_session_executions: endpoint_sessions,
        conservative_max_epoch_traces: max_epoch_traces,
        estimated_artifact_bytes,
        estimated_runtime_seconds_low: (max_epoch_traces / 200).max(1),
        estimated_runtime_seconds_high: (max_epoch_traces / 20).max(10),
        basis:
            "Conservative drain bound; 110 kB per complete JSON epoch trace (or 600 B per digest-only developer trace), complete hex passive samples, 16 MiB tabular/plot allowance, and 5-50 ms per logical epoch. Performance/TCP/timed harness budgets are separate."
                .to_owned(),
    })
}

fn message_len_near_record_boundary(params: &ProtocolParams) -> usize {
    // Find the first application length whose fixed-prefix wrapper stream ends
    // exactly at or immediately around B_rec.  This accounts for every
    // per-object length, tag, and AEAD byte, unlike using application length
    // alone.
    let mut best = 1;
    let mut best_distance = usize::MAX;
    for length in 1..=params.b_rec.saturating_mul(2) {
        let chunks = length.div_ceil(params.l_max);
        let protected = length
            .saturating_add(chunks.saturating_mul(params.l_in + params.l_tag + params.c_aead));
        let distance = protected.abs_diff(params.b_rec);
        if distance < best_distance {
            best = length;
            best_distance = distance;
        }
        if distance == 0 {
            break;
        }
    }
    best
}

fn target_for_repetition(repetition: u32) -> MutationTarget {
    match repetition % 3 {
        0 => MutationTarget::AToB,
        1 => MutationTarget::BToA,
        _ => MutationTarget::Both,
    }
}

fn mutation_for_repetition(case: &ScenarioCase, repetition: u32) -> MutationProfile {
    match case {
        ScenarioCase::Active {
            close_aware: true, ..
        } => {
            const CLOSE_MUTATIONS: [MutationProfile; 5] = [
                MutationProfile::SingleBitFlip,
                MutationProfile::Truncation,
                MutationProfile::InjectWithin,
                MutationProfile::Replay,
                MutationProfile::Duplication,
            ];
            CLOSE_MUTATIONS[(repetition as usize) % CLOSE_MUTATIONS.len()]
        }
        ScenarioCase::Active { profile, .. } => *profile,
        _ => MutationProfile::SingleBitFlip,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_scenario(
    case: &ScenarioCase,
    options: &ConformanceOptions,
    seed: u64,
    repetition: u32,
    pair_role: PairRole,
    resolved_target: MutationTarget,
    resolved_profile: MutationProfile,
) -> Result<BuiltScenario, EvaluationError> {
    let mut config = options.session.clone();
    config.deterministic_seed = seed;
    config.max_epochs = config.max_epochs.max(options.max_drain_epochs + 32);
    let mut mitm = BidirectionalMitmConfig {
        seed: labeled_u64(seed, "mitm"),
        ..BidirectionalMitmConfig::default()
    };
    let mut inputs = Vec::new();
    let min_epochs;
    let mut drain_until_transcript = true;
    let mut overload = false;

    match case {
        ScenarioCase::Correctness {
            message_len,
            delivery,
        } => {
            let a = deterministic_payload(seed, "correctness/a", *message_len);
            let b = deterministic_payload(seed, "correctness/b", *message_len);
            inputs.push(EpochInput::new(
                ApplicationInput::Data(a),
                ApplicationInput::Data(b),
            ));
            inputs.push(EpochInput::idle());
            configure_delivery(&mut mitm, *delivery, &config, seed);
            min_epochs = if matches!(
                delivery,
                DeliveryProfile::DelayedOneEpoch | DeliveryProfile::CoalescedAfterHold
            ) {
                3
            } else {
                2
            };
        }
        ScenarioCase::ExactLength {
            gamma_a,
            gamma_b,
            data_bearing,
        } => {
            config.schedule.gamma_a = ByteSchedule::Constant { bytes: *gamma_a };
            config.schedule.gamma_b = ByteSchedule::Constant { bytes: *gamma_b };
            for epoch in 0..3 {
                if *data_bearing {
                    inputs.push(EpochInput::new(
                        ApplicationInput::Data(deterministic_payload(
                            seed,
                            &format!("length/a/{epoch}"),
                            73,
                        )),
                        ApplicationInput::Data(deterministic_payload(
                            seed,
                            &format!("length/b/{epoch}"),
                            61,
                        )),
                    ));
                } else {
                    inputs.push(EpochInput::idle());
                }
            }
            // At tiny schedules, completing an application transcript can
            // require thousands of epochs.  This sweep tests exact shaping;
            // correctness is covered separately under feasible schedules.
            drain_until_transcript = false;
            min_epochs = 3;
        }
        ScenarioCase::VaryingLength => {
            config.schedule.gamma_a = ByteSchedule::Sequence {
                bytes: vec![1, 57, 1279, 1500, 4132, 1200],
                repeat: true,
            };
            config.schedule.gamma_b = ByteSchedule::Sequence {
                bytes: vec![1501, 1000, 58, 4096, 1280, 21],
                repeat: true,
            };
            for epoch in 0..8 {
                inputs.push(EpochInput::new(
                    if epoch % 2 == 0 {
                        ApplicationInput::Data(deterministic_payload(
                            seed,
                            &format!("varying/a/{epoch}"),
                            97,
                        ))
                    } else {
                        ApplicationInput::NoData
                    },
                    if epoch % 3 == 0 {
                        ApplicationInput::Data(deterministic_payload(
                            seed,
                            &format!("varying/b/{epoch}"),
                            83,
                        ))
                    } else {
                        ApplicationInput::NoData
                    },
                ));
            }
            drain_until_transcript = false;
            min_epochs = 8;
        }
        ScenarioCase::Workload(profile) => {
            inputs = workload_inputs(*profile, seed);
            overload = *profile == WorkloadProfile::AboveCapacity;
            drain_until_transcript = !overload;
            min_epochs = inputs.len() as u64;
        }
        ScenarioCase::Active { close_aware, .. } => {
            if *close_aware {
                inputs.push(EpochInput::new(
                    ApplicationInput::Data(deterministic_payload(seed, "active-close/a", 600)),
                    ApplicationInput::Data(deterministic_payload(seed, "active-close/b", 500)),
                ));
                inputs.push(EpochInput::new(
                    ApplicationInput::CloseRequest,
                    ApplicationInput::CloseRequest,
                ));
                inputs.extend((0..8).map(|_| EpochInput::idle()));
                min_epochs = 8;
            } else {
                for epoch in 0..3 {
                    inputs.push(EpochInput::new(
                        ApplicationInput::Data(deterministic_payload(
                            seed,
                            &format!("active/a/{epoch}"),
                            600,
                        )),
                        ApplicationInput::Data(deterministic_payload(
                            seed,
                            &format!("active/b/{epoch}"),
                            500,
                        )),
                    ));
                }
                inputs.extend((0..3).map(|_| EpochInput::idle()));
                min_epochs = 5;
            }
            if pair_role == PairRole::Mutation {
                let mutation_epoch = if *close_aware {
                    if resolved_profile == MutationProfile::Replay {
                        [2_u64, 3][((repetition / 3) as usize) % 2]
                    } else {
                        [1_u64, 2, 3][((repetition / 3) as usize) % 3]
                    }
                } else if resolved_profile == MutationProfile::Replay {
                    [2_u64, 3, 5][((repetition / 3) as usize) % 3]
                } else {
                    [1_u64, 2, 3, 5][((repetition / 3) as usize) % 4]
                };
                configure_mutation(
                    &mut mitm,
                    resolved_profile,
                    resolved_target,
                    &config,
                    repetition,
                    mutation_epoch,
                )?;
            }
            // Mutated streams may permanently fail or stall; both control and
            // mutation run the same bounded number of epochs.
            drain_until_transcript = false;
        }
        ScenarioCase::Close(profile) => {
            let close = close_scenario(*profile, &mut config, seed);
            inputs = close.inputs;
            min_epochs = close.min_epochs;
            drain_until_transcript = false;
        }
    }

    config
        .validate()
        .map_err(|error| EvaluationError::InvalidOptions(error.to_string()))?;
    mitm.validate()
        .map_err(|error| EvaluationError::InvalidOptions(error.to_string()))?;
    Ok(BuiltScenario {
        config,
        mitm,
        inputs,
        min_epochs,
        drain_until_transcript,
        overload,
    })
}

fn configure_delivery(
    mitm: &mut BidirectionalMitmConfig,
    profile: DeliveryProfile,
    config: &SessionConfig,
    seed: u64,
) {
    let a_gamma = config.schedule.gamma(EndpointId::A, 1).unwrap_or(1200);
    let b_gamma = config.schedule.gamma(EndpointId::B, 1).unwrap_or(1000);
    let plans = match profile {
        DeliveryProfile::Direct => (DeliveryPlan::immediate(), DeliveryPlan::immediate(), None),
        DeliveryProfile::OneByteFragments => (
            DeliveryPlan {
                selection: crate::mitm::DeliverySelection::All,
                fragment_sizes: vec![1; a_gamma],
            },
            DeliveryPlan {
                selection: crate::mitm::DeliverySelection::All,
                fragment_sizes: vec![1; b_gamma],
            },
            None,
        ),
        DeliveryProfile::DeterministicRandomFragments => (
            DeliveryPlan {
                selection: crate::mitm::DeliverySelection::All,
                fragment_sizes: deterministic_fragment_sizes(seed, "fragments/a", a_gamma),
            },
            DeliveryPlan {
                selection: crate::mitm::DeliverySelection::All,
                fragment_sizes: deterministic_fragment_sizes(seed, "fragments/b", b_gamma),
            },
            None,
        ),
        DeliveryProfile::BoundaryFragments => (
            DeliveryPlan {
                selection: crate::mitm::DeliverySelection::All,
                fragment_sizes: boundary_fragment_sizes(&config.protocol, a_gamma),
            },
            DeliveryPlan {
                selection: crate::mitm::DeliverySelection::All,
                fragment_sizes: boundary_fragment_sizes(&config.protocol, b_gamma),
            },
            None,
        ),
        DeliveryProfile::DelayedOneEpoch => (
            DeliveryPlan::immediate(),
            DeliveryPlan::immediate(),
            Some((
                DeliveryPlan::at_most(
                    a_gamma / 2,
                    deterministic_fragment_sizes(seed, "delay/a", a_gamma / 2),
                ),
                DeliveryPlan::at_most(
                    b_gamma / 2,
                    deterministic_fragment_sizes(seed, "delay/b", b_gamma / 2),
                ),
            )),
        ),
        DeliveryProfile::CoalescedAfterHold => (
            DeliveryPlan::immediate(),
            DeliveryPlan::immediate(),
            Some((DeliveryPlan::hold(), DeliveryPlan::hold())),
        ),
    };
    mitm.a_to_b.default.delivery = plans.0;
    mitm.b_to_a.default.delivery = plans.1;
    if let Some((a_first, b_first)) = plans.2 {
        mitm.a_to_b.epochs.insert(
            1,
            EpochMitmPlan {
                mutations: Vec::new(),
                delivery: a_first,
            },
        );
        mitm.b_to_a.epochs.insert(
            1,
            EpochMitmPlan {
                mutations: Vec::new(),
                delivery: b_first,
            },
        );
    }
}

fn deterministic_fragment_sizes(seed: u64, label: &str, total: usize) -> Vec<usize> {
    let mut sizes = Vec::new();
    let mut covered = 0;
    let mut index = 0_u64;
    while covered < total && sizes.len() < 128 {
        let candidate = (labeled_u64(seed ^ index, label) as usize % 64) + 1;
        let size = candidate.min(total - covered);
        sizes.push(size);
        covered += size;
        index += 1;
    }
    sizes
}

fn boundary_fragment_sizes(params: &ProtocolParams, total: usize) -> Vec<usize> {
    let lower_header = params.lower_length_ciphertext_bytes();
    let lower_min = params.min_protected_object() + params.c_enc;
    let lower_full = params.b_rec + params.c_enc;
    let positions: BTreeSet<usize> = [
        1,
        lower_header.saturating_sub(1),
        lower_header,
        lower_header + 1,
        lower_min.saturating_sub(1),
        lower_min,
        lower_min + 1,
        lower_full.saturating_sub(1),
        lower_full,
        lower_full + 1,
        total.saturating_sub(1),
    ]
    .into_iter()
    .filter(|position| *position > 0 && *position < total)
    .collect();
    let mut previous = 0;
    let mut sizes = Vec::new();
    for position in positions {
        sizes.push(position - previous);
        previous = position;
    }
    if previous < total {
        sizes.push(total - previous);
    }
    sizes
}

fn workload_inputs(profile: WorkloadProfile, seed: u64) -> Vec<EpochInput> {
    let mut result = Vec::new();
    for epoch in 0..8 {
        let (a_len, b_len) = match profile {
            WorkloadProfile::Idle => (None, None),
            WorkloadProfile::AOnly => (Some(256), None),
            WorkloadProfile::BOnly => (None, Some(256)),
            WorkloadProfile::SymmetricFullDuplex => (Some(400), Some(400)),
            WorkloadProfile::AsymmetricFullDuplex => (Some(600), Some(200)),
            WorkloadProfile::AlternatingRequestResponse => {
                if epoch % 2 == 0 {
                    (Some(600), None)
                } else {
                    (None, Some(500))
                }
            }
            WorkloadProfile::IndependentBursts => (
                [0, 1, 5].contains(&epoch).then_some(900),
                [2, 3, 7].contains(&epoch).then_some(700),
            ),
            WorkloadProfile::BelowCapacity => (Some(128), Some(96)),
            WorkloadProfile::AboveCapacity => (Some(4096), Some(4096)),
        };
        result.push(EpochInput::new(
            a_len.map_or(ApplicationInput::NoData, |length| {
                ApplicationInput::Data(deterministic_payload(
                    seed,
                    &format!("workload/{}/a/{epoch}", enum_name(&profile)),
                    length,
                ))
            }),
            b_len.map_or(ApplicationInput::NoData, |length| {
                ApplicationInput::Data(deterministic_payload(
                    seed,
                    &format!("workload/{}/b/{epoch}", enum_name(&profile)),
                    length,
                ))
            }),
        ));
    }
    result
}

fn configure_mutation(
    mitm: &mut BidirectionalMitmConfig,
    profile: MutationProfile,
    target: MutationTarget,
    config: &SessionConfig,
    repetition: u32,
    epoch: u64,
) -> Result<(), EvaluationError> {
    if target == MutationTarget::Matrix {
        return Err(EvaluationError::Invariant(
            "mutation target matrix was not resolved".to_owned(),
        ));
    }
    let a_len = config.schedule.gamma(EndpointId::A, epoch).unwrap_or(1200);
    let b_len = config.schedule.gamma(EndpointId::B, epoch).unwrap_or(1000);
    let within_target_repetition = repetition / 3;
    if matches!(target, MutationTarget::AToB | MutationTarget::Both) {
        mitm.a_to_b.epochs.insert(
            epoch,
            EpochMitmPlan {
                mutations: vec![mutation_for_stream(
                    profile,
                    Direction::AToB,
                    a_len,
                    within_target_repetition,
                    epoch,
                )],
                delivery: DeliveryPlan::immediate(),
            },
        );
    }
    if matches!(target, MutationTarget::BToA | MutationTarget::Both) {
        mitm.b_to_a.epochs.insert(
            epoch,
            EpochMitmPlan {
                mutations: vec![mutation_for_stream(
                    profile,
                    Direction::BToA,
                    b_len,
                    within_target_repetition,
                    epoch,
                )],
                delivery: DeliveryPlan::immediate(),
            },
        );
    }
    Ok(())
}

fn mutation_for_stream(
    profile: MutationProfile,
    direction: Direction,
    stream_len: usize,
    repetition: u32,
    epoch: u64,
) -> Mutation {
    let middle = stream_len / 2;
    match profile {
        MutationProfile::SingleBitFlip => Mutation::FlipBits {
            bit_offsets: vec![(repetition as usize % stream_len.max(1)) * 8],
        },
        MutationProfile::MultiBitFlip => {
            let byte = if repetition % 3 == 0 {
                0
            } else if repetition % 3 == 1 {
                17.min(stream_len.saturating_sub(1))
            } else {
                middle
            };
            Mutation::FlipBits {
                bit_offsets: vec![byte * 8, byte * 8 + 3, byte * 8 + 7],
            }
        }
        MutationProfile::ByteInsertion => Mutation::InsertRandom {
            offset: match repetition % 3 {
                0 => 0,
                1 => middle,
                _ => stream_len,
            },
            length: 1 + (repetition as usize % 4),
        },
        MutationProfile::ByteDeletion => Mutation::Delete {
            offset: match repetition % 3 {
                0 => 0,
                1 => 18.min(stream_len.saturating_sub(1)),
                _ => middle,
            },
            length: 1,
        },
        MutationProfile::Truncation => Mutation::Truncate {
            new_len: match repetition % 3 {
                0 => 0,
                1 => middle,
                _ => stream_len.saturating_sub(1),
            },
        },
        MutationProfile::Duplication => Mutation::Duplicate {
            source_offset: 0,
            length: 16.min(stream_len),
            destination_offset: middle,
        },
        MutationProfile::Replay => Mutation::Replay {
            source_direction: direction,
            source_epoch: epoch - 1,
            stage: ReplayStage::ApiOutput,
            source_offset: 0,
            length: 32.min(stream_len),
            destination_offset: middle,
        },
        MutationProfile::InjectBefore => Mutation::InsertRandom {
            offset: 0,
            length: 1 + (repetition as usize % 8),
        },
        MutationProfile::InjectWithin => Mutation::InsertRandom {
            offset: middle,
            length: 1 + (repetition as usize % 8),
        },
        MutationProfile::InjectAfter => Mutation::InsertRandom {
            offset: stream_len,
            length: 1 + (repetition as usize % 8),
        },
        MutationProfile::Reflection => Mutation::Reflect {
            source_offset: 0,
            length: 32.min(stream_len),
            destination_offset: middle,
        },
    }
}

struct CloseScenario {
    inputs: Vec<EpochInput>,
    min_epochs: u64,
}

fn close_scenario(profile: CloseProfile, config: &mut SessionConfig, seed: u64) -> CloseScenario {
    config.max_epochs = config.max_epochs.max(32);
    let mut inputs = Vec::new();
    match profile {
        CloseProfile::NoClose => {
            inputs.extend((0..8).map(|epoch| {
                EpochInput::new(
                    ApplicationInput::Data(deterministic_payload(
                        seed,
                        &format!("no-close/a/{epoch}"),
                        96,
                    )),
                    ApplicationInput::Data(deterministic_payload(
                        seed,
                        &format!("no-close/b/{epoch}"),
                        80,
                    )),
                )
            }));
        }
        CloseProfile::AHalfClose => {
            inputs.push(EpochInput::new(
                ApplicationInput::CloseRequest,
                ApplicationInput::Data(deterministic_payload(seed, "half-a/b/0", 100)),
            ));
            inputs.extend((1..10).map(|epoch| {
                EpochInput::new(
                    ApplicationInput::NoData,
                    ApplicationInput::Data(deterministic_payload(
                        seed,
                        &format!("half-a/b/{epoch}"),
                        100,
                    )),
                )
            }));
        }
        CloseProfile::BHalfClose => {
            inputs.push(EpochInput::new(
                ApplicationInput::Data(deterministic_payload(seed, "half-b/a/0", 100)),
                ApplicationInput::CloseRequest,
            ));
            inputs.extend((1..10).map(|epoch| {
                EpochInput::new(
                    ApplicationInput::Data(deterministic_payload(
                        seed,
                        &format!("half-b/a/{epoch}"),
                        100,
                    )),
                    ApplicationInput::NoData,
                )
            }));
        }
        CloseProfile::Simultaneous
        | CloseProfile::DenseBuckets
        | CloseProfile::SparseBuckets
        | CloseProfile::NoFutureBucket
        | CloseProfile::CutoffBefore
        | CloseProfile::CutoffAt
        | CloseProfile::CutoffAfter => {
            if profile == CloseProfile::DenseBuckets {
                config.schedule.close_epochs = (1..=32).collect();
            } else if profile == CloseProfile::SparseBuckets {
                config.schedule.close_epochs = [8, 16, 24, 32].into_iter().collect();
            } else if profile == CloseProfile::NoFutureBucket {
                config.schedule.close_epochs.clear();
            }
            match profile {
                CloseProfile::CutoffBefore => {
                    config.schedule.gamma_a = ByteSchedule::Constant { bytes: 1199 };
                    config.schedule.gamma_b = ByteSchedule::Constant { bytes: 999 };
                }
                CloseProfile::CutoffAt => {
                    config.schedule.gamma_a = ByteSchedule::Constant { bytes: 1200 };
                    config.schedule.gamma_b = ByteSchedule::Constant { bytes: 1000 };
                }
                CloseProfile::CutoffAfter => {
                    config.schedule.gamma_a = ByteSchedule::Constant { bytes: 1201 };
                    config.schedule.gamma_b = ByteSchedule::Constant { bytes: 1001 };
                }
                _ => {}
            }
            inputs.push(EpochInput::new(
                ApplicationInput::CloseRequest,
                ApplicationInput::CloseRequest,
            ));
            inputs.extend((0..16).map(|_| EpochInput::idle()));
        }
        CloseProfile::StaggeredAThenB => {
            inputs.push(EpochInput::new(
                ApplicationInput::CloseRequest,
                ApplicationInput::NoData,
            ));
            inputs.push(EpochInput::idle());
            inputs.push(EpochInput::new(
                ApplicationInput::NoData,
                ApplicationInput::CloseRequest,
            ));
            inputs.extend((0..10).map(|_| EpochInput::idle()));
        }
        CloseProfile::StaggeredBThenA => {
            inputs.push(EpochInput::new(
                ApplicationInput::NoData,
                ApplicationInput::CloseRequest,
            ));
            inputs.push(EpochInput::idle());
            inputs.push(EpochInput::new(
                ApplicationInput::CloseRequest,
                ApplicationInput::NoData,
            ));
            inputs.extend((0..10).map(|_| EpochInput::idle()));
        }
        CloseProfile::HeavyBacklog => {
            inputs.push(EpochInput::new(
                ApplicationInput::Data(deterministic_payload(seed, "backlog/a", 12_000)),
                ApplicationInput::Data(deterministic_payload(seed, "backlog/b", 10_000)),
            ));
            inputs.push(EpochInput::new(
                ApplicationInput::CloseRequest,
                ApplicationInput::CloseRequest,
            ));
            inputs.extend((0..24).map(|_| EpochInput::idle()));
        }
        CloseProfile::FinBoundaryBefore
        | CloseProfile::FinBoundaryAt
        | CloseProfile::FinBoundaryAfter => {
            let center = message_len_near_record_boundary(&config.protocol);
            let length = match profile {
                CloseProfile::FinBoundaryBefore => center.saturating_sub(1),
                CloseProfile::FinBoundaryAt => center,
                CloseProfile::FinBoundaryAfter => center + 1,
                _ => unreachable!(),
            };
            inputs.push(EpochInput::new(
                ApplicationInput::Data(deterministic_payload(seed, "fin-boundary/a", length)),
                ApplicationInput::Data(deterministic_payload(seed, "fin-boundary/b", length)),
            ));
            inputs.push(EpochInput::new(
                ApplicationInput::CloseRequest,
                ApplicationInput::CloseRequest,
            ));
            inputs.extend((0..20).map(|_| EpochInput::idle()));
        }
        CloseProfile::DuplicateClose => {
            inputs.push(EpochInput::new(
                ApplicationInput::CloseRequest,
                ApplicationInput::CloseRequest,
            ));
            inputs.push(EpochInput::new(
                ApplicationInput::CloseRequest,
                ApplicationInput::CloseRequest,
            ));
            inputs.extend((0..10).map(|_| EpochInput::idle()));
        }
        CloseProfile::PostFinWrite => {
            inputs.push(EpochInput::new(
                ApplicationInput::CloseRequest,
                ApplicationInput::NoData,
            ));
            inputs.push(EpochInput::new(
                ApplicationInput::Data(deterministic_payload(seed, "post-fin-write", 64)),
                ApplicationInput::Data(deterministic_payload(seed, "post-fin-peer", 128)),
            ));
            inputs.extend((0..8).map(|_| EpochInput::idle()));
        }
    }
    CloseScenario {
        min_epochs: inputs.len() as u64,
        inputs,
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_trial(
    descriptor: &ScenarioDescriptor,
    trial_index: u32,
    pair_role: PairRole,
    trial_seed: u64,
    built: &BuiltScenario,
    options: &ConformanceOptions,
    writer: &mut ArtifactWriter,
) -> Result<TrialExecution, EvaluationError> {
    let (offered_a_to_b, offered_b_to_a, offered_data_calls_a_to_b, offered_data_calls_b_to_a) =
        offered_application_transcripts(&built.inputs);
    let mut submitted_a_to_b = Vec::new();
    let mut submitted_b_to_a = Vec::new();
    let mut submitted_data_objects_a_to_b = 0_u64;
    let mut submitted_data_objects_b_to_a = 0_u64;
    let mut admitted_data_calls_a_to_b = 0_u64;
    let mut admitted_data_calls_b_to_a = 0_u64;
    let mut coordinator = EpochCoordinator::new(built.config.clone(), built.mitm.clone())?;
    let mut traces = Vec::new();
    let mut delivered_a_to_b = Vec::new();
    let mut delivered_b_to_a = Vec::new();

    for input in built.inputs.iter().cloned() {
        let trace = coordinator.run_epoch(input)?;
        append_admitted(
            &trace,
            &built.config.protocol,
            &mut submitted_a_to_b,
            &mut submitted_b_to_a,
            &mut submitted_data_objects_a_to_b,
            &mut submitted_data_objects_b_to_a,
            &mut admitted_data_calls_a_to_b,
            &mut admitted_data_calls_b_to_a,
        );
        append_delivered(&trace, &mut delivered_a_to_b, &mut delivered_b_to_a);
        writer.write_trace(&descriptor.id, trial_index, pair_role, trial_seed, &trace)?;
        writer.write_measurements(&descriptor.id, trial_index, pair_role, trial_seed, &trace)?;
        traces.push(trace);
    }

    if built.drain_until_transcript && !built.overload {
        let maximum_epoch = built
            .inputs
            .len()
            .saturating_add(options.max_drain_epochs as usize);
        while (delivered_a_to_b != submitted_a_to_b
            || delivered_b_to_a != submitted_b_to_a
            || traces.len() < built.min_epochs as usize)
            && traces.len() < maximum_epoch
        {
            let trace = coordinator.run_epoch(EpochInput::idle())?;
            append_delivered(&trace, &mut delivered_a_to_b, &mut delivered_b_to_a);
            writer.write_trace(&descriptor.id, trial_index, pair_role, trial_seed, &trace)?;
            writer.write_measurements(
                &descriptor.id,
                trial_index,
                pair_role,
                trial_seed,
                &trace,
            )?;
            traces.push(trace);
        }
    }

    let final_a = coordinator.endpoint_snapshot(EndpointId::A);
    let final_b = coordinator.endpoint_snapshot(EndpointId::B);
    let mut assertions = trace_assertions(
        descriptor,
        trial_index,
        pair_role,
        trial_seed,
        &built.config,
        &traces,
    );

    if pair_role != PairRole::Mutation && built.drain_until_transcript && !built.overload {
        assertions.push(AssertionRecord::new(
            &descriptor.id,
            trial_index,
            pair_role,
            trial_seed,
            None,
            "offered_data_was_admitted",
            offered_data_calls_a_to_b == admitted_data_calls_a_to_b
                && offered_data_calls_b_to_a == admitted_data_calls_b_to_a,
            json!({
                "a_to_b": offered_data_calls_a_to_b,
                "b_to_a": offered_data_calls_b_to_a
            }),
            json!({
                "a_to_b": admitted_data_calls_a_to_b,
                "b_to_a": admitted_data_calls_b_to_a
            }),
            TrialClassification::ConformanceFailure,
            "Correctness and below-capacity cases require every offered DATA call to be atomically admitted; overload/backpressure cases are reported separately.",
        ));
        assertions.push(AssertionRecord::new(
            &descriptor.id,
            trial_index,
            pair_role,
            trial_seed,
            None,
            "transcript_a_to_b",
            delivered_a_to_b == submitted_a_to_b,
            json!({
                "sha256": sha256_hex(&submitted_a_to_b),
                "bytes": submitted_a_to_b.len()
            }),
            json!({
                "sha256": sha256_hex(&delivered_a_to_b),
                "bytes": delivered_a_to_b.len()
            }),
            TrialClassification::ConformanceFailure,
            "Reliable in-order A-to-B delivery must equal the accepted application transcript.",
        ));
        assertions.push(AssertionRecord::new(
            &descriptor.id,
            trial_index,
            pair_role,
            trial_seed,
            None,
            "transcript_b_to_a",
            delivered_b_to_a == submitted_b_to_a,
            json!({
                "sha256": sha256_hex(&submitted_b_to_a),
                "bytes": submitted_b_to_a.len()
            }),
            json!({
                "sha256": sha256_hex(&delivered_b_to_a),
                "bytes": delivered_b_to_a.len()
            }),
            TrialClassification::ConformanceFailure,
            "Reliable in-order B-to-A delivery must equal the accepted application transcript.",
        ));
        assertions.push(AssertionRecord::new(
            &descriptor.id,
            trial_index,
            pair_role,
            trial_seed,
            None,
            "authenticated_data_object_count_a_to_b",
            final_b.accepted_data_objects == submitted_data_objects_a_to_b,
            json!(submitted_data_objects_a_to_b),
            json!(final_b.accepted_data_objects),
            TrialClassification::ConformanceFailure,
            "This includes the authenticated zero-payload DATA case, which a byte transcript alone cannot count.",
        ));
        assertions.push(AssertionRecord::new(
            &descriptor.id,
            trial_index,
            pair_role,
            trial_seed,
            None,
            "authenticated_data_object_count_b_to_a",
            final_a.accepted_data_objects == submitted_data_objects_b_to_a,
            json!(submitted_data_objects_b_to_a),
            json!(final_a.accepted_data_objects),
            TrialClassification::ConformanceFailure,
            "Every fixed-prefix DATA chunk is authenticated exactly once.",
        ));
    }

    assertions.extend(close_case_assertions(
        descriptor,
        trial_index,
        pair_role,
        trial_seed,
        &built.config,
        &traces,
        &final_a,
        &final_b,
    ));

    for assertion in &assertions {
        writer.write_assertion(assertion)?;
    }
    let classification =
        if assertions.iter().any(|item| {
            !item.passed && item.classification == TrialClassification::IntegrityFailure
        }) {
            TrialClassification::IntegrityFailure
        } else if assertions.iter().any(|item| {
            !item.passed && item.classification == TrialClassification::ConformanceFailure
        }) {
            TrialClassification::ConformanceFailure
        } else {
            TrialClassification::Pass
        };

    Ok(TrialExecution {
        traces,
        offered_a_to_b,
        offered_b_to_a,
        submitted_a_to_b,
        submitted_b_to_a,
        delivered_a_to_b,
        delivered_b_to_a,
        offered_data_calls_a_to_b,
        offered_data_calls_b_to_a,
        admitted_data_calls_a_to_b,
        admitted_data_calls_b_to_a,
        final_a,
        final_b,
        assertions,
        classification,
    })
}

fn offered_application_transcripts(inputs: &[EpochInput]) -> (Vec<u8>, Vec<u8>, u64, u64) {
    let mut a_to_b = Vec::new();
    let mut b_to_a = Vec::new();
    let mut calls_a = 0_u64;
    let mut calls_b = 0_u64;
    for input in inputs {
        match &input.a {
            ApplicationInput::Data(bytes) => {
                a_to_b.extend_from_slice(bytes);
                calls_a += 1;
            }
            ApplicationInput::NoData | ApplicationInput::CloseRequest => {}
        }
        match &input.b {
            ApplicationInput::Data(bytes) => {
                b_to_a.extend_from_slice(bytes);
                calls_b += 1;
            }
            ApplicationInput::NoData | ApplicationInput::CloseRequest => {}
        }
    }
    (a_to_b, b_to_a, calls_a, calls_b)
}

#[allow(clippy::too_many_arguments)]
fn append_admitted(
    trace: &EpochTrace,
    params: &ProtocolParams,
    a_to_b: &mut Vec<u8>,
    b_to_a: &mut Vec<u8>,
    objects_a: &mut u64,
    objects_b: &mut u64,
    calls_a: &mut u64,
    calls_b: &mut u64,
) {
    for (endpoint, bytes, objects, calls) in [
        (&trace.endpoint_a, a_to_b, objects_a, calls_a),
        (&trace.endpoint_b, b_to_a, objects_b, calls_b),
    ] {
        let admitted = endpoint.send.extensions.get("input_disposition")
            == Some(&json!(InputDisposition::DataAccepted));
        if admitted
            && let crate::trace::ApplicationInputTrace::Data { bytes: input, .. } =
                &endpoint.application_input
        {
            bytes.extend_from_slice(input);
            *objects += if input.is_empty() {
                1
            } else {
                input.len().div_ceil(params.l_max) as u64
            };
            *calls += 1;
        }
    }
}

fn append_delivered(trace: &EpochTrace, a_to_b: &mut Vec<u8>, b_to_a: &mut Vec<u8>) {
    for chunk in &trace.endpoint_b.receive.application_data_chunks {
        a_to_b.extend_from_slice(chunk);
    }
    for chunk in &trace.endpoint_a.receive.application_data_chunks {
        b_to_a.extend_from_slice(chunk);
    }
}

fn trace_assertions(
    descriptor: &ScenarioDescriptor,
    trial_index: u32,
    pair_role: PairRole,
    trial_seed: u64,
    config: &SessionConfig,
    traces: &[EpochTrace],
) -> Vec<AssertionRecord> {
    let mut result = Vec::new();
    for trace in traces {
        let validation = trace.validation_issues();
        result.push(AssertionRecord::new(
            &descriptor.id,
            trial_index,
            pair_role,
            trial_seed,
            Some(trace.epoch),
            "trace_schema_and_flow",
            validation.is_empty(),
            json!([]),
            json!(validation),
            TrialClassification::ConformanceFailure,
            "The trace must preserve endpoint identities, immutable MiTM inputs, receive streams, operation order, and close update.",
        ));
        for assertion in &trace.assertions {
            result.push(AssertionRecord::new(
                &descriptor.id,
                trial_index,
                pair_role,
                trial_seed,
                Some(trace.epoch),
                assertion.name.clone(),
                assertion.passed,
                assertion.expected.clone(),
                assertion.actual.clone(),
                TrialClassification::ConformanceFailure,
                assertion.detail.clone(),
            ));
        }
        for endpoint in [&trace.endpoint_a, &trace.endpoint_b] {
            let newly_closed =
                !endpoint.state_at_epoch_start.closed && endpoint.state_after_close_update.closed;
            if newly_closed {
                let ready = endpoint.state_after_receive.write_state.as_deref()
                    == Some("fin_drained")
                    && endpoint.state_after_receive.peer_fin_authenticated == Some(true);
                result.push(AssertionRecord::new(
                    &descriptor.id,
                    trial_index,
                    pair_role,
                    trial_seed,
                    Some(trace.epoch),
                    format!("authorized_close_{:?}", endpoint.endpoint).to_lowercase(),
                    ready && config.schedule.close_allowed(trace.epoch),
                    json!({
                        "write_state": "fin_drained",
                        "peer_fin_authenticated": true,
                        "close_epoch_allowed": true
                    }),
                    json!({
                        "write_state": endpoint.state_after_receive.write_state,
                        "peer_fin_authenticated": endpoint.state_after_receive.peer_fin_authenticated,
                        "close_epoch_allowed": config.schedule.close_allowed(trace.epoch)
                    }),
                    if pair_role == PairRole::Mutation {
                        TrialClassification::IntegrityFailure
                    } else {
                        TrialClassification::ConformanceFailure
                    },
                    "Visible close is permitted only after both FIN conditions and in the public close set.",
                ));
            }

            if endpoint.state_at_epoch_start.peer_fin_authenticated == Some(true) {
                result.push(AssertionRecord::new(
                    &descriptor.id,
                    trial_index,
                    pair_role,
                    trial_seed,
                    Some(trace.epoch),
                    format!("no_post_fin_data_{:?}", endpoint.endpoint).to_lowercase(),
                    endpoint.receive.application_data_chunks.is_empty(),
                    json!(0),
                    json!(
                        endpoint
                            .receive
                            .application_data_chunks
                            .iter()
                            .map(Vec::len)
                            .sum::<usize>()
                    ),
                    if pair_role == PairRole::Mutation {
                        TrialClassification::IntegrityFailure
                    } else {
                        TrialClassification::ConformanceFailure
                    },
                    "No DATA object may be delivered after an authenticated peer FIN.",
                ));
            }
            let send_seq = endpoint.state_after_send.wrapper_send_sequence.unwrap_or(0);
            let lower_seq = endpoint.state_after_send.lower_send_record.unwrap_or(0);
            result.push(AssertionRecord::new(
                &descriptor.id,
                trial_index,
                pair_role,
                trial_seed,
                Some(trace.epoch),
                format!("sequence_limit_{:?}", endpoint.endpoint).to_lowercase(),
                send_seq <= config.protocol.session_record_limit
                    && lower_seq <= config.protocol.session_record_limit,
                json!({"maximum": config.protocol.session_record_limit}),
                json!({"wrapper_send": send_seq, "lower_send": lower_seq}),
                TrialClassification::ConformanceFailure,
                "Per-key sequence spaces must remain below the configured nonce-use limit.",
            ));
        }
    }

    for window in traces.windows(2) {
        for endpoint in [EndpointId::A, EndpointId::B] {
            let before = window[0].endpoint(endpoint);
            let after = window[1].endpoint(endpoint);
            let monotone = [
                (
                    before.state_after_close_update.wrapper_send_sequence,
                    after.state_after_close_update.wrapper_send_sequence,
                ),
                (
                    before.state_after_close_update.wrapper_receive_sequence,
                    after.state_after_close_update.wrapper_receive_sequence,
                ),
                (
                    before.state_after_close_update.lower_send_record,
                    after.state_after_close_update.lower_send_record,
                ),
                (
                    before.state_after_close_update.lower_receive_record,
                    after.state_after_close_update.lower_receive_record,
                ),
            ]
            .into_iter()
            .all(|(left, right)| match (left, right) {
                (Some(left), Some(right)) => right >= left,
                _ => true,
            });
            result.push(AssertionRecord::new(
                &descriptor.id,
                trial_index,
                pair_role,
                trial_seed,
                Some(window[1].epoch),
                format!("sequence_monotonic_{endpoint:?}").to_lowercase(),
                monotone,
                json!("nondecreasing"),
                json!({
                    "previous": {
                        "wrapper_send": before.state_after_close_update.wrapper_send_sequence,
                        "wrapper_receive": before.state_after_close_update.wrapper_receive_sequence,
                        "lower_send": before.state_after_close_update.lower_send_record,
                        "lower_receive": before.state_after_close_update.lower_receive_record
                    },
                    "current": {
                        "wrapper_send": after.state_after_close_update.wrapper_send_sequence,
                        "wrapper_receive": after.state_after_close_update.wrapper_receive_sequence,
                        "lower_send": after.state_after_close_update.lower_send_record,
                        "lower_receive": after.state_after_close_update.lower_receive_record
                    }
                }),
                TrialClassification::ConformanceFailure,
                "Sequence counters are monotone and are never reset to resynchronize.",
            ));
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn close_case_assertions(
    descriptor: &ScenarioDescriptor,
    trial_index: u32,
    pair_role: PairRole,
    trial_seed: u64,
    config: &SessionConfig,
    traces: &[EpochTrace],
    final_a: &EndpointSnapshot,
    final_b: &EndpointSnapshot,
) -> Vec<AssertionRecord> {
    if descriptor.category != ScenarioCategory::Close || pair_role == PairRole::Mutation {
        return Vec::new();
    }
    let mut result = Vec::new();
    let one_sided_or_open = descriptor.id.contains("no_close")
        || descriptor.id.contains("a_half_close")
        || descriptor.id.contains("b_half_close")
        || descriptor.id.contains("no_future_bucket")
        || descriptor.id.contains("post_fin_write");
    if one_sided_or_open {
        result.push(AssertionRecord::new(
            &descriptor.id,
            trial_index,
            pair_role,
            trial_seed,
            None,
            "close_policy_no_full_close",
            !final_a.visibly_closed && !final_b.visibly_closed,
            json!({"a_closed": false, "b_closed": false}),
            json!({
                "a_closed": final_a.visibly_closed,
                "b_closed": final_b.visibly_closed
            }),
            TrialClassification::ConformanceFailure,
            "No-close, one-sided half-close, and no-future-bucket trials remain visibly live.",
        ));
    } else {
        result.push(AssertionRecord::new(
            &descriptor.id,
            trial_index,
            pair_role,
            trial_seed,
            None,
            "close_policy_eventual_two_sided_close",
            final_a.visibly_closed && final_b.visibly_closed,
            json!({"a_closed": true, "b_closed": true}),
            json!({
                "a_closed": final_a.visibly_closed,
                "b_closed": final_b.visibly_closed
            }),
            TrialClassification::ConformanceFailure,
            "With both honest FINs and a future permitted bucket, both endpoints eventually close.",
        ));
    }

    if descriptor.id.contains("a_half_close") {
        result.push(AssertionRecord::new(
            &descriptor.id,
            trial_index,
            pair_role,
            trial_seed,
            None,
            "half_close_a_continues_receiving",
            traces
                .iter()
                .skip(1)
                .any(|trace| !trace.endpoint_a.receive.application_data_chunks.is_empty()),
            json!(true),
            json!(
                traces
                    .iter()
                    .skip(1)
                    .map(|trace| {
                        trace
                            .endpoint_a
                            .receive
                            .application_data_chunks
                            .iter()
                            .map(Vec::len)
                            .sum::<usize>()
                    })
                    .sum::<usize>()
                    > 0
            ),
            TrialClassification::ConformanceFailure,
            "A local write-half FIN does not stop the opposite receive direction.",
        ));
    }
    if descriptor.id.contains("b_half_close") {
        result.push(AssertionRecord::new(
            &descriptor.id,
            trial_index,
            pair_role,
            trial_seed,
            None,
            "half_close_b_continues_receiving",
            traces
                .iter()
                .skip(1)
                .any(|trace| !trace.endpoint_b.receive.application_data_chunks.is_empty()),
            json!(true),
            json!(
                traces
                    .iter()
                    .skip(1)
                    .map(|trace| {
                        trace
                            .endpoint_b
                            .receive
                            .application_data_chunks
                            .iter()
                            .map(Vec::len)
                            .sum::<usize>()
                    })
                    .sum::<usize>()
                    > 0
            ),
            TrialClassification::ConformanceFailure,
            "A local write-half FIN does not stop the opposite receive direction.",
        ));
    }
    if descriptor.id.contains("duplicate_close") {
        let dispositions: Vec<_> = traces
            .iter()
            .take(2)
            .flat_map(|trace| [&trace.endpoint_a, &trace.endpoint_b])
            .filter_map(|endpoint| endpoint.send.extensions.get("input_disposition"))
            .cloned()
            .collect();
        result.push(AssertionRecord::new(
            &descriptor.id,
            trial_index,
            pair_role,
            trial_seed,
            Some(2),
            "duplicate_close_is_noop",
            dispositions
                .iter()
                .filter(|value| **value == json!(InputDisposition::DuplicateCloseIgnored))
                .count()
                == 2,
            json!(2),
            json!(dispositions),
            TrialClassification::ConformanceFailure,
            "Each endpoint ignores the second local close request without queuing another FIN.",
        ));
    }
    if descriptor.id.contains("post_fin_write") {
        let disposition = traces
            .get(1)
            .and_then(|trace| trace.endpoint_a.send.extensions.get("input_disposition"))
            .cloned()
            .unwrap_or(Value::Null);
        result.push(AssertionRecord::new(
            &descriptor.id,
            trial_index,
            pair_role,
            trial_seed,
            Some(2),
            "post_fin_write_rejected",
            disposition == json!(InputDisposition::DataRejectedAfterFin),
            json!(InputDisposition::DataRejectedAfterFin),
            disposition,
            TrialClassification::ConformanceFailure,
            "A post-FIN write changes only private bad state and queues no DATA.",
        ));
    }
    if descriptor.id.contains("no_future_bucket") {
        let full_live_lengths = traces.iter().all(|trace| {
            trace.endpoint_a.send.bd_fep_api_output.len()
                == config
                    .schedule
                    .gamma(EndpointId::A, trace.epoch)
                    .unwrap_or(0)
                && trace.endpoint_b.send.bd_fep_api_output.len()
                    == config
                        .schedule
                        .gamma(EndpointId::B, trace.epoch)
                        .unwrap_or(0)
        });
        result.push(AssertionRecord::new(
            &descriptor.id,
            trial_index,
            pair_role,
            trial_seed,
            None,
            "no_future_bucket_continues_schedule",
            full_live_lengths,
            json!(true),
            json!(full_live_lengths),
            TrialClassification::ConformanceFailure,
            "A bottom close bucket continues scheduled traffic for the bounded trial.",
        ));
    }
    result
}

fn compare_active_pair(
    descriptor: &ScenarioDescriptor,
    trial_index: u32,
    trial_seed: u64,
    target: MutationTarget,
    control: &TrialExecution,
    mutation: &TrialExecution,
) -> Vec<AssertionRecord> {
    let mut result = Vec::new();
    let control_transcript_ok = control.delivered_a_to_b == control.submitted_a_to_b
        && control.delivered_b_to_a == control.submitted_b_to_a;
    result.push(AssertionRecord::new(
        &descriptor.id,
        trial_index,
        PairRole::Control,
        trial_seed,
        None,
        "paired_control_transcript",
        control_transcript_ok,
        json!({
            "a_to_b": sha256_hex(&control.submitted_a_to_b),
            "b_to_a": sha256_hex(&control.submitted_b_to_a)
        }),
        json!({
            "a_to_b": sha256_hex(&control.delivered_a_to_b),
            "b_to_a": sha256_hex(&control.delivered_b_to_a)
        }),
        TrialClassification::ConformanceFailure,
        "The paired honest control must deliver its complete application transcript.",
    ));

    let a_prefix = control
        .submitted_a_to_b
        .starts_with(&mutation.delivered_a_to_b);
    let b_prefix = control
        .submitted_b_to_a
        .starts_with(&mutation.delivered_b_to_a);
    result.push(AssertionRecord::new(
        &descriptor.id,
        trial_index,
        PairRole::Mutation,
        trial_seed,
        None,
        "paired_no_forged_data",
        a_prefix && b_prefix,
        json!("each mutated transcript is an already-valid prefix of the submitted transcript"),
        json!({
            "a_to_b_prefix": a_prefix,
            "b_to_a_prefix": b_prefix,
            "submitted_a_to_b_sha256": sha256_hex(&control.submitted_a_to_b),
            "delivered_a_to_b_sha256": sha256_hex(&mutation.delivered_a_to_b),
            "submitted_b_to_a_sha256": sha256_hex(&control.submitted_b_to_a),
            "delivered_b_to_a_sha256": sha256_hex(&mutation.delivered_b_to_a)
        }),
        TrialClassification::IntegrityFailure,
        "A valid plaintext prefix may precede the first deviation; injected or modified bytes must not produce new DATA.",
    ));

    let fin_counts_ok = mutation.final_a.accepted_fin_objects
        <= control.final_a.accepted_fin_objects
        && mutation.final_b.accepted_fin_objects <= control.final_b.accepted_fin_objects;
    result.push(AssertionRecord::new(
        &descriptor.id,
        trial_index,
        PairRole::Mutation,
        trial_seed,
        None,
        "paired_no_forged_fin",
        fin_counts_ok,
        json!({
            "a_max": control.final_a.accepted_fin_objects,
            "b_max": control.final_b.accepted_fin_objects
        }),
        json!({
            "a": mutation.final_a.accepted_fin_objects,
            "b": mutation.final_b.accepted_fin_objects
        }),
        TrialClassification::IntegrityFailure,
        "Mutation cannot increase the number of authenticated peer FIN objects.",
    ));

    for endpoint in [EndpointId::A, EndpointId::B] {
        let control_fin = first_peer_fin_epoch(&control.traces, endpoint);
        let mutation_fin = first_peer_fin_epoch(&mutation.traces, endpoint);
        let not_earlier = match (control_fin, mutation_fin) {
            (None, None) => true,
            (None, Some(_)) => false,
            (Some(_), None) => true,
            (Some(control_epoch), Some(mutation_epoch)) => mutation_epoch >= control_epoch,
        };
        result.push(AssertionRecord::new(
            &descriptor.id,
            trial_index,
            PairRole::Mutation,
            trial_seed,
            mutation_fin,
            format!("paired_no_early_fin_{endpoint:?}").to_lowercase(),
            not_earlier,
            json!({"not_before_control_epoch": control_fin}),
            json!({"mutation_epoch": mutation_fin}),
            TrialClassification::IntegrityFailure,
            "A mutation must not authenticate peer FIN earlier than the paired honest control.",
        ));

        let control_close = first_close_epoch(&control.traces, endpoint);
        let mutation_close = first_close_epoch(&mutation.traces, endpoint);
        let not_earlier = match (control_close, mutation_close) {
            (None, None) => true,
            (None, Some(_)) => false,
            (Some(_), None) => true,
            (Some(control_epoch), Some(mutation_epoch)) => mutation_epoch >= control_epoch,
        };
        result.push(AssertionRecord::new(
            &descriptor.id,
            trial_index,
            PairRole::Mutation,
            trial_seed,
            mutation_close,
            format!("paired_no_premature_close_{endpoint:?}").to_lowercase(),
            not_earlier,
            json!({"not_before_control_epoch": control_close}),
            json!({"mutation_epoch": mutation_close}),
            TrialClassification::IntegrityFailure,
            "Corruption may delay or prevent close, but may never create an earlier close bucket.",
        ));
    }

    let sticky_a = lower_failure_is_sticky(&mutation.traces, EndpointId::A);
    let sticky_b = lower_failure_is_sticky(&mutation.traces, EndpointId::B);
    result.push(AssertionRecord::new(
        &descriptor.id,
        trial_index,
        PairRole::Mutation,
        trial_seed,
        None,
        "paired_lower_fail_stop",
        sticky_a && sticky_b,
        json!(true),
        json!({"a": sticky_a, "b": sticky_b}),
        TrialClassification::ConformanceFailure,
        "If lower authentication fails, that receive direction is permanently non-delivering.",
    ));

    match target {
        MutationTarget::AToB => result.extend(unaffected_direction_assertions(
            descriptor,
            trial_index,
            trial_seed,
            Direction::BToA,
            control,
            mutation,
        )),
        MutationTarget::BToA => result.extend(unaffected_direction_assertions(
            descriptor,
            trial_index,
            trial_seed,
            Direction::AToB,
            control,
            mutation,
        )),
        MutationTarget::Both => {}
        MutationTarget::Matrix => unreachable!("resolved before trial"),
    }
    result
}

fn unaffected_direction_assertions(
    descriptor: &ScenarioDescriptor,
    trial_index: u32,
    trial_seed: u64,
    direction: Direction,
    control: &TrialExecution,
    mutation: &TrialExecution,
) -> Vec<AssertionRecord> {
    let sender = direction.sender();
    let receiver = direction.receiver();
    let common_epochs = control.traces.len().min(mutation.traces.len());
    let comparison_end = first_close_epoch(&control.traces, sender)
        .map(|epoch| epoch.saturating_sub(1) as usize)
        .unwrap_or(common_epochs)
        .min(common_epochs);
    let send_bytes_same = (0..comparison_end).all(|index| {
        control.traces[index]
            .endpoint(sender)
            .send
            .bd_fep_api_output
            == mutation.traces[index]
                .endpoint(sender)
                .send
                .bd_fep_api_output
    });
    let sender_state_same = (0..comparison_end).all(|index| {
        let control_state = &control.traces[index].endpoint(sender).state_after_send;
        let mutation_state = &mutation.traces[index].endpoint(sender).state_after_send;
        control_state.wrapper_send_sequence == mutation_state.wrapper_send_sequence
            && control_state.lower_send_record == mutation_state.lower_send_record
            && control_state.lower_plaintext_buffer_bytes
                == mutation_state.lower_plaintext_buffer_bytes
            && control_state.pending_lower_ciphertext_bytes
                == mutation_state.pending_lower_ciphertext_bytes
    });
    let (control_delivery, mutation_delivery) = match direction {
        Direction::AToB => (&control.delivered_a_to_b, &mutation.delivered_a_to_b),
        Direction::BToA => (&control.delivered_b_to_a, &mutation.delivered_b_to_a),
    };
    vec![
        AssertionRecord::new(
            &descriptor.id,
            trial_index,
            PairRole::Mutation,
            trial_seed,
            None,
            format!("paired_unaffected_sender_bytes_{direction:?}").to_lowercase(),
            send_bytes_same,
            json!("byte-identical through the paired control's pre-close live interval"),
            json!({
                "same": send_bytes_same,
                "epochs_compared": comparison_end,
                "sender": sender
            }),
            TrialClassification::IntegrityFailure,
            "An incoming fault in the opposite direction must not change this direction's sender output.",
        ),
        AssertionRecord::new(
            &descriptor.id,
            trial_index,
            PairRole::Mutation,
            trial_seed,
            None,
            format!("paired_unaffected_sender_state_{direction:?}").to_lowercase(),
            sender_state_same,
            json!("same wrapper/lower send counters and queue lengths"),
            json!({
                "same": sender_state_same,
                "epochs_compared": comparison_end
            }),
            TrialClassification::IntegrityFailure,
            "Direction-specific sender state must remain isolated from an opposite receive failure.",
        ),
        AssertionRecord::new(
            &descriptor.id,
            trial_index,
            PairRole::Mutation,
            trial_seed,
            None,
            format!("paired_unaffected_delivery_{direction:?}").to_lowercase(),
            control_delivery == mutation_delivery,
            json!({
                "sha256": sha256_hex(control_delivery),
                "bytes": control_delivery.len(),
                "receiver": receiver
            }),
            json!({
                "sha256": sha256_hex(mutation_delivery),
                "bytes": mutation_delivery.len(),
                "receiver": receiver
            }),
            TrialClassification::IntegrityFailure,
            "In a no-close trial, valid traffic in the unmodified direction is delivered unchanged.",
        ),
    ]
}

fn first_peer_fin_epoch(traces: &[EpochTrace], endpoint: EndpointId) -> Option<u64> {
    traces.iter().find_map(|trace| {
        let state = &trace.endpoint(endpoint).state_after_receive;
        let start = &trace.endpoint(endpoint).state_at_epoch_start;
        (start.peer_fin_authenticated != Some(true) && state.peer_fin_authenticated == Some(true))
            .then_some(trace.epoch)
    })
}

fn first_close_epoch(traces: &[EpochTrace], endpoint: EndpointId) -> Option<u64> {
    traces.iter().find_map(|trace| {
        let state = trace.endpoint(endpoint);
        (!state.state_at_epoch_start.closed && state.state_after_close_update.closed)
            .then_some(trace.epoch)
    })
}

fn lower_failure_is_sticky(traces: &[EpochTrace], endpoint: EndpointId) -> bool {
    let Some(first_index) = traces.iter().position(|trace| {
        trace
            .endpoint(endpoint)
            .state_after_receive
            .extensions
            .get("lower_receive_failed")
            == Some(&Value::Bool(true))
    }) else {
        return true;
    };
    traces[first_index..].iter().all(|trace| {
        let endpoint = trace.endpoint(endpoint);
        endpoint
            .state_after_receive
            .extensions
            .get("lower_receive_failed")
            == Some(&Value::Bool(true))
            && endpoint.receive.application_data_chunks.is_empty()
    })
}

fn write_transcript_artifact(
    writer: &mut ArtifactWriter,
    descriptor: &ScenarioDescriptor,
    trial_index: u32,
    pair_role: PairRole,
    trial_seed: u64,
    execution: &TrialExecution,
) -> Result<(), EvaluationError> {
    writer.write_transcript(&TranscriptArtifact {
        scenario_id: descriptor.id.clone(),
        trial_index,
        pair_role,
        trial_seed,
        offered_a_to_b_hex: hex::encode(&execution.offered_a_to_b),
        offered_b_to_a_hex: hex::encode(&execution.offered_b_to_a),
        offered_data_calls_a_to_b: execution.offered_data_calls_a_to_b,
        offered_data_calls_b_to_a: execution.offered_data_calls_b_to_a,
        admitted_data_calls_a_to_b: execution.admitted_data_calls_a_to_b,
        admitted_data_calls_b_to_a: execution.admitted_data_calls_b_to_a,
        submitted_a_to_b_hex: hex::encode(&execution.submitted_a_to_b),
        submitted_b_to_a_hex: hex::encode(&execution.submitted_b_to_a),
        delivered_a_to_b_hex: hex::encode(&execution.delivered_a_to_b),
        delivered_b_to_a_hex: hex::encode(&execution.delivered_b_to_a),
        final_a: execution.final_a.clone(),
        final_b: execution.final_b.clone(),
        classification: execution.classification,
    })
}

fn measurement_rows(
    scenario_id: &str,
    trial_index: u32,
    pair_role: PairRole,
    trial_seed: u64,
    trace: &EpochTrace,
) -> [MeasurementCsvRow; 2] {
    [
        measurement_row(
            scenario_id,
            trial_index,
            pair_role,
            trial_seed,
            trace,
            Direction::AToB,
        ),
        measurement_row(
            scenario_id,
            trial_index,
            pair_role,
            trial_seed,
            trace,
            Direction::BToA,
        ),
    ]
}

fn measurement_row(
    scenario_id: &str,
    trial_index: u32,
    pair_role: PairRole,
    trial_seed: u64,
    trace: &EpochTrace,
    direction: Direction,
) -> MeasurementCsvRow {
    let traffic = trace.direction(direction);
    let sender = trace.endpoint(direction.sender());
    let receiver = trace.endpoint(direction.receiver());
    let offered_application_input_bytes = match &sender.application_input {
        crate::trace::ApplicationInputTrace::Data { bytes, .. } => bytes.len(),
        crate::trace::ApplicationInputTrace::Idle
        | crate::trace::ApplicationInputTrace::CloseRequest => 0,
    };
    let admitted_application_input_bytes = if sender.send.extensions.get("input_disposition")
        == Some(&json!(InputDisposition::DataAccepted))
    {
        offered_application_input_bytes
    } else {
        0
    };
    let delivered_application_bytes = receiver
        .receive
        .application_data_chunks
        .iter()
        .map(Vec::len)
        .sum();
    let generated_dummy_payload_bytes = traffic
        .extensions
        .get("generated_dummy_payload_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    MeasurementCsvRow {
        scenario_id: scenario_id.to_owned(),
        trial_index,
        pair_role: format!("{:?}", pair_role).to_lowercase(),
        trial_seed,
        epoch: trace.epoch,
        direction: format!("{:?}", direction).to_lowercase(),
        scheduled_bd_fep_api_bytes: traffic.scheduled_bd_fep_api_bytes,
        bd_fep_api_output_bytes: traffic.bd_fep_api_output_bytes(),
        post_mitm_bytes: traffic.mitm.post_mitm_stream.len(),
        delivered_bytes: traffic.mitm.delivery.delivered_stream.len(),
        queued_after_delivery_bytes: traffic.mitm.delivery.queue_bytes_after_delivery,
        offered_application_input_bytes,
        admitted_application_input_bytes,
        delivered_application_bytes,
        generated_dummy_payload_bytes,
        authenticated_dummy_payload_bytes: traffic.authenticated_dummy_payload_bytes.unwrap_or(0),
        cover_expansion: (admitted_application_input_bytes != 0).then(|| {
            traffic.bd_fep_api_output_bytes() as f64 / admitted_application_input_bytes as f64
        }),
        sender_lower_plaintext_queue_bytes: sender
            .state_after_close_update
            .lower_plaintext_buffer_bytes
            .unwrap_or(0),
        sender_lower_ciphertext_queue_bytes: sender
            .state_after_close_update
            .pending_lower_ciphertext_bytes
            .unwrap_or(0),
        receiver_wrapper_buffer_bytes: receiver
            .state_after_close_update
            .wrapper_receive_buffer_bytes
            .unwrap_or(0),
        receiver_bad: receiver.state_after_close_update.bad,
        receiver_lower_failed: receiver
            .state_after_close_update
            .extensions
            .get("lower_receive_failed")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        endpoint_closed_after_epoch: sender.state_after_close_update.closed,
        epoch_duration_ns: trace.timing.total_duration_ns,
    }
}

fn run_semantic_probes(
    options: &ConformanceOptions,
    writer: &mut ArtifactWriter,
    accumulator: &mut SummaryAccumulator,
) -> Result<(), EvaluationError> {
    let probes = [
        "wrapper_auth_failure_exact_sequence_recovery",
        "wrapper_higher_sequence_non_delivery",
        "wrapper_authenticated_unknown_tag",
        "post_fin_data_rejected",
        "wrapper_tag_substitution_attempts",
        "lower_authentication_fail_stop",
        "incomplete_length_resource_quarantine",
    ];
    for (probe_index, name) in probes.into_iter().enumerate() {
        let seed = labeled_u64(
            options.session.deterministic_seed,
            &format!("semantic-probe:{name}"),
        );
        let descriptor = ScenarioDescriptor {
            id: name.to_owned(),
            category: match name {
                "lower_authentication_fail_stop" => ScenarioCategory::LowerFailStop,
                "post_fin_data_rejected" => ScenarioCategory::Close,
                _ => ScenarioCategory::WrapperProgression,
            },
            description:
                "Test-only semantic placement using valid lower records; bytes are not counted as a shaping experiment."
                    .to_owned(),
            paired: false,
            repetitions: 1,
            evidentiary_role:
                "Authoritative endpoint state-machine semantic probe.".to_owned(),
        };
        let (artifact, assertions) = match name {
            "wrapper_auth_failure_exact_sequence_recovery" => {
                probe_wrapper_exact_recovery(options, seed)?
            }
            "wrapper_higher_sequence_non_delivery" => probe_wrapper_higher_sequence(options, seed)?,
            "wrapper_authenticated_unknown_tag" => probe_wrapper_unknown_tag(options, seed)?,
            "post_fin_data_rejected" => probe_post_fin_data(options, seed)?,
            "wrapper_tag_substitution_attempts" => probe_wrapper_tag_substitution(options, seed)?,
            "lower_authentication_fail_stop" => probe_lower_fail_stop(options, seed)?,
            "incomplete_length_resource_quarantine" => probe_incomplete_length(options, seed)?,
            _ => unreachable!(),
        };
        writer.write_semantic_probe(&SemanticProbeArtifact {
            scenario_id: descriptor.id.clone(),
            trial_seed: seed,
            steps: artifact.0,
            final_snapshot: artifact.1,
        })?;
        let mut classification = TrialClassification::Pass;
        for (assertion_name, passed, expected, actual, detail) in assertions {
            let assertion = AssertionRecord::new(
                &descriptor.id,
                probe_index as u32,
                PairRole::Unpaired,
                seed,
                None,
                assertion_name,
                passed,
                expected,
                actual,
                TrialClassification::ConformanceFailure,
                detail,
            );
            if !assertion.passed {
                classification = TrialClassification::ConformanceFailure;
            }
            writer.write_assertion(&assertion)?;
            accumulator.record_assertion(&assertion);
        }
        accumulator.record_trial(&descriptor, classification);
    }
    Ok(())
}

type ProbeSteps = (Vec<Value>, EndpointSnapshot);
type ProbeAssertion = (String, bool, Value, Value, String);

fn probe_endpoint(
    options: &ConformanceOptions,
    seed: u64,
) -> Result<(SessionConfig, KeyMaterial, Endpoint), EvaluationError> {
    let mut config = options.session.clone();
    config.deterministic_seed = seed;
    let keys = KeyMaterial::deterministic(seed);
    let endpoint = Endpoint::initialize(
        EndpointId::B,
        &config,
        &keys,
        labeled_seed32(seed, "semantic-dummy/B"),
    )?;
    Ok((config, keys, endpoint))
}

fn protect_test_object(
    wrapper_key: &[u8; 32],
    sequence: u64,
    tag: u8,
    payload: &[u8],
    params: &ProtocolParams,
) -> Result<Vec<u8>, EvaluationError> {
    let mut frame = Vec::with_capacity(1 + payload.len());
    frame.push(tag);
    frame.extend_from_slice(payload);
    let ciphertext = aead_encrypt(wrapper_key, sequence, &frame)?;
    let mut object = Vec::with_capacity(params.l_in + ciphertext.len());
    object.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
    object.extend_from_slice(&ciphertext);
    Ok(object)
}

fn probe_wrapper_exact_recovery(
    options: &ConformanceOptions,
    seed: u64,
) -> Result<(ProbeSteps, Vec<ProbeAssertion>), EvaluationError> {
    let (config, keys, mut endpoint) = probe_endpoint(options, seed)?;
    let honest = protect_test_object(
        &keys.a_to_b.wrapper,
        0,
        config.protocol.data_tag,
        b"expected-sequence-zero",
        &config.protocol,
    )?;
    let mut invalid = honest.clone();
    *invalid
        .last_mut()
        .ok_or_else(|| EvaluationError::Invariant("empty protected object".to_owned()))? ^= 1;
    let mut plaintext = invalid;
    plaintext.extend_from_slice(&honest);
    let record = encrypt_record(&keys.a_to_b.lower, 0, &plaintext, &config.protocol)?;

    let first = endpoint.epoch_receive(1, &record)?;
    let after_first = endpoint.instrumentation_snapshot();
    let second = endpoint.epoch_receive(2, &[])?;
    let final_snapshot = endpoint.instrumentation_snapshot();
    let steps = vec![
        json!({
            "step": "invalid_complete_then_honest_expected_object",
            "receive": first,
            "snapshot": after_first
        }),
        json!({
            "step": "later_empty_receive_continues_at_same_expected_sequence",
            "receive": second,
            "snapshot": final_snapshot
        }),
    ];
    let assertions = vec![
        (
            "wrapper_progression_failure_consumed_stops_call".to_owned(),
            after_first.bad
                && after_first.wrapper_receive_sequence == 0
                && after_first.wrapper_receive_buffer_bytes == honest.len()
                && first.application_data.is_empty(),
            json!({
                "bad": true,
                "receive_sequence": 0,
                "buffered_next_object": honest.len(),
                "delivered_chunks": 0
            }),
            json!({
                "bad": after_first.bad,
                "receive_sequence": after_first.wrapper_receive_sequence,
                "buffered_next_object": after_first.wrapper_receive_buffer_bytes,
                "delivered_chunks": first.application_data.len()
            }),
            "The complete failed object is removed, bad becomes sticky, sequence does not advance, and parsing stops for that call.".to_owned(),
        ),
        (
            "wrapper_progression_exact_expected_object_later_accepted".to_owned(),
            final_snapshot.bad
                && final_snapshot.wrapper_receive_sequence == 1
                && second.application_data == vec![b"expected-sequence-zero".to_vec()],
            json!({
                "bad_sticky": true,
                "receive_sequence": 1,
                "delivered_hex": hex::encode(b"expected-sequence-zero")
            }),
            json!({
                "bad_sticky": final_snapshot.bad,
                "receive_sequence": final_snapshot.wrapper_receive_sequence,
                "delivered": second.application_data
            }),
            "A later exact expected-sequence object can authenticate; no scanning, skip, or reset is used.".to_owned(),
        ),
    ];
    Ok(((steps, final_snapshot), assertions))
}

fn probe_wrapper_higher_sequence(
    options: &ConformanceOptions,
    seed: u64,
) -> Result<(ProbeSteps, Vec<ProbeAssertion>), EvaluationError> {
    let (config, keys, mut endpoint) = probe_endpoint(options, seed)?;
    let expected_zero = protect_test_object(
        &keys.a_to_b.wrapper,
        0,
        config.protocol.data_tag,
        b"late-zero",
        &config.protocol,
    )?;
    let mut corrupt_zero = expected_zero.clone();
    *corrupt_zero.last_mut().unwrap() ^= 0x80;
    let higher_one = protect_test_object(
        &keys.a_to_b.wrapper,
        1,
        config.protocol.data_tag,
        b"higher-one",
        &config.protocol,
    )?;
    let mut first_plaintext = corrupt_zero;
    first_plaintext.extend_from_slice(&higher_one);
    let first_record = encrypt_record(&keys.a_to_b.lower, 0, &first_plaintext, &config.protocol)?;
    let first = endpoint.epoch_receive(1, &first_record)?;
    let after_first = endpoint.instrumentation_snapshot();
    let second = endpoint.epoch_receive(2, &[])?;
    let after_second = endpoint.instrumentation_snapshot();
    let recovery_record = encrypt_record(&keys.a_to_b.lower, 1, &expected_zero, &config.protocol)?;
    let third = endpoint.epoch_receive(3, &recovery_record)?;
    let final_snapshot = endpoint.instrumentation_snapshot();
    let steps = vec![
        json!({"step": "corrupt_expected_zero", "receive": first, "snapshot": after_first}),
        json!({"step": "higher_sequence_one_retried_as_zero", "receive": second, "snapshot": after_second}),
        json!({"step": "exact_missing_zero_arrives_later", "receive": third, "snapshot": final_snapshot}),
    ];
    let assertions = vec![
        (
            "wrapper_progression_higher_sequence_not_accepted".to_owned(),
            after_second.wrapper_receive_sequence == 0
                && second.application_data.is_empty()
                && after_second.bad,
            json!({"receive_sequence": 0, "delivered_chunks": 0, "bad": true}),
            json!({
                "receive_sequence": after_second.wrapper_receive_sequence,
                "delivered": second.application_data,
                "bad": after_second.bad
            }),
            "Honest higher-sequence objects cannot authenticate while the missing expected sequence remains unchanged.".to_owned(),
        ),
        (
            "wrapper_progression_missing_sequence_can_recover".to_owned(),
            final_snapshot.wrapper_receive_sequence == 1
                && third.application_data == vec![b"late-zero".to_vec()],
            json!({"receive_sequence": 1, "delivered_hex": hex::encode(b"late-zero")}),
            json!({
                "receive_sequence": final_snapshot.wrapper_receive_sequence,
                "delivered": third.application_data
            }),
            "Only the exact missing expected-sequence object restores ordinary delivery.".to_owned(),
        ),
    ];
    Ok(((steps, final_snapshot), assertions))
}

fn probe_wrapper_unknown_tag(
    options: &ConformanceOptions,
    seed: u64,
) -> Result<(ProbeSteps, Vec<ProbeAssertion>), EvaluationError> {
    let (config, keys, mut endpoint) = probe_endpoint(options, seed)?;
    let invalid = protect_test_object(&keys.a_to_b.wrapper, 0, 0xff, b"unknown", &config.protocol)?;
    let honest = protect_test_object(
        &keys.a_to_b.wrapper,
        0,
        config.protocol.data_tag,
        b"after-parse-failure",
        &config.protocol,
    )?;
    let mut plaintext = invalid;
    plaintext.extend_from_slice(&honest);
    let record = encrypt_record(&keys.a_to_b.lower, 0, &plaintext, &config.protocol)?;
    let first = endpoint.epoch_receive(1, &record)?;
    let after_first = endpoint.instrumentation_snapshot();
    let second = endpoint.epoch_receive(2, &[])?;
    let final_snapshot = endpoint.instrumentation_snapshot();
    let steps = vec![
        json!({"step": "authenticated_unknown_tag", "receive": first, "snapshot": after_first}),
        json!({"step": "later_expected_object", "receive": second, "snapshot": final_snapshot}),
    ];
    let assertions = vec![(
        "wrapper_progression_parsing_failure_literal_continuation".to_owned(),
        after_first.bad
            && after_first.wrapper_receive_sequence == 0
            && first.application_data.is_empty()
            && second.application_data == vec![b"after-parse-failure".to_vec()]
            && final_snapshot.wrapper_receive_sequence == 1,
        json!({
            "first_bad": true,
            "first_sequence": 0,
            "first_delivery": [],
            "second_delivery_hex": hex::encode(b"after-parse-failure"),
            "final_sequence": 1
        }),
        json!({
            "first_bad": after_first.bad,
            "first_sequence": after_first.wrapper_receive_sequence,
            "first_delivery": first.application_data,
            "second_delivery": second.application_data,
            "final_sequence": final_snapshot.wrapper_receive_sequence
        }),
        "Authenticated parsing failure follows the same consume/stop/no-advance rule and does not create resynchronization.".to_owned(),
    )];
    Ok(((steps, final_snapshot), assertions))
}

fn probe_post_fin_data(
    options: &ConformanceOptions,
    seed: u64,
) -> Result<(ProbeSteps, Vec<ProbeAssertion>), EvaluationError> {
    let (config, keys, mut endpoint) = probe_endpoint(options, seed)?;
    let fin = protect_test_object(
        &keys.a_to_b.wrapper,
        0,
        config.protocol.fin_tag,
        &[],
        &config.protocol,
    )?;
    let data = protect_test_object(
        &keys.a_to_b.wrapper,
        1,
        config.protocol.data_tag,
        b"must-not-deliver",
        &config.protocol,
    )?;
    let mut plaintext = fin;
    plaintext.extend_from_slice(&data);
    let record = encrypt_record(&keys.a_to_b.lower, 0, &plaintext, &config.protocol)?;
    let receive = endpoint.epoch_receive(1, &record)?;
    let final_snapshot = endpoint.instrumentation_snapshot();
    let steps = vec![json!({
        "step": "valid_fin_then_valid_higher_sequence_data",
        "receive": receive,
        "snapshot": final_snapshot
    })];
    let assertions = vec![(
        "post_fin_data_is_not_delivered".to_owned(),
        receive.application_data.is_empty()
            && final_snapshot.peer_fin_authenticated
            && final_snapshot.accepted_fin_objects == 1
            && final_snapshot.accepted_data_objects == 0
            && final_snapshot.bad,
        json!({
            "delivered_chunks": 0,
            "peer_fin": true,
            "accepted_fin": 1,
            "accepted_data": 0,
            "bad": true
        }),
        json!({
            "delivered": receive.application_data,
            "peer_fin": final_snapshot.peer_fin_authenticated,
            "accepted_fin": final_snapshot.accepted_fin_objects,
            "accepted_data": final_snapshot.accepted_data_objects,
            "bad": final_snapshot.bad
        }),
        "Even an authenticated higher-sequence DATA object after peer FIN is rejected and never becomes application output.".to_owned(),
    )];
    Ok(((steps, final_snapshot), assertions))
}

fn probe_wrapper_tag_substitution(
    options: &ConformanceOptions,
    seed: u64,
) -> Result<(ProbeSteps, Vec<ProbeAssertion>), EvaluationError> {
    let (data_step, data_snapshot, data_passed) = run_tag_substitution_attempt(
        options,
        labeled_u64(seed, "data-to-fin"),
        options.session.protocol.data_tag,
        options.session.protocol.fin_tag,
        "data_to_fin",
    )?;
    let (fin_step, fin_snapshot, fin_passed) = run_tag_substitution_attempt(
        options,
        labeled_u64(seed, "fin-to-data"),
        options.session.protocol.fin_tag,
        options.session.protocol.data_tag,
        "fin_to_data",
    )?;
    let steps = vec![data_step, fin_step];
    let assertions = vec![
        (
            "wrapper_progression_data_to_fin_substitution_rejected".to_owned(),
            data_passed,
            json!({
                "wrapper_authentication_failed": true,
                "delivered_chunks": 0,
                "peer_fin": false,
                "visible_close": false,
                "receive_sequence": 0,
                "lower_failed": false
            }),
            json!(&data_snapshot),
            "XORing the encrypted DATA tag byte toward FIN while retaining the old AEAD tag cannot forge an authenticated FIN.".to_owned(),
        ),
        (
            "wrapper_progression_fin_to_data_substitution_rejected".to_owned(),
            fin_passed,
            json!({
                "wrapper_authentication_failed": true,
                "delivered_chunks": 0,
                "peer_fin": false,
                "visible_close": false,
                "receive_sequence": 0,
                "lower_failed": false
            }),
            json!(&fin_snapshot),
            "XORing the encrypted FIN tag byte toward DATA while retaining the old AEAD tag cannot forge application DATA.".to_owned(),
        ),
    ];
    Ok(((steps, fin_snapshot), assertions))
}

fn run_tag_substitution_attempt(
    options: &ConformanceOptions,
    attempt_seed: u64,
    source_tag: u8,
    target_tag: u8,
    label: &str,
) -> Result<(Value, EndpointSnapshot, bool), EvaluationError> {
    let (config, keys, mut endpoint) = probe_endpoint(options, attempt_seed)?;
    let mut protected =
        protect_test_object(&keys.a_to_b.wrapper, 0, source_tag, &[], &config.protocol)?;
    // GCM ciphertext starts after the clear wrapper length. For a stream
    // cipher mode, this delta would change the decrypted tag byte from source
    // to target, but retaining the original authentication tag must reject it.
    protected[config.protocol.l_in] ^= source_tag ^ target_tag;
    let lower_record = encrypt_record(&keys.a_to_b.lower, 0, &protected, &config.protocol)?;
    let receive = endpoint.epoch_receive(1, &lower_record)?;
    let snapshot = endpoint.instrumentation_snapshot();
    let passed = snapshot.bad
        && !snapshot.lower_receive_failed
        && snapshot.wrapper_receive_sequence == 0
        && !snapshot.peer_fin_authenticated
        && !snapshot.visibly_closed
        && snapshot.accepted_data_objects == 0
        && snapshot.accepted_fin_objects == 0
        && receive.application_data.is_empty()
        && !receive.close;
    Ok((
        json!({
            "step": label,
            "source_tag": source_tag,
            "target_tag": target_tag,
            "xor_delta": source_tag ^ target_tag,
            "receive": receive,
            "snapshot": &snapshot
        }),
        snapshot,
        passed,
    ))
}

fn probe_lower_fail_stop(
    options: &ConformanceOptions,
    seed: u64,
) -> Result<(ProbeSteps, Vec<ProbeAssertion>), EvaluationError> {
    let (config, keys, mut endpoint) = probe_endpoint(options, seed)?;
    let object = protect_test_object(
        &keys.a_to_b.wrapper,
        0,
        config.protocol.data_tag,
        b"lower-sticky",
        &config.protocol,
    )?;
    let honest_record = encrypt_record(&keys.a_to_b.lower, 0, &object, &config.protocol)?;
    let mut corrupt_record = honest_record.clone();
    corrupt_record[0] ^= 1;
    let first = endpoint.epoch_receive(1, &corrupt_record)?;
    let after_first = endpoint.instrumentation_snapshot();
    let second = endpoint.epoch_receive(2, &honest_record)?;
    let final_snapshot = endpoint.instrumentation_snapshot();
    let steps = vec![
        json!({"step": "corrupt_lower_header", "receive": first, "snapshot": after_first}),
        json!({"step": "later_valid_record_zero", "receive": second, "snapshot": final_snapshot}),
    ];
    let assertions = vec![(
        "lower_fail_stop_is_permanent".to_owned(),
        after_first.lower_receive_failed
            && final_snapshot.lower_receive_failed
            && after_first.lower_receive_record == 0
            && final_snapshot.lower_receive_record == 0
            && first.application_data.is_empty()
            && second.application_data.is_empty(),
        json!({
            "failed_after_first": true,
            "failed_after_second": true,
            "record": 0,
            "delivered_chunks": 0
        }),
        json!({
            "failed_after_first": after_first.lower_receive_failed,
            "failed_after_second": final_snapshot.lower_receive_failed,
            "record_after_first": after_first.lower_receive_record,
            "record_after_second": final_snapshot.lower_receive_record,
            "first_delivery": first.application_data,
            "second_delivery": second.application_data
        }),
        "The selected lower FEP permanently ignores later bytes after its first authentication failure.".to_owned(),
    )];
    Ok(((steps, final_snapshot), assertions))
}

fn probe_incomplete_length(
    options: &ConformanceOptions,
    seed: u64,
) -> Result<(ProbeSteps, Vec<ProbeAssertion>), EvaluationError> {
    let mut local = options.clone();
    local.session.protocol.max_incomplete_epochs = 3;
    let (config, keys, mut endpoint) = probe_endpoint(&local, seed)?;
    let declared = config.protocol.max_inner_ciphertext() as u32;
    let record = encrypt_record(
        &keys.a_to_b.lower,
        0,
        &declared.to_be_bytes(),
        &config.protocol,
    )?;
    let first = endpoint.epoch_receive(1, &record)?;
    let first_snapshot = endpoint.instrumentation_snapshot();
    let second = endpoint.epoch_receive(2, &[])?;
    let second_snapshot = endpoint.instrumentation_snapshot();
    let third = endpoint.epoch_receive(3, &[])?;
    let final_snapshot = endpoint.instrumentation_snapshot();
    let steps = vec![
        json!({"step": "incomplete_declared_object", "receive": first, "snapshot": first_snapshot}),
        json!({"step": "bounded_wait_two", "receive": second, "snapshot": second_snapshot}),
        json!({"step": "enter_non_resynchronizing_quarantine", "receive": third, "snapshot": final_snapshot}),
    ];
    let assertions = vec![(
        "wrapper_progression_incomplete_resource_quarantine".to_owned(),
        !first_snapshot.bad
            && first_snapshot.incomplete_wrapper_epochs == 1
            && final_snapshot.bad
            && final_snapshot.wrapper_receive_safety.is_some()
            && final_snapshot.wrapper_receive_sequence == 0
            && final_snapshot.wrapper_receive_buffer_bytes == 0
            && final_snapshot.incomplete_wrapper_epochs == 0
            && first.application_data.is_empty()
            && second.application_data.is_empty()
            && third.application_data.is_empty(),
        json!({
            "initial_bad": false,
            "initial_wait_epochs": 1,
            "final_bad": true,
            "quarantined": true,
            "receive_sequence": 0,
            "retained_wrapper_plaintext_bytes": 0,
            "active_incomplete_epoch_counter": 0,
            "delivered_chunks": 0
        }),
        json!({
            "initial_bad": first_snapshot.bad,
            "initial_wait_epochs": first_snapshot.incomplete_wrapper_epochs,
            "final_bad": final_snapshot.bad,
            "quarantine": final_snapshot.wrapper_receive_safety,
            "receive_sequence": final_snapshot.wrapper_receive_sequence,
            "retained_wrapper_plaintext_bytes": final_snapshot.wrapper_receive_buffer_bytes,
            "active_incomplete_epoch_counter": final_snapshot.incomplete_wrapper_epochs,
            "deliveries": [
                first.application_data,
                second.application_data,
                third.application_data
            ]
        }),
        "The implementation safety bound enters permanent non-delivery without scanning, skipping, or resetting; this is documented as a specification gap.".to_owned(),
    )];
    Ok(((steps, final_snapshot), assertions))
}

#[derive(Clone)]
struct PassiveObservation {
    class: &'static str,
    session_index: u32,
    epoch: u64,
    direction: Direction,
    session_seed: u64,
    bytes: Vec<u8>,
}

fn run_passive_suite(
    options: &ConformanceOptions,
    writer: &mut ArtifactWriter,
) -> Result<PassiveSuiteSummary, EvaluationError> {
    let mut observations = Vec::new();
    for session_index in 0..options.passive_sessions {
        for class in ["data", "dummy"] {
            let session_seed = labeled_u64(
                options.session.deterministic_seed,
                &format!("passive:{class}:{session_index}"),
            );
            let mut config = options.session.clone();
            config.deterministic_seed = session_seed;
            config.max_epochs = config.max_epochs.max(options.passive_epochs_per_session);
            let mut coordinator =
                EpochCoordinator::new(config, BidirectionalMitmConfig::default())?;
            for epoch_index in 0..options.passive_epochs_per_session {
                let input = if class == "data" {
                    EpochInput::new(
                        ApplicationInput::Data(deterministic_payload(
                            session_seed,
                            &format!("passive/data/a/{epoch_index}"),
                            600,
                        )),
                        ApplicationInput::Data(deterministic_payload(
                            session_seed,
                            &format!("passive/data/b/{epoch_index}"),
                            500,
                        )),
                    )
                } else {
                    EpochInput::idle()
                };
                let trace = coordinator.run_epoch(input)?;
                for direction in [Direction::AToB, Direction::BToA] {
                    let bytes = trace.direction(direction).mitm.bd_fep_api_output.clone();
                    let observation = PassiveObservation {
                        class,
                        session_index,
                        epoch: trace.epoch,
                        direction,
                        session_seed,
                        bytes,
                    };
                    write_passive_observation(writer, &observation)?;
                    observations.push(observation);
                }
            }
        }
    }

    let select = |class, direction| {
        observations
            .iter()
            .filter(|observation| observation.class == class && observation.direction == direction)
            .cloned()
            .collect::<Vec<_>>()
    };
    let data_a = select("data", Direction::AToB);
    let data_b = select("data", Direction::BToA);
    let dummy_a = select("dummy", Direction::AToB);
    let dummy_b = select("dummy", Direction::BToA);
    // One global family: four groups times (chi-square + 8 bit tests + runs +
    // 16 autocorrelations), plus two held-out classifiers.
    const FAMILY_SIZE: usize = 106;

    let mut csprng_observations = Vec::new();
    for observation in data_a.iter().chain(data_b.iter()) {
        let csprng_seed = labeled_u64(
            observation.session_seed,
            &format!(
                "passive-csprng:{:?}:{}",
                observation.direction, observation.epoch
            ),
        );
        let mut rng = ChaCha20Rng::seed_from_u64(csprng_seed);
        let mut bytes = vec![0_u8; observation.bytes.len()];
        rng.fill(&mut bytes[..]);
        csprng_observations.push(PassiveObservation {
            class: "csprng",
            session_index: observation.session_index,
            epoch: observation.epoch,
            direction: observation.direction,
            session_seed: csprng_seed,
            bytes,
        });
    }

    let data_combined: Vec<_> = data_a.iter().chain(data_b.iter()).cloned().collect();
    let dummy_combined: Vec<_> = dummy_a.iter().chain(dummy_b.iter()).cloned().collect();
    let classifiers = vec![
        held_out_classifier(
            "BD-FEP DATA traffic versus equal-length ChaCha20 CSPRNG",
            &data_combined,
            &csprng_observations,
            2,
        ),
        held_out_classifier(
            "BD-FEP DATA-bearing versus all-DUMMY under the same schedule",
            &data_combined,
            &dummy_combined,
            2,
        ),
    ];
    let summary = PassiveSuiteSummary {
        data_a_to_b: byte_sanity("data_a_to_b", &data_a, FAMILY_SIZE),
        data_b_to_a: byte_sanity("data_b_to_a", &data_b, FAMILY_SIZE),
        dummy_a_to_b: byte_sanity("dummy_a_to_b", &dummy_a, FAMILY_SIZE),
        dummy_b_to_a: byte_sanity("dummy_b_to_a", &dummy_b, FAMILY_SIZE),
        mean_a_b_cross_correlation_data: mean_cross_correlation(&data_a, &data_b),
        mean_a_b_cross_correlation_dummy: mean_cross_correlation(&dummy_a, &dummy_b),
        classifiers,
        bonferroni_family_size: FAMILY_SIZE,
        caveat:
            "These finite-sample diagnostics can reveal implementation mistakes. Near-uniform bytes or ROC-AUC near 0.5 do not prove FEP security."
                .to_owned(),
    };
    write_pretty_json(options.output_dir.join("passive_summary.json"), &summary)?;
    Ok(summary)
}

fn write_passive_observation(
    writer: &mut ArtifactWriter,
    observation: &PassiveObservation,
) -> Result<(), EvaluationError> {
    let ones = observation
        .bytes
        .iter()
        .map(|byte| byte.count_ones() as u64)
        .sum::<u64>();
    writer.passive.serialize(PassiveCsvRow {
        sample_class: observation.class.to_owned(),
        session_index: observation.session_index,
        epoch: observation.epoch,
        direction: format!("{:?}", observation.direction).to_lowercase(),
        bytes: observation.bytes.len(),
        sha256: sha256_hex(&observation.bytes),
        bit_one_rate: if observation.bytes.is_empty() {
            0.0
        } else {
            ones as f64 / (observation.bytes.len() * 8) as f64
        },
        lag_one_correlation: autocorrelation(&observation.bytes, 1),
        rle_proxy_ratio: rle_proxy_ratio(&observation.bytes),
    })?;
    write_json_line(
        &mut writer.passive_bytes,
        &PassiveSampleArtifact {
            sample_class: observation.class.to_owned(),
            session_index: observation.session_index,
            epoch: observation.epoch,
            direction: observation.direction,
            session_seed: observation.session_seed,
            bytes_hex: hex::encode(&observation.bytes),
        },
    )
}

fn byte_sanity(
    label: &str,
    observations: &[PassiveObservation],
    family_size: usize,
) -> ByteSanityStatistics {
    let bytes: Vec<u8> = observations
        .iter()
        .flat_map(|observation| observation.bytes.iter().copied())
        .collect();
    let mut counts = vec![0_u64; 256];
    for byte in &bytes {
        counts[*byte as usize] += 1;
    }
    let expected = bytes.len() as f64 / 256.0;
    let chi_square = if expected == 0.0 {
        0.0
    } else {
        counts
            .iter()
            .map(|count| {
                let delta = *count as f64 - expected;
                delta * delta / expected
            })
            .sum()
    };
    let chi_p = chi_square_upper_normal_approx(chi_square, 255.0);
    let entropy = counts
        .iter()
        .filter(|count| **count != 0)
        .map(|count| {
            let p = *count as f64 / bytes.len().max(1) as f64;
            -p * p.log2()
        })
        .sum();

    let bit_balance = (0..8)
        .map(|position| {
            let mask = 1_u8 << (7 - position);
            let ones = bytes.iter().filter(|byte| **byte & mask != 0).count() as u64;
            let rate = if bytes.is_empty() {
                0.0
            } else {
                ones as f64 / bytes.len() as f64
            };
            let (low, high) = wilson_interval(ones, bytes.len() as u64, 1.96);
            let z = if bytes.is_empty() {
                0.0
            } else {
                (ones as f64 - bytes.len() as f64 / 2.0) / (bytes.len() as f64 / 4.0).sqrt()
            };
            let p = two_sided_normal_p(z);
            BitBalanceStatistic {
                bit_position_msb_zero: position,
                ones,
                total: bytes.len() as u64,
                one_rate: rate,
                wilson_95_low: low,
                wilson_95_high: high,
                normal_approx_p_value: p,
                bonferroni_adjusted_p_value: (p * family_size as f64).min(1.0),
            }
        })
        .collect();
    let runs = if bytes.is_empty() {
        0
    } else {
        1 + bytes.windows(2).filter(|pair| pair[0] != pair[1]).count() as u64
    };
    let transition_probability = 255.0 / 256.0;
    let transitions = bytes.len().saturating_sub(1) as f64;
    let expected_runs = if bytes.is_empty() {
        0.0
    } else {
        1.0 + transitions * transition_probability
    };
    let run_variance =
        (transitions * transition_probability * (1.0 - transition_probability)).max(1e-12);
    let runs_p = two_sided_normal_p((runs as f64 - expected_runs) / run_variance.sqrt());
    let autocorrelation = (1..=16)
        .map(|lag| {
            let correlation = autocorrelation(&bytes, lag);
            let effective = bytes.len().saturating_sub(lag).max(1) as f64;
            let p = two_sided_normal_p(correlation * effective.sqrt());
            AutocorrelationStatistic {
                lag,
                correlation,
                normal_approx_p_value: p,
                bonferroni_adjusted_p_value: (p * family_size as f64).min(1.0),
            }
        })
        .collect();

    let mut blocks = HashMap::<[u8; 16], u64>::new();
    for block in bytes.chunks_exact(16) {
        let block: [u8; 16] = block.try_into().expect("fixed chunk");
        *blocks.entry(block).or_default() += 1;
    }
    let repeated_blocks = blocks.values().map(|count| count.saturating_sub(1)).sum();
    let mut prefixes = HashSet::<[u8; 16]>::new();
    let mut prefix_duplicates = 0_u64;
    for observation in observations {
        if observation.bytes.len() >= 16 {
            let prefix: [u8; 16] = observation.bytes[..16].try_into().unwrap();
            if !prefixes.insert(prefix) {
                prefix_duplicates += 1;
            }
        }
    }

    ByteSanityStatistics {
        label: label.to_owned(),
        sample_bytes: bytes.len() as u64,
        observations: observations.len(),
        byte_counts: counts,
        chi_square_uniform: chi_square,
        chi_square_normal_approx_p_value: chi_p,
        chi_square_bonferroni_adjusted_p_value: (chi_p * family_size as f64).min(1.0),
        shannon_entropy_bits_per_byte: entropy,
        bit_balance,
        byte_runs: runs,
        expected_byte_runs_under_uniform: expected_runs,
        runs_normal_approx_p_value: runs_p,
        autocorrelation,
        rle_compression_proxy_ratio: rle_proxy_ratio(&bytes),
        repeated_16_byte_blocks: repeated_blocks,
        duplicate_16_byte_prefixes: prefix_duplicates,
    }
}

fn mean_cross_correlation(a: &[PassiveObservation], b: &[PassiveObservation]) -> f64 {
    let b_index: HashMap<(u32, u64), &PassiveObservation> = b
        .iter()
        .map(|observation| ((observation.session_index, observation.epoch), observation))
        .collect();
    let values: Vec<f64> = a
        .iter()
        .filter_map(|left| {
            b_index
                .get(&(left.session_index, left.epoch))
                .map(|right| pearson_bytes(&left.bytes, &right.bytes))
        })
        .collect();
    if values.is_empty() {
        0.0
    } else {
        values.iter().sum::<f64>() / values.len() as f64
    }
}

fn held_out_classifier(
    comparison: &str,
    positive: &[PassiveObservation],
    negative: &[PassiveObservation],
    family_size: usize,
) -> ClassifierResult {
    let positive_train: Vec<Vec<f64>> = positive
        .iter()
        .filter(|item| item.session_index % 2 == 0)
        .map(|item| classifier_features(&item.bytes))
        .collect();
    let positive_test: Vec<Vec<f64>> = positive
        .iter()
        .filter(|item| item.session_index % 2 == 1)
        .map(|item| classifier_features(&item.bytes))
        .collect();
    let negative_train: Vec<Vec<f64>> = negative
        .iter()
        .filter(|item| item.session_index % 2 == 0)
        .map(|item| classifier_features(&item.bytes))
        .collect();
    let negative_test: Vec<Vec<f64>> = negative
        .iter()
        .filter(|item| item.session_index % 2 == 1)
        .map(|item| classifier_features(&item.bytes))
        .collect();
    let positive_centroid = centroid(&positive_train);
    let negative_centroid = centroid(&negative_train);
    let weight: Vec<f64> = positive_centroid
        .iter()
        .zip(&negative_centroid)
        .map(|(positive, negative)| positive - negative)
        .collect();
    let midpoint: Vec<f64> = positive_centroid
        .iter()
        .zip(&negative_centroid)
        .map(|(positive, negative)| (positive + negative) / 2.0)
        .collect();
    let score = |features: &[f64]| {
        features
            .iter()
            .zip(&midpoint)
            .zip(&weight)
            .map(|((value, center), weight)| (value - center) * weight)
            .sum::<f64>()
    };
    let positive_scores: Vec<_> = positive_test.iter().map(|item| score(item)).collect();
    let negative_scores: Vec<_> = negative_test.iter().map(|item| score(item)).collect();
    let auc = roc_auc(&positive_scores, &negative_scores);
    let (low, high) = auc_normal_interval(
        auc,
        positive_scores.len(),
        negative_scores.len(),
        2.241, // two-sided 95% CI with Bonferroni adjustment for two classifiers
    );
    ClassifierResult {
        comparison: comparison.to_owned(),
        classifier:
            "held-out linear nearest-centroid classifier over 16-bin byte histogram, bit balance, lag correlations, run ratio, and RLE proxy"
                .to_owned(),
        train_positive: positive_train.len(),
        train_negative: negative_train.len(),
        test_positive: positive_test.len(),
        test_negative: negative_test.len(),
        roc_auc: auc,
        approximate_95_ci_low: low,
        approximate_95_ci_high: high,
        multiple_testing_family: family_size,
        caveat:
            "AUC near 0.5 is failure to detect an obvious artifact, not evidence of computational indistinguishability."
                .to_owned(),
    }
}

fn classifier_features(bytes: &[u8]) -> Vec<f64> {
    let denominator = bytes.len().max(1) as f64;
    let mut features = vec![0.0; 16];
    for byte in bytes {
        features[(*byte as usize) / 16] += 1.0 / denominator;
    }
    let ones = bytes
        .iter()
        .map(|byte| byte.count_ones() as usize)
        .sum::<usize>();
    features.push(ones as f64 / (bytes.len().max(1) * 8) as f64);
    features.push(autocorrelation(bytes, 1));
    features.push(autocorrelation(bytes, 2));
    let transitions = bytes.windows(2).filter(|pair| pair[0] != pair[1]).count();
    features.push(transitions as f64 / bytes.len().saturating_sub(1).max(1) as f64);
    features.push(rle_proxy_ratio(bytes));
    features
}

fn centroid(features: &[Vec<f64>]) -> Vec<f64> {
    let dimensions = features.first().map(Vec::len).unwrap_or(20);
    let mut result = vec![0.0; dimensions];
    for row in features {
        for (target, value) in result.iter_mut().zip(row) {
            *target += *value;
        }
    }
    let denominator = features.len().max(1) as f64;
    for value in &mut result {
        *value /= denominator;
    }
    result
}

fn roc_auc(positive: &[f64], negative: &[f64]) -> f64 {
    if positive.is_empty() || negative.is_empty() {
        return 0.5;
    }
    let mut wins = 0.0;
    for positive_score in positive {
        for negative_score in negative {
            wins += if positive_score > negative_score {
                1.0
            } else if positive_score == negative_score {
                0.5
            } else {
                0.0
            };
        }
    }
    wins / (positive.len() * negative.len()) as f64
}

fn auc_normal_interval(auc: f64, positive: usize, negative: usize, z: f64) -> (f64, f64) {
    if positive == 0 || negative == 0 {
        return (0.0, 1.0);
    }
    let q1 = auc / (2.0 - auc);
    let q2 = 2.0 * auc * auc / (1.0 + auc);
    let variance = (auc * (1.0 - auc)
        + (positive.saturating_sub(1) as f64) * (q1 - auc * auc)
        + (negative.saturating_sub(1) as f64) * (q2 - auc * auc))
        / (positive * negative) as f64;
    let radius = z * variance.max(0.0).sqrt();
    ((auc - radius).max(0.0), (auc + radius).min(1.0))
}

fn autocorrelation(bytes: &[u8], lag: usize) -> f64 {
    if lag == 0 || bytes.len() <= lag {
        return 0.0;
    }
    let left = &bytes[..bytes.len() - lag];
    let right = &bytes[lag..];
    pearson_bytes(left, right)
}

fn pearson_bytes(left: &[u8], right: &[u8]) -> f64 {
    let length = left.len().min(right.len());
    if length < 2 {
        return 0.0;
    }
    let left = &left[..length];
    let right = &right[..length];
    let left_mean = left.iter().map(|value| *value as f64).sum::<f64>() / length as f64;
    let right_mean = right.iter().map(|value| *value as f64).sum::<f64>() / length as f64;
    let mut covariance = 0.0;
    let mut left_variance = 0.0;
    let mut right_variance = 0.0;
    for (left, right) in left.iter().zip(right) {
        let left_delta = *left as f64 - left_mean;
        let right_delta = *right as f64 - right_mean;
        covariance += left_delta * right_delta;
        left_variance += left_delta * left_delta;
        right_variance += right_delta * right_delta;
    }
    let denominator = (left_variance * right_variance).sqrt();
    if denominator == 0.0 {
        0.0
    } else {
        covariance / denominator
    }
}

fn rle_proxy_ratio(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut encoded = 0_usize;
    let mut index = 0;
    while index < bytes.len() {
        let mut run = 1;
        while index + run < bytes.len()
            && bytes[index + run] == bytes[index]
            && run < u8::MAX as usize
        {
            run += 1;
        }
        encoded += 2; // count plus byte
        index += run;
    }
    encoded as f64 / bytes.len() as f64
}

fn wilson_interval(successes: u64, total: u64, z: f64) -> (f64, f64) {
    if total == 0 {
        return (0.0, 1.0);
    }
    let n = total as f64;
    let p = successes as f64 / n;
    let denominator = 1.0 + z * z / n;
    let center = (p + z * z / (2.0 * n)) / denominator;
    let radius = z * ((p * (1.0 - p) / n + z * z / (4.0 * n * n)).sqrt()) / denominator;
    ((center - radius).max(0.0), (center + radius).min(1.0))
}

fn chi_square_upper_normal_approx(value: f64, degrees: f64) -> f64 {
    if degrees <= 0.0 {
        return 1.0;
    }
    let z = ((value / degrees).max(0.0).cbrt() - (1.0 - 2.0 / (9.0 * degrees)))
        / (2.0 / (9.0 * degrees)).sqrt();
    (1.0 - normal_cdf(z)).clamp(0.0, 1.0)
}

fn two_sided_normal_p(z: f64) -> f64 {
    (2.0 * (1.0 - normal_cdf(z.abs()))).clamp(0.0, 1.0)
}

fn normal_cdf(value: f64) -> f64 {
    // Abramowitz-Stegun 7.1.26 approximation.
    let sign = if value < 0.0 { -1.0 } else { 1.0 };
    let x = value.abs() / 2.0_f64.sqrt();
    let t = 1.0 / (1.0 + 0.327_591_1 * x);
    let polynomial =
        (((((1.061_405_429 * t - 1.453_152_027) * t) + 1.421_413_741) * t - 0.284_496_736) * t
            + 0.254_829_592)
            * t;
    let erf = sign * (1.0 - polynomial * (-x * x).exp());
    0.5 * (1.0 + erf)
}

fn run_performance_suite(
    options: &ConformanceOptions,
    repetitions: u32,
    operations_per_repetition: u32,
    writer: &mut ArtifactWriter,
) -> Result<Vec<PerformanceMeasurement>, EvaluationError> {
    let mut measurements = Vec::new();
    for repetition in 0..repetitions {
        let variant = "bd_fep_core_full_duplex";
        let seed = labeled_u64(
            options.session.deterministic_seed,
            &format!("performance:{variant}:{repetition}"),
        );
        let measurement = benchmark_bd_core(
            &options.session,
            repetition,
            operations_per_repetition,
            seed,
        )?;
        writer.performance.serialize(&measurement)?;
        measurements.push(measurement);
    }
    write_pretty_json(
        options.output_dir.join("performance_summary.json"),
        &measurements,
    )?;
    Ok(measurements)
}

/// Time the protocol state machines without evaluation-only coordinator
/// tracing.  One operation is a complete live epoch: both application inputs,
/// both scheduled sends, both receives, and both absorbing-close updates.
fn benchmark_bd_core(
    base: &SessionConfig,
    repetition: u32,
    operations: u32,
    seed: u64,
) -> Result<PerformanceMeasurement, EvaluationError> {
    const APPLICATION_A: usize = 600;
    const APPLICATION_B: usize = 500;

    let mut config = base.clone();
    config.deterministic_seed = seed;
    config.max_epochs = config.max_epochs.max(u64::from(operations) + 8);
    let keys = KeyMaterial::deterministic(seed);
    let mut endpoint_a = Endpoint::initialize(
        EndpointId::A,
        &config,
        &keys,
        labeled_seed32(seed, "bd-core/dummy-a"),
    )?;
    let mut endpoint_b = Endpoint::initialize(
        EndpointId::B,
        &config,
        &keys,
        labeled_seed32(seed, "bd-core/dummy-b"),
    )?;
    // Application payload construction is benchmark setup. The timed region
    // consumes the owned values through the real endpoint API.
    let workload = (0..operations)
        .map(|operation| {
            (
                deterministic_payload(
                    seed,
                    &format!("bd-core/application-a/{operation}"),
                    APPLICATION_A,
                ),
                deterministic_payload(
                    seed,
                    &format!("bd-core/application-b/{operation}"),
                    APPLICATION_B,
                ),
            )
        })
        .collect::<Vec<_>>();

    let before = process_observation();
    let started = Instant::now();
    let mut output = 0_u64;
    let mut delivered = 0_u64;
    for (operation, (payload_a, payload_b)) in workload.into_iter().enumerate() {
        let epoch = operation as u64 + 1;
        let send_a = endpoint_a.epoch_send(epoch, ApplicationInput::Data(black_box(payload_a)))?;
        let send_b = endpoint_b.epoch_send(epoch, ApplicationInput::Data(black_box(payload_b)))?;
        output = output
            .checked_add(send_a.bytes.len() as u64)
            .and_then(|value| value.checked_add(send_b.bytes.len() as u64))
            .ok_or_else(|| EvaluationError::Invariant("performance output overflow".to_owned()))?;

        let receive_b = endpoint_b.epoch_receive(epoch, black_box(&send_a.bytes))?;
        let receive_a = endpoint_a.epoch_receive(epoch, black_box(&send_b.bytes))?;
        delivered = delivered
            .checked_add(
                receive_a
                    .application_data
                    .iter()
                    .chain(receive_b.application_data.iter())
                    .map(|chunk| chunk.len() as u64)
                    .sum::<u64>(),
            )
            .ok_or_else(|| {
                EvaluationError::Invariant("performance delivery overflow".to_owned())
            })?;

        endpoint_a.apply_close_state_update(send_a.close || receive_a.close);
        endpoint_b.apply_close_state_update(send_b.close || receive_b.close);
    }
    let elapsed = started.elapsed();
    let after = process_observation();

    let expected_application = u64::from(operations)
        .checked_mul((APPLICATION_A + APPLICATION_B) as u64)
        .ok_or_else(|| {
            EvaluationError::Invariant("performance application-byte overflow".to_owned())
        })?;
    if delivered != expected_application {
        return Err(EvaluationError::Invariant(format!(
            "trace-free performance run delivered {delivered} bytes, expected {expected_application}"
        )));
    }
    if endpoint_a.instrumentation_snapshot().bad || endpoint_b.instrumentation_snapshot().bad {
        return Err(EvaluationError::Invariant(
            "trace-free performance run entered a bad endpoint state".to_owned(),
        ));
    }
    let expected_output = (1..=u64::from(operations)).try_fold(0_u64, |total, epoch| {
        let a = config.schedule.gamma(EndpointId::A, epoch).ok_or_else(|| {
            EvaluationError::Invariant(format!("missing A schedule at performance epoch {epoch}"))
        })? as u64;
        let b = config.schedule.gamma(EndpointId::B, epoch).ok_or_else(|| {
            EvaluationError::Invariant(format!("missing B schedule at performance epoch {epoch}"))
        })? as u64;
        total
            .checked_add(a)
            .and_then(|value| value.checked_add(b))
            .ok_or_else(|| EvaluationError::Invariant("performance schedule overflow".to_owned()))
    })?;
    if output != expected_output {
        return Err(EvaluationError::Invariant(format!(
            "trace-free performance run emitted {output} bytes, expected {expected_output}"
        )));
    }

    let final_a = endpoint_a.instrumentation_snapshot();
    let final_b = endpoint_b.instrumentation_snapshot();
    let queue = final_a
        .pending_lower_plaintext_bytes
        .saturating_add(final_a.pending_lower_ciphertext_bytes)
        .saturating_add(final_b.pending_lower_plaintext_bytes)
        .saturating_add(final_b.pending_lower_ciphertext_bytes) as u64;
    Ok(performance_measurement(
        "bd_fep_core_full_duplex",
        repetition,
        operations,
        delivered,
        output,
        elapsed,
        before,
        after,
        Some(queue),
        None,
        "Trace-free in-memory endpoint path: both sends, both receives, and close-state updates; excludes coordinator traces, assertions, networking, and wall-clock waiting."
            .to_owned(),
    ))
}

#[allow(clippy::too_many_arguments)]
fn performance_measurement(
    variant: &str,
    repetition: u32,
    operations: u32,
    useful_input_bytes: u64,
    protocol_output_bytes: u64,
    elapsed: std::time::Duration,
    before: (Option<u64>, Option<u64>),
    after: (Option<u64>, Option<u64>),
    final_queue_bytes: Option<u64>,
    close_delay_epochs: Option<u64>,
    note: String,
) -> PerformanceMeasurement {
    let elapsed_ns = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX).max(1);
    let seconds = elapsed.as_secs_f64().max(1e-12);
    PerformanceMeasurement {
        variant: variant.to_owned(),
        repetition,
        operations,
        useful_input_bytes,
        protocol_output_bytes,
        elapsed_ns,
        cpu_time_ms: match (before.0, after.0) {
            (Some(before), Some(after)) => Some(after.saturating_sub(before)),
            _ => None,
        },
        rss_before_bytes: before.1,
        rss_after_bytes: after.1,
        throughput_mib_per_second: protocol_output_bytes as f64 / (1024.0 * 1024.0) / seconds,
        goodput_mib_per_second: useful_input_bytes as f64 / (1024.0 * 1024.0) / seconds,
        cover_expansion: if useful_input_bytes == 0 {
            0.0
        } else {
            protocol_output_bytes as f64 / useful_input_bytes as f64
        },
        mean_operation_latency_ns: elapsed_ns as f64 / operations.max(1) as f64,
        final_queue_bytes,
        close_delay_epochs,
        note,
    }
}

fn process_observation() -> (Option<u64>, Option<u64>) {
    let Ok(pid) = get_current_pid() else {
        return (None, None);
    };
    let mut system = System::new_all();
    system.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
    system
        .process(pid)
        .map(|process| (Some(process.accumulated_cpu_time()), Some(process.memory())))
        .unwrap_or((None, None))
}

fn plot_exact_lengths(
    path: &Path,
    rows: &[(u64, usize, usize, Direction)],
) -> Result<(), EvaluationError> {
    let maximum = rows
        .iter()
        .flat_map(|(_, expected, actual, _)| [*expected, *actual])
        .max()
        .unwrap_or(1)
        .max(1) as u32;
    let root = SVGBackend::new(path, (900, 600)).into_drawing_area();
    root.fill(&WHITE).map_err(plot_error)?;
    let mut chart = ChartBuilder::on(&root)
        .caption(
            "BD-FEP API output: scheduled versus observed",
            ("sans-serif", 24),
        )
        .margin(20)
        .x_label_area_size(50)
        .y_label_area_size(60)
        .build_cartesian_2d(0_u32..maximum, 0_u32..maximum)
        .map_err(plot_error)?;
    chart
        .configure_mesh()
        .x_desc("scheduled bytes")
        .y_desc("observed BD-FEP API bytes")
        .draw()
        .map_err(plot_error)?;
    chart
        .draw_series(LineSeries::new(vec![(0, 0), (maximum, maximum)], &BLACK))
        .map_err(plot_error)?;
    chart
        .draw_series(rows.iter().map(|(_, expected, actual, direction)| {
            let color = match direction {
                Direction::AToB => BLUE.filled(),
                Direction::BToA => RED.filled(),
            };
            Circle::new((*expected as u32, *actual as u32), 3, color)
        }))
        .map_err(plot_error)?;
    root.present().map_err(plot_error)
}

fn plot_byte_frequencies(
    path: &Path,
    passive: &PassiveSuiteSummary,
) -> Result<(), EvaluationError> {
    let groups = [
        (&passive.data_a_to_b, &BLUE),
        (&passive.data_b_to_a, &RED),
        (&passive.dummy_a_to_b, &GREEN),
        (&passive.dummy_b_to_a, &MAGENTA),
    ];
    let maximum = groups
        .iter()
        .flat_map(|(statistics, _)| statistics.byte_counts.iter().copied())
        .max()
        .unwrap_or(1)
        .max(1);
    let root = SVGBackend::new(path, (1000, 600)).into_drawing_area();
    root.fill(&WHITE).map_err(plot_error)?;
    let mut chart = ChartBuilder::on(&root)
        .caption("Passive byte frequencies", ("sans-serif", 24))
        .margin(20)
        .x_label_area_size(50)
        .y_label_area_size(60)
        .build_cartesian_2d(0_u32..255_u32, 0_u64..maximum)
        .map_err(plot_error)?;
    chart
        .configure_mesh()
        .x_desc("byte value")
        .y_desc("count")
        .draw()
        .map_err(plot_error)?;
    for (statistics, color) in groups {
        chart
            .draw_series(LineSeries::new(
                statistics
                    .byte_counts
                    .iter()
                    .enumerate()
                    .map(|(byte, count)| (byte as u32, *count)),
                color,
            ))
            .map_err(plot_error)?;
    }
    root.present().map_err(plot_error)
}

fn plot_performance(
    path: &Path,
    measurements: &[PerformanceMeasurement],
) -> Result<(), EvaluationError> {
    let mut grouped = BTreeMap::<String, Vec<f64>>::new();
    for measurement in measurements {
        grouped
            .entry(measurement.variant.clone())
            .or_default()
            .push(measurement.goodput_mib_per_second);
    }
    let values: Vec<(String, f64)> = grouped
        .into_iter()
        .map(|(name, values)| {
            let mean = values.iter().sum::<f64>() / values.len().max(1) as f64;
            (name, mean)
        })
        .collect();
    let maximum = values
        .iter()
        .map(|(_, value)| *value)
        .fold(0.0_f64, f64::max)
        .max(1.0);
    let root = SVGBackend::new(path, (1000, 600)).into_drawing_area();
    root.fill(&WHITE).map_err(plot_error)?;
    let mut chart = ChartBuilder::on(&root)
        .caption("In-memory mean goodput", ("sans-serif", 24))
        .margin(20)
        .x_label_area_size(80)
        .y_label_area_size(70)
        .build_cartesian_2d(0_usize..values.len(), 0.0_f64..maximum * 1.1)
        .map_err(plot_error)?;
    chart
        .configure_mesh()
        .disable_x_mesh()
        .x_labels(values.len())
        .x_label_formatter(&|index| {
            values
                .get(*index)
                .map(|(name, _)| name.clone())
                .unwrap_or_default()
        })
        .y_desc("MiB/s useful input")
        .draw()
        .map_err(plot_error)?;
    chart
        .draw_series(values.iter().enumerate().map(|(index, (_, value))| {
            Rectangle::new([(index, 0.0), (index + 1, *value)], BLUE.filled())
        }))
        .map_err(plot_error)?;
    root.present().map_err(plot_error)
}

fn plot_error<E: std::fmt::Display>(error: E) -> EvaluationError {
    EvaluationError::Plot(error.to_string())
}

fn deterministic_payload(seed: u64, label: &str, length: usize) -> Vec<u8> {
    let mut output = Vec::with_capacity(length);
    let mut counter = 0_u64;
    while output.len() < length {
        let mut hash = Sha256::new();
        hash.update(b"BD-FEP evaluation payload v1");
        hash.update(seed.to_be_bytes());
        hash.update(label.as_bytes());
        hash.update(counter.to_be_bytes());
        let block = hash.finalize();
        output.extend_from_slice(&block[..(length - output.len()).min(block.len())]);
        counter = counter.wrapping_add(1);
    }
    output
}

fn labeled_u64(seed: u64, label: &str) -> u64 {
    let mut hash = Sha256::new();
    hash.update(b"BD-FEP evaluation seed v1");
    hash.update(seed.to_be_bytes());
    hash.update(label.as_bytes());
    u64::from_be_bytes(hash.finalize()[..8].try_into().unwrap())
}

fn labeled_seed32(seed: u64, label: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"BD-FEP evaluation 32-byte seed v1");
    hash.update(seed.to_be_bytes());
    hash.update(label.as_bytes());
    hash.finalize().into()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn reproducible_run_id(
    options: &ConformanceOptions,
    descriptors: &[ScenarioDescriptor],
) -> Result<String, EvaluationError> {
    let mut hash = Sha256::new();
    hash.update(b"BD-FEP evaluation run id v1");
    hash.update(serde_json::to_vec(options)?);
    hash.update(serde_json::to_vec(descriptors)?);
    Ok(format!("bd-fep-{}", &hex::encode(hash.finalize())[..16]))
}

fn environment_manifest() -> Value {
    let rustc = Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned());
    json!({
        "os": std::env::consts::OS,
        "architecture": std::env::consts::ARCH,
        "family": std::env::consts::FAMILY,
        "rustc": rustc,
        "package_version": env!("CARGO_PKG_VERSION"),
        "logical_cpus": std::thread::available_parallelism().ok().map(|value| value.get()),
        "system_name": System::name(),
        "system_os_version": System::os_version(),
        "kernel_version": System::kernel_version(),
        "host_name": System::host_name(),
    })
}

pub fn executable_source_tree_sha256(root: &Path) -> Result<Option<String>, EvaluationError> {
    if !root.exists() {
        return Ok(None);
    }
    let mut files = Vec::new();
    for directory in ["src", "tests", "benches"] {
        let path = root.join(directory);
        if path.exists() {
            collect_files(&path, &mut files)?;
        }
    }
    let evaluation_dir = root.join("evaluation");
    if evaluation_dir.exists() {
        for entry in fs::read_dir(evaluation_dir)? {
            let path = entry?.path();
            if path.is_file()
                && path
                    .extension()
                    .is_some_and(|extension| extension == "json")
            {
                files.push(path);
            }
        }
    }
    for filename in [
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "tools/cargo-msvc.cmd",
    ] {
        let path = root.join(filename);
        if path.is_file() {
            files.push(path);
        }
    }
    files.sort_by_key(|path| {
        path.strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/")
    });
    let mut hash = Sha256::new();
    hash.update(b"BD-FEP source tree v1");
    for path in files {
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        hash.update((relative.len() as u64).to_be_bytes());
        hash.update(relative.as_bytes());
        let bytes = fs::read(&path)?;
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    Ok(Some(hex::encode(hash.finalize())))
}

fn collect_files(directory: &Path, files: &mut Vec<PathBuf>) -> Result<(), EvaluationError> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, files)?;
        } else if path.is_file() {
            files.push(path);
        }
    }
    Ok(())
}

fn artifact_hashes(output_dir: &Path) -> Result<BTreeMap<String, String>, EvaluationError> {
    let mut files = Vec::new();
    collect_files(output_dir, &mut files)?;
    files.sort();
    let mut hashes = BTreeMap::new();
    for path in files {
        let relative = path
            .strip_prefix(output_dir)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if relative == "manifest.json" || relative == "summary.json" {
            continue;
        }
        let mut reader = BufReader::new(File::open(&path)?);
        let mut hash = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hash.update(&buffer[..read]);
        }
        hashes.insert(relative, hex::encode(hash.finalize()));
    }
    Ok(hashes)
}

fn artifact_total_bytes(output_dir: &Path) -> Result<u64, EvaluationError> {
    let mut files = Vec::new();
    collect_files(output_dir, &mut files)?;
    let mut total = 0_u64;
    for path in files {
        let relative = path
            .strip_prefix(output_dir)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if relative == "manifest.json" || relative == "summary.json" {
            continue;
        }
        total = total.saturating_add(fs::metadata(path)?.len());
    }
    Ok(total)
}

fn count_jsonl_lines(path: &Path) -> Result<u64, EvaluationError> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut buffer = [0_u8; 64 * 1024];
    let mut lines = 0_u64;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        lines += buffer[..read].iter().filter(|byte| **byte == b'\n').count() as u64;
    }
    Ok(lines)
}

fn write_pretty_json<T: Serialize>(path: PathBuf, value: &T) -> Result<(), EvaluationError> {
    let mut writer = BufWriter::new(File::create(path)?);
    serde_json::to_writer_pretty(&mut writer, value)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

#[derive(Debug, Error)]
pub enum EvaluationError {
    #[error("invalid evaluation options: {0}")]
    InvalidOptions(String),
    #[error("evaluation invariant violation: {0}")]
    Invariant(String),
    #[error("plotting failed: {0}")]
    Plot(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Csv(#[from] csv::Error),
    #[error(transparent)]
    Coordinator(#[from] CoordinatorError),
    #[error(transparent)]
    Endpoint(#[from] EndpointError),
    #[error(transparent)]
    Lower(#[from] LowerError),
    #[error(transparent)]
    Crypto(#[from] crate::crypto::CryptoError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_matrix_is_bounded_and_balances_active_targets() {
        let options = ConformanceOptions::default();
        let cases = scenario_matrix(&options);
        let active: Vec<_> = cases
            .iter()
            .filter(|case| matches!(case, ScenarioCase::Active { .. }))
            .collect();
        assert_eq!(active.len(), 12);
        assert!(active.iter().all(|case| {
            case.descriptor(DEFAULT_ACTIVE_REPETITIONS).repetitions == DEFAULT_ACTIVE_REPETITIONS
        }));
        let targets: Vec<_> = (0..DEFAULT_ACTIVE_REPETITIONS)
            .map(target_for_repetition)
            .collect();
        assert_eq!(
            targets
                .iter()
                .filter(|target| **target == MutationTarget::AToB)
                .count(),
            10
        );
        assert_eq!(
            targets
                .iter()
                .filter(|target| **target == MutationTarget::BToA)
                .count(),
            10
        );
        assert_eq!(
            targets
                .iter()
                .filter(|target| **target == MutationTarget::Both)
                .count(),
            10
        );
        // The full matrix is intentionally representative rather than a
        // mutation x target x offset Cartesian explosion.
        assert!(cases.len() < 150);
    }

    #[test]
    fn classifier_split_holds_out_whole_sessions() {
        let observations = (0..4)
            .map(|session_index| PassiveObservation {
                class: "data",
                session_index,
                epoch: 1,
                direction: Direction::AToB,
                session_seed: session_index as u64,
                bytes: vec![session_index as u8; 64],
            })
            .collect::<Vec<_>>();
        let result = held_out_classifier("unit", &observations, &observations, 2);
        assert_eq!(result.train_positive, 2);
        assert_eq!(result.test_positive, 2);
        assert_eq!(result.train_negative, 2);
        assert_eq!(result.test_negative, 2);
        assert_eq!(result.roc_auc, 0.5);
    }

    #[test]
    fn trace_free_performance_path_has_exact_accounting() {
        let operations = 8;
        let measurement =
            benchmark_bd_core(&SessionConfig::default(), 0, operations, 0x7065_7266).unwrap();
        assert_eq!(measurement.variant, "bd_fep_core_full_duplex");
        assert_eq!(measurement.operations, operations);
        assert_eq!(measurement.useful_input_bytes, 8_800);
        assert_eq!(measurement.protocol_output_bytes, 17_600);
        assert_eq!(measurement.cover_expansion, 2.0);
        assert_eq!(measurement.final_queue_bytes, Some(0));
    }

    #[test]
    fn quick_conformance_writes_auditable_artifacts() {
        let unique = format!(
            "bd-fep-evaluation-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let output = std::env::temp_dir().join(unique);
        let mut options = ConformanceOptions::quick(&output);
        options.retain_complete_epoch_traces = false;
        options.passive_sessions = 2;
        options.passive_epochs_per_session = 2;
        let summary = run_conformance(&options).unwrap();
        assert_eq!(summary.integrity_failures, 0);
        assert_eq!(summary.conformance_failures, 0);
        assert_eq!(summary.assertions_failed, 0);
        for path in [
            "manifest.json",
            "summary.json",
            "trace_digests.jsonl",
            "mutation_plans.jsonl",
            "transcripts.jsonl",
            "semantic_probes.jsonl",
            "raw_measurements.csv",
            "assertion_results.csv",
            "passive_summary.json",
            "plots/exact_lengths.svg",
            "plots/passive_byte_frequencies.svg",
        ] {
            assert!(output.join(path).is_file(), "missing {path}");
        }
        assert_eq!(
            summary.artifact_bytes,
            artifact_total_bytes(&output).unwrap(),
            "reported artifact bytes must exactly cover the immutable hashed payload"
        );
        fs::remove_dir_all(output).unwrap();
    }
}
