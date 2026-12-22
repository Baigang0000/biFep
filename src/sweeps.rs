//! Parameter-sweep experiments for the paper evaluation.
//!
//! These sweeps reuse the deterministic logical coordinator and datagram
//! endpoints. They are implementation diagnostics: wall-clock numbers describe
//! this host, while epoch-level close outcomes are deterministic protocol
//! behavior.

use std::fs::{self, File};
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::config::{ByteSchedule, EndpointId, SessionConfig};
use crate::coordinator::{EpochCoordinator, EpochInput};
use crate::datagram::{DatagramEndpoint, DatagramKeyMaterial};
use crate::endpoint::ApplicationInput;
use crate::evaluation::{EXECUTABLE_SOURCE_HASH_SCOPE, executable_source_tree_sha256};
use crate::mitm::BidirectionalMitmConfig;

#[derive(Clone, Debug)]
pub struct SweepOptions {
    pub session: SessionConfig,
    pub output_dir: PathBuf,
    /// Timed repetitions per configuration point.
    pub repetitions: u32,
    /// Epochs per repetition for the stream sweeps.
    pub epochs_per_repetition: u32,
}

impl SweepOptions {
    pub fn full(session: SessionConfig, output_dir: PathBuf) -> Self {
        Self {
            session,
            output_dir,
            repetitions: 10,
            epochs_per_repetition: 256,
        }
    }

    pub fn quick(session: SessionConfig, output_dir: PathBuf) -> Self {
        Self {
            session,
            output_dir,
            repetitions: 2,
            epochs_per_repetition: 16,
        }
    }
}

/// One measured stream configuration point, aggregated over repetitions.
#[derive(Clone, Debug, Serialize)]
pub struct StreamSweepPoint {
    pub label: String,
    pub gamma_a: usize,
    pub gamma_b: usize,
    pub app_bytes_a_per_epoch: usize,
    pub app_bytes_b_per_epoch: usize,
    pub offered_load_fraction: f64,
    pub repetitions: u32,
    pub epochs_per_repetition: u32,
    pub protocol_output_bytes_per_epoch: u64,
    pub delivered_app_bytes_total: u64,
    pub offered_app_bytes_total: u64,
    pub cover_expansion: Option<f64>,
    pub median_goodput_mib_s: f64,
    pub median_throughput_mib_s: f64,
    pub median_epoch_latency_us: f64,
    pub p95_epoch_latency_us: f64,
    pub max_final_queue_bytes: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DatagramLossPoint {
    pub pattern: String,
    /// Public linger depth `L` used for this point: a ready endpoint keeps
    /// its schedule through `L` permitted close epochs before closing.
    pub linger_close_epochs: u64,
    pub dropped_epochs_a_to_b: Vec<u64>,
    pub dropped_epochs_b_to_a: Vec<u64>,
    pub close_request_epoch: u64,
    pub first_visible_close_a: Option<u64>,
    pub first_visible_close_b: Option<u64>,
    pub both_closed_by_bound: bool,
}

/// One paired trial comparing the naive two-unidirectional-FEP composition
/// against the BD-FEP construction on the same staggered close workload.
#[derive(Clone, Debug, Serialize)]
pub struct NaiveComparisonPoint {
    pub trial: String,
    pub requester_close_epoch: u64,
    pub responder_close_epoch: u64,
    /// First epoch with zero emitted bytes per direction, naive composition.
    pub naive_silence_a_to_b: Option<u64>,
    pub naive_silence_b_to_a: Option<u64>,
    /// First epoch with zero emitted bytes per direction, BD-FEP.
    pub bd_silence_a_to_b: Option<u64>,
    pub bd_silence_b_to_a: Option<u64>,
    /// Passive distinguisher: directions fall silent in different epochs.
    pub naive_distinguisher_success: bool,
    pub bd_distinguisher_success: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct SweepSummary {
    pub schema_version: u32,
    pub source_sha256: Option<String>,
    pub source_hash_scope: &'static str,
    pub load_sweep: Vec<StreamSweepPoint>,
    pub schedule_sweep: Vec<StreamSweepPoint>,
    pub datagram_close_loss: Vec<DatagramLossPoint>,
    pub naive_comparison: Vec<NaiveComparisonPoint>,
    pub assertions_total: u64,
    pub assertions_failed: u64,
    pub failures: Vec<String>,
    pub interpretation: &'static str,
}

#[derive(Default)]
struct Assertions {
    total: u64,
    failures: Vec<String>,
}

impl Assertions {
    fn check(&mut self, name: impl Into<String>, condition: bool) {
        self.total += 1;
        if !condition {
            self.failures.push(name.into());
        }
    }
}

pub fn run_sweeps(options: &SweepOptions) -> Result<SweepSummary, SweepError> {
    options
        .session
        .validate()
        .map_err(|error| SweepError::Configuration(error.to_string()))?;
    fs::create_dir_all(&options.output_dir)?;
    let mut assertions = Assertions::default();

    let load_sweep = run_load_sweep(options, &mut assertions)?;
    let schedule_sweep = run_schedule_sweep(options, &mut assertions)?;
    let datagram_close_loss = run_datagram_close_loss_sweep(&options.session, &mut assertions)?;
    let naive_comparison = run_naive_comparison(&options.session, &mut assertions)?;

    let source_sha256 = executable_source_tree_sha256(Path::new("."))
        .map_err(|error| SweepError::Evaluation(error.to_string()))?;
    let summary = SweepSummary {
        schema_version: 1,
        source_sha256,
        source_hash_scope: EXECUTABLE_SOURCE_HASH_SCOPE,
        load_sweep,
        schedule_sweep,
        datagram_close_loss,
        naive_comparison,
        assertions_total: assertions.total,
        assertions_failed: assertions.failures.len() as u64,
        failures: assertions.failures.clone(),
        interpretation: "Single-host implementation diagnostics over the logical coordinator; \
                         epoch-level close outcomes are deterministic protocol behavior.",
    };
    write_json(options.output_dir.join("summary.json"), &summary)?;
    write_stream_csv(
        options.output_dir.join("load_sweep.csv"),
        &summary.load_sweep,
    )?;
    write_stream_csv(
        options.output_dir.join("schedule_sweep.csv"),
        &summary.schedule_sweep,
    )?;
    write_loss_csv(
        options.output_dir.join("datagram_close_loss.csv"),
        &summary.datagram_close_loss,
    )?;
    Ok(summary)
}

/// Fixed default schedule; sweep offered application load from idle to the
/// highest sustainable per-epoch input.
fn run_load_sweep(
    options: &SweepOptions,
    assertions: &mut Assertions,
) -> Result<Vec<StreamSweepPoint>, SweepError> {
    let mut points = Vec::new();
    // Per-epoch application inputs (A, B). The default schedule is 1200/1000
    // ciphertext bytes per epoch. The largest pair keeps the steady-state
    // wrapper+lower overhead within the schedule so queues stay bounded.
    let loads: [(usize, usize); 10] = [
        (0, 0),
        (150, 125),
        (300, 250),
        (450, 375),
        (600, 500),
        (750, 625),
        (900, 750),
        (1000, 850),
        (1050, 875),
        (1100, 930),
    ];
    for (app_a, app_b) in loads {
        let label = format!("load_{app_a}_{app_b}");
        let point = measure_stream_point(
            &options.session,
            &label,
            None,
            app_a,
            app_b,
            options.repetitions,
            options.epochs_per_repetition,
            assertions,
        )?;
        points.push(point);
    }
    Ok(points)
}

/// Symmetric schedule sweep at 50% offered load.
fn run_schedule_sweep(
    options: &SweepOptions,
    assertions: &mut Assertions,
) -> Result<Vec<StreamSweepPoint>, SweepError> {
    let mut points = Vec::new();
    for gamma in [200_usize, 400, 800, 1600, 3200, 6400, 12800] {
        let app = gamma / 2;
        let label = format!("gamma_{gamma}");
        let point = measure_stream_point(
            &options.session,
            &label,
            Some(gamma),
            app,
            app,
            options.repetitions,
            options.epochs_per_repetition,
            assertions,
        )?;
        points.push(point);
    }
    Ok(points)
}

#[allow(clippy::too_many_arguments)]
fn measure_stream_point(
    base: &SessionConfig,
    label: &str,
    symmetric_gamma: Option<usize>,
    app_a: usize,
    app_b: usize,
    repetitions: u32,
    epochs: u32,
    assertions: &mut Assertions,
) -> Result<StreamSweepPoint, SweepError> {
    let mut config = base.clone();
    config.max_epochs = config.max_epochs.max(u64::from(epochs) + 8);
    if let Some(gamma) = symmetric_gamma {
        config.schedule.gamma_a = ByteSchedule::Constant { bytes: gamma };
        config.schedule.gamma_b = ByteSchedule::Constant { bytes: gamma };
    }
    let gamma_a = config
        .schedule
        .gamma_a
        .at(1)
        .expect("constant schedule is total");
    let gamma_b = config
        .schedule
        .gamma_b
        .at(1)
        .expect("constant schedule is total");

    let mut goodputs = Vec::with_capacity(repetitions as usize);
    let mut throughputs = Vec::with_capacity(repetitions as usize);
    let mut epoch_latencies_us = Vec::new();
    let mut protocol_output_total = 0_u64;
    let mut delivered_total = 0_u64;
    let mut offered_total = 0_u64;
    let mut max_final_queue = 0_u64;

    for repetition in 0..repetitions {
        let mut trial_config = config.clone();
        trial_config.deterministic_seed = labeled_u64(
            config.deterministic_seed,
            &format!("sweep:{label}:{repetition}"),
        );
        let mut coordinator =
            EpochCoordinator::new(trial_config.clone(), BidirectionalMitmConfig::default())
                .map_err(|error| SweepError::Evaluation(error.to_string()))?;
        let mut output_bytes = 0_u64;
        let mut delivered = 0_u64;
        let mut offered = 0_u64;
        let started = Instant::now();
        for epoch_index in 1..=u64::from(epochs) {
            let input = if app_a == 0 && app_b == 0 {
                EpochInput::idle()
            } else {
                offered += (app_a + app_b) as u64;
                EpochInput::new(
                    ApplicationInput::Data(deterministic_payload(
                        trial_config.deterministic_seed,
                        &format!("sweep/a/{epoch_index}"),
                        app_a,
                    )),
                    ApplicationInput::Data(deterministic_payload(
                        trial_config.deterministic_seed,
                        &format!("sweep/b/{epoch_index}"),
                        app_b,
                    )),
                )
            };
            let epoch_started = Instant::now();
            let trace = coordinator
                .run_epoch(input)
                .map_err(|error| SweepError::Evaluation(error.to_string()))?;
            epoch_latencies_us.push(epoch_started.elapsed().as_secs_f64() * 1e6);
            output_bytes += trace.a_to_b.bd_fep_api_output_bytes() as u64
                + trace.b_to_a.bd_fep_api_output_bytes() as u64;
            delivered += trace
                .endpoint_a
                .receive
                .application_data_chunks
                .iter()
                .chain(trace.endpoint_b.receive.application_data_chunks.iter())
                .map(|chunk| chunk.len() as u64)
                .sum::<u64>();
        }
        let elapsed = started.elapsed().as_secs_f64().max(1e-12);
        let snapshot_a = coordinator.endpoint_snapshot(EndpointId::A);
        let snapshot_b = coordinator.endpoint_snapshot(EndpointId::B);
        let final_queue = (snapshot_a.pending_lower_plaintext_bytes
            + snapshot_a.pending_lower_ciphertext_bytes
            + snapshot_b.pending_lower_plaintext_bytes
            + snapshot_b.pending_lower_ciphertext_bytes) as u64;
        max_final_queue = max_final_queue.max(final_queue);
        protocol_output_total += output_bytes;
        delivered_total += delivered;
        offered_total += offered;
        goodputs.push(delivered as f64 / (1024.0 * 1024.0) / elapsed);
        throughputs.push(output_bytes as f64 / (1024.0 * 1024.0) / elapsed);

        assertions.check(
            format!("{label}_exact_schedule_output_{repetition}"),
            output_bytes == (gamma_a as u64 + gamma_b as u64) * u64::from(epochs),
        );
    }

    // Steady state requires that the sender queue does not grow without bound.
    // One trailing epoch of latency is permitted, so allow at most two epochs
    // of application input to remain queued at the end of the run.
    let queue_bound = (2 * (app_a + app_b + 128)) as u64;
    assertions.check(
        format!("{label}_bounded_final_queue"),
        max_final_queue <= queue_bound,
    );

    goodputs.sort_by(f64::total_cmp);
    throughputs.sort_by(f64::total_cmp);
    epoch_latencies_us.sort_by(f64::total_cmp);
    let expansion = if delivered_total == 0 {
        None
    } else {
        Some(protocol_output_total as f64 / delivered_total as f64)
    };
    Ok(StreamSweepPoint {
        label: label.to_owned(),
        gamma_a,
        gamma_b,
        app_bytes_a_per_epoch: app_a,
        app_bytes_b_per_epoch: app_b,
        offered_load_fraction: (app_a + app_b) as f64 / (gamma_a + gamma_b) as f64,
        repetitions,
        epochs_per_repetition: epochs,
        protocol_output_bytes_per_epoch: (gamma_a + gamma_b) as u64,
        delivered_app_bytes_total: delivered_total,
        offered_app_bytes_total: offered_total,
        cover_expansion: expansion,
        median_goodput_mib_s: percentile_f64(&goodputs, 50),
        median_throughput_mib_s: percentile_f64(&throughputs, 50),
        median_epoch_latency_us: percentile_f64(&epoch_latencies_us, 50),
        p95_epoch_latency_us: percentile_f64(&epoch_latencies_us, 95),
        max_final_queue_bytes: max_final_queue,
    })
}

/// Deterministic close-under-loss sweep for the datagram construction.
///
/// Both endpoints request close at epoch 2. The adversary drops every
/// FIN-bearing semantic datagram in the listed epochs of each direction. The
/// recorded outcome is the first epoch at which each endpoint reports visible
/// close. Every pattern runs under linger depths `L` in 0..=3: depth 0
/// closes at the first permitted bucket at or after readiness and exhibits
/// the one-sided ACK-loss stall; each deeper setting keeps a ready endpoint
/// on schedule, retransmitting FIN/ACK, through one further permitted
/// bucket, repairing the stall and shifting every close by one bucket.
fn run_datagram_close_loss_sweep(
    baseline: &SessionConfig,
    assertions: &mut Assertions,
) -> Result<Vec<DatagramLossPoint>, SweepError> {
    let mut points = Vec::new();
    const CLOSE_REQUEST_EPOCH: u64 = 2;
    const MAX_EPOCH: u64 = 32;
    const LINGER_DEPTHS: [u64; 4] = [0, 1, 2, 3];

    // Symmetric loss: drop the first `k` close-bearing datagrams in both
    // directions; one-sided loss in the A-to-B direction only; and ACK-phase
    // loss that drops B-to-A datagrams only after the FIN exchange, which can
    // leave the two endpoints ready in different public buckets.
    let mut patterns: Vec<(String, Vec<u64>, Vec<u64>)> = Vec::new();
    for k in 0..=6_u64 {
        let dropped: Vec<u64> = (CLOSE_REQUEST_EPOCH..CLOSE_REQUEST_EPOCH + k).collect();
        patterns.push((format!("symmetric_{k}"), dropped.clone(), dropped));
    }
    for k in 1..=6_u64 {
        let dropped: Vec<u64> = (CLOSE_REQUEST_EPOCH..CLOSE_REQUEST_EPOCH + k).collect();
        patterns.push((format!("one_sided_{k}"), dropped, Vec::new()));
    }
    for k in 1..=6_u64 {
        let dropped: Vec<u64> = (CLOSE_REQUEST_EPOCH + 1..CLOSE_REQUEST_EPOCH + 1 + k).collect();
        patterns.push((format!("ack_loss_{k}"), Vec::new(), dropped));
    }

    for linger in LINGER_DEPTHS {
        for (pattern, drop_a_to_b, drop_b_to_a) in patterns.clone() {
            let mut config = baseline.clone();
            config.max_epochs = MAX_EPOCH;
            config.schedule.datagram_linger_close_epochs = linger;
            let keys = DatagramKeyMaterial::deterministic(
                0xC1_05E0 ^ hash_label(&format!("{pattern}_linger{linger}")),
            );
            let mut a = DatagramEndpoint::initialize(EndpointId::A, &config, &keys, [0xA5; 32])
                .map_err(|error| SweepError::Evaluation(error.to_string()))?;
            let mut b = DatagramEndpoint::initialize(EndpointId::B, &config, &keys, [0xB5; 32])
                .map_err(|error| SweepError::Evaluation(error.to_string()))?;
            let mut first_a = None;
            let mut first_b = None;
            for epoch in 1..=MAX_EPOCH {
                let input = if epoch == CLOSE_REQUEST_EPOCH {
                    ApplicationInput::CloseRequest
                } else {
                    ApplicationInput::NoData
                };
                let a_send = a
                    .epoch_send(epoch, input.clone())
                    .map_err(|error| SweepError::Evaluation(error.to_string()))?;
                let b_send = b
                    .epoch_send(epoch, input)
                    .map_err(|error| SweepError::Evaluation(error.to_string()))?;
                let a_to_b: &[u8] = if drop_a_to_b.contains(&epoch) {
                    &[]
                } else {
                    &a_send.bytes
                };
                let b_to_a: &[u8] = if drop_b_to_a.contains(&epoch) {
                    &[]
                } else {
                    &b_send.bytes
                };
                let b_receive = b
                    .epoch_receive(epoch, a_to_b)
                    .map_err(|error| SweepError::Evaluation(error.to_string()))?;
                let a_receive = a
                    .epoch_receive(epoch, b_to_a)
                    .map_err(|error| SweepError::Evaluation(error.to_string()))?;
                let close_a = a_send.close || a_receive.close;
                let close_b = b_send.close || b_receive.close;
                if close_a && first_a.is_none() {
                    first_a = Some(epoch);
                }
                if close_b && first_b.is_none() {
                    first_b = Some(epoch);
                }
                a.apply_close_state_update(close_a);
                b.apply_close_state_update(close_b);
            }
            let label = format!("{pattern}_linger{linger}");
            // Safety: every reported close must land in a public bucket at or
            // after the close request.
            for (name, first) in [("a", first_a), ("b", first_b)] {
                if let Some(epoch) = first {
                    assertions.check(
                        format!("close_loss_{label}_{name}_in_public_bucket"),
                        baseline.schedule.close_allowed(epoch) && epoch >= CLOSE_REQUEST_EPOCH,
                    );
                }
            }
            // Liveness: FIN-phase loss only delays close. ACK-phase loss
            // strands the unacknowledged endpoint exactly when the drop
            // window covers every ACK-bearing epoch the acknowledged
            // endpoint emits before falling silent, i.e. epochs 3 through
            // its close epoch; lingering widens that window by one public
            // bucket, so only the widest tested pattern still stalls.
            if pattern.starts_with("ack_loss") {
                assertions.check(
                    format!("close_loss_{label}_acknowledged_endpoint_closes"),
                    first_b.is_some(),
                );
                let window_end = drop_b_to_a.iter().copied().max().unwrap_or(0);
                let expected_stall =
                    first_b.is_some_and(|close_epoch| window_end >= close_epoch);
                assertions.check(
                    format!("close_loss_{label}_stall_iff_window_covers_acks"),
                    first_a.is_none() == expected_stall,
                );
            } else {
                assertions.check(
                    format!("close_loss_{label}_eventually_closes"),
                    first_a.is_some() && first_b.is_some(),
                );
            }
            points.push(DatagramLossPoint {
                pattern,
                linger_close_epochs: linger,
                dropped_epochs_a_to_b: drop_a_to_b,
                dropped_epochs_b_to_a: drop_b_to_a,
                close_request_epoch: CLOSE_REQUEST_EPOCH,
                first_visible_close_a: first_a,
                first_visible_close_b: first_b,
                both_closed_by_bound: first_a.is_some() && first_b.is_some(),
            });
        }
    }
    Ok(points)
}

/// Minimal scheduled sender over the real inner (unidirectional) FEP, with
/// the naive close policy: once the local application half-closes and the
/// queued plaintext has drained, the direction simply stops emitting. This is
/// the strawman "two independent unidirectional FEPs" composition.
struct NaiveDirection {
    key: [u8; 32],
    params: crate::config::ProtocolParams,
    record: u64,
    plaintext: Vec<u8>,
    ciphertext: Vec<u8>,
    closed: bool,
}

impl NaiveDirection {
    fn new(key: [u8; 32], params: crate::config::ProtocolParams) -> Self {
        Self {
            key,
            params,
            record: 0,
            plaintext: Vec::new(),
            ciphertext: Vec::new(),
            closed: false,
        }
    }

    fn write(&mut self, data: &[u8]) {
        self.plaintext.extend_from_slice(data);
    }

    fn half_close(&mut self) {
        self.closed = true;
    }

    /// Emit up to `scheduled` bytes. While open, deficits are filled with the
    /// inner FEP's own padding records (its only cover mechanism); after the
    /// half-close, only queued data drains and the direction then goes silent.
    fn epoch_send(&mut self, scheduled: usize) -> Result<Vec<u8>, SweepError> {
        loop {
            if self.ciphertext.len() >= scheduled {
                break;
            }
            if self.plaintext.is_empty() {
                if self.closed {
                    break;
                }
                // Inner-FEP cover: a padding-only record sized to the deficit.
                let deficit = scheduled - self.ciphertext.len();
                let body = deficit
                    .saturating_sub(self.params.c_enc)
                    .clamp(1, self.params.b_rec);
                self.plaintext = vec![0_u8; body];
            }
            let take = self.plaintext.len().min(self.params.b_rec);
            let body: Vec<u8> = self.plaintext.drain(..take).collect();
            let record = crate::lower::encrypt_record(&self.key, self.record, &body, &self.params)
                .map_err(|error| SweepError::Evaluation(error.to_string()))?;
            self.record += 1;
            self.ciphertext.extend_from_slice(&record);
        }
        let take = self.ciphertext.len().min(scheduled);
        Ok(self.ciphertext.drain(..take).collect())
    }
}

/// Compare the naive composition against BD-FEP on (i) a passive staggered
/// request--response close workload and (ii) an active echo probe in which
/// the adversary corrupts one request epoch and watches the response
/// direction. Outputs are per-epoch emitted byte counts; the distinguisher
/// succeeds if the two directions fall silent in different epochs.
fn run_naive_comparison(
    baseline: &SessionConfig,
    assertions: &mut Assertions,
) -> Result<Vec<NaiveComparisonPoint>, SweepError> {
    const MAX_EPOCH: u64 = 12;
    const REQ_CLOSE: u64 = 2;
    const RESP_CLOSE: u64 = 6;
    let mut points = Vec::new();

    for trial_index in 0..3_u32 {
        let seed = labeled_u64(
            baseline.deterministic_seed,
            &format!("naive-comparison/{trial_index}"),
        );

        // --- Naive composition: two independent inner-FEP channels. ---
        let keys = crate::crypto::KeyMaterial::deterministic(seed);
        let mut naive_ab = NaiveDirection::new(keys.a_to_b.lower, baseline.protocol.clone());
        let mut naive_ba = NaiveDirection::new(keys.b_to_a.lower, baseline.protocol.clone());
        let mut naive_bytes_ab = Vec::new();
        let mut naive_bytes_ba = Vec::new();
        for epoch in 1..=MAX_EPOCH {
            if epoch < REQ_CLOSE {
                naive_ab.write(&deterministic_payload(seed, &format!("req/{epoch}"), 600));
            }
            if epoch == REQ_CLOSE {
                naive_ab.half_close();
            }
            if epoch < RESP_CLOSE {
                naive_ba.write(&deterministic_payload(seed, &format!("resp/{epoch}"), 500));
            }
            if epoch == RESP_CLOSE {
                naive_ba.half_close();
            }
            let gamma_a = baseline.schedule.gamma_a.at(epoch).unwrap_or(0);
            let gamma_b = baseline.schedule.gamma_b.at(epoch).unwrap_or(0);
            naive_bytes_ab.push(naive_ab.epoch_send(gamma_a)?.len() as u64);
            naive_bytes_ba.push(naive_ba.epoch_send(gamma_b)?.len() as u64);
        }

        // --- BD-FEP on the same workload. ---
        let mut config = baseline.clone();
        config.max_epochs = config.max_epochs.max(MAX_EPOCH);
        config.deterministic_seed = seed;
        let mut coordinator =
            EpochCoordinator::new(config.clone(), BidirectionalMitmConfig::default())
                .map_err(|error| SweepError::Evaluation(error.to_string()))?;
        let mut bd_bytes_ab = Vec::new();
        let mut bd_bytes_ba = Vec::new();
        for epoch in 1..=MAX_EPOCH {
            let input_a = if epoch < REQ_CLOSE {
                ApplicationInput::Data(deterministic_payload(seed, &format!("req/{epoch}"), 600))
            } else if epoch == REQ_CLOSE {
                ApplicationInput::CloseRequest
            } else {
                ApplicationInput::NoData
            };
            let input_b = if epoch < RESP_CLOSE {
                ApplicationInput::Data(deterministic_payload(seed, &format!("resp/{epoch}"), 500))
            } else if epoch == RESP_CLOSE {
                ApplicationInput::CloseRequest
            } else {
                ApplicationInput::NoData
            };
            let trace = coordinator
                .run_epoch(EpochInput::new(input_a, input_b))
                .map_err(|error| SweepError::Evaluation(error.to_string()))?;
            bd_bytes_ab.push(trace.a_to_b.bd_fep_api_output_bytes() as u64);
            bd_bytes_ba.push(trace.b_to_a.bd_fep_api_output_bytes() as u64);
        }

        let silence = |series: &[u64]| -> Option<u64> {
            series
                .iter()
                .position(|bytes| *bytes == 0)
                .map(|index| index as u64 + 1)
        };
        let naive_silence_ab = silence(&naive_bytes_ab);
        let naive_silence_ba = silence(&naive_bytes_ba);
        let bd_silence_ab = silence(&bd_bytes_ab);
        let bd_silence_ba = silence(&bd_bytes_ba);
        let naive_distinguisher = naive_silence_ab != naive_silence_ba;
        let bd_distinguisher = bd_silence_ab != bd_silence_ba;

        assertions.check(
            format!("naive_leaks_half_close_{trial_index}"),
            naive_distinguisher,
        );
        assertions.check(
            format!("bd_hides_half_close_{trial_index}"),
            !bd_distinguisher,
        );
        assertions.check(
            format!("bd_close_in_public_bucket_{trial_index}"),
            match bd_silence_ab {
                Some(epoch) => baseline.schedule.close_allowed(epoch - 1),
                None => false,
            },
        );

        points.push(NaiveComparisonPoint {
            trial: format!("staggered_{trial_index}"),
            requester_close_epoch: REQ_CLOSE,
            responder_close_epoch: RESP_CLOSE,
            naive_silence_a_to_b: naive_silence_ab,
            naive_silence_b_to_a: naive_silence_ba,
            bd_silence_a_to_b: bd_silence_ab,
            bd_silence_b_to_a: bd_silence_ba,
            naive_distinguisher_success: naive_distinguisher,
            bd_distinguisher_success: bd_distinguisher,
        });
    }
    Ok(points)
}

fn percentile_f64(sorted: &[f64], percentile: usize) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = (percentile * sorted.len()).div_ceil(100).max(1);
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

fn deterministic_payload(seed: u64, label: &str, length: usize) -> Vec<u8> {
    let mut output = Vec::with_capacity(length);
    let mut counter = 0_u64;
    while output.len() < length {
        let mut hash = Sha256::new();
        hash.update(b"BD-FEP sweep payload v1");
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
    hash.update(b"BD-FEP sweep seed v1");
    hash.update(seed.to_be_bytes());
    hash.update(label.as_bytes());
    u64::from_be_bytes(hash.finalize()[..8].try_into().expect("eight-byte prefix"))
}

fn hash_label(label: &str) -> u64 {
    labeled_u64(0x5357_4545_5053, label)
}

fn write_json(path: PathBuf, value: &impl Serialize) -> Result<(), SweepError> {
    let file = File::create(path)?;
    serde_json::to_writer_pretty(BufWriter::new(file), value)?;
    Ok(())
}

fn write_stream_csv(path: PathBuf, points: &[StreamSweepPoint]) -> Result<(), SweepError> {
    let mut writer = csv::Writer::from_path(path)?;
    writer.write_record([
        "label",
        "gamma_a",
        "gamma_b",
        "app_bytes_a_per_epoch",
        "app_bytes_b_per_epoch",
        "offered_load_fraction",
        "cover_expansion",
        "median_goodput_mib_s",
        "median_throughput_mib_s",
        "median_epoch_latency_us",
        "p95_epoch_latency_us",
        "max_final_queue_bytes",
    ])?;
    for point in points {
        writer.write_record([
            point.label.clone(),
            point.gamma_a.to_string(),
            point.gamma_b.to_string(),
            point.app_bytes_a_per_epoch.to_string(),
            point.app_bytes_b_per_epoch.to_string(),
            format!("{:.6}", point.offered_load_fraction),
            point
                .cover_expansion
                .map_or_else(String::new, |value| format!("{value:.6}")),
            format!("{:.3}", point.median_goodput_mib_s),
            format!("{:.3}", point.median_throughput_mib_s),
            format!("{:.3}", point.median_epoch_latency_us),
            format!("{:.3}", point.p95_epoch_latency_us),
            point.max_final_queue_bytes.to_string(),
        ])?;
    }
    writer.flush()?;
    Ok(())
}

fn write_loss_csv(path: PathBuf, points: &[DatagramLossPoint]) -> Result<(), SweepError> {
    let mut writer = csv::Writer::from_path(path)?;
    writer.write_record([
        "pattern",
        "linger_close_epochs",
        "dropped_a_to_b",
        "dropped_b_to_a",
        "close_request_epoch",
        "first_visible_close_a",
        "first_visible_close_b",
    ])?;
    for point in points {
        writer.write_record([
            point.pattern.clone(),
            point.linger_close_epochs.to_string(),
            point.dropped_epochs_a_to_b.len().to_string(),
            point.dropped_epochs_b_to_a.len().to_string(),
            point.close_request_epoch.to_string(),
            point
                .first_visible_close_a
                .map_or_else(String::new, |epoch| epoch.to_string()),
            point
                .first_visible_close_b
                .map_or_else(String::new, |epoch| epoch.to_string()),
        ])?;
    }
    writer.flush()?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum SweepError {
    #[error("invalid sweep configuration: {0}")]
    Configuration(String),
    #[error("sweep execution failed: {0}")]
    Evaluation(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Csv(#[from] csv::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_uses_nearest_rank_on_sorted_values() {
        let values = [1.0, 2.0, 3.0, 4.0];
        assert_eq!(percentile_f64(&values, 50), 2.0);
        assert_eq!(percentile_f64(&values, 95), 4.0);
        assert_eq!(percentile_f64(&[], 50), 0.0);
    }

    #[test]
    fn quick_sweep_points_report_exact_schedule_and_bounded_queues() {
        let session = SessionConfig::default();
        let mut assertions = Assertions::default();
        let point = measure_stream_point(
            &session,
            "test_point",
            None,
            600,
            500,
            1,
            8,
            &mut assertions,
        )
        .expect("sweep point");
        assert!(assertions.failures.is_empty(), "{:?}", assertions.failures);
        assert_eq!(point.protocol_output_bytes_per_epoch, 2200);
        assert!(point.cover_expansion.expect("expansion") > 1.9);
    }
}
