//! Optional independently timed epoch systems harness.
//!
//! This module is deliberately not the protocol-conformance oracle.  It runs
//! the same [`Endpoint`] state machines in two independent Tokio tasks over a
//! real TCP loopback connection and records what a wall-clock deployment does.
//! [`crate::coordinator::EpochCoordinator`] remains authoritative for logical
//! ordering and every timed result is compared with a fresh deterministic
//! coordinator run.
//!
//! Both workers receive one shared monotonic session start.  Worker `X`
//! schedules epoch `t` at
//!
//! ```text
//! session_start + clock_offset_X + (t - 1) * public_epoch_duration.
//! ```
//!
//! If a worker reaches a deadline late, it starts that logical epoch
//! immediately.  It never drops an epoch, combines two epochs, or changes
//! `Gamma_X(t)` to catch up.  Consequently, an overrun can cause later epochs
//! to start late; this is an implementation diagnostic and does not give wall
//! time normative meaning in the construction.
//!
//! The timed adapter maps the first protocol-visible full close to graceful
//! TCP write-half shutdown only after that epoch's full scheduled write.
//! If no protocol close occurs, it shuts the still-open write half down after
//! the final requested epoch as harness teardown. These two possible FIN
//! causes are logged separately.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout};

use crate::config::{EndpointId, ScheduleConfig, SessionConfig};
use crate::coordinator::{CoordinatorError, EpochCoordinator, EpochInput};
use crate::crypto::KeyMaterial;
use crate::endpoint::{
    ApplicationInput, Endpoint, EndpointError, InputDisposition, ReceiveOutput, SendOutput,
};
use crate::mitm::BidirectionalMitmConfig;
use crate::trace::{EpochTrace, TimedEpochObservation};

/// The catch-up rule used by every timed trial.
pub const MISSED_DEADLINE_BEHAVIOR: &str = "run_late_without_skipping_or_merging_logical_epochs";

/// Inputs and deliberately simulated local clock offsets for a timed trial.
///
/// A positive offset schedules that endpoint later than the shared public
/// session start; a negative offset schedules it earlier.  The offsets are
/// harness controls, not BD-FEP traffic.  `session_start_lead_ms` gives the
/// runtime time to spawn both workers before the public start.  A sufficiently
/// negative offset may intentionally put an endpoint's first deadline in the
/// past, which is useful for exercising the catch-up rule.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimedTrialConfig {
    pub inputs: Vec<EpochInput>,
    pub clock_offset_a_ns: i64,
    pub clock_offset_b_ns: i64,
    pub session_start_lead_ms: u64,
}

impl TimedTrialConfig {
    pub fn new(inputs: Vec<EpochInput>) -> Self {
        Self {
            inputs,
            ..Self::default()
        }
    }

    pub const fn clock_offset(&self, endpoint: EndpointId) -> i64 {
        match endpoint {
            EndpointId::A => self.clock_offset_a_ns,
            EndpointId::B => self.clock_offset_b_ns,
        }
    }
}

impl Default for TimedTrialConfig {
    fn default() -> Self {
        Self {
            inputs: vec![EpochInput::idle()],
            clock_offset_a_ns: 0,
            clock_offset_b_ns: 0,
            session_start_lead_ms: 10,
        }
    }
}

/// One observed adapter-level socket write.
///
/// This is not a TCP segment observation.  One `write` call can be split or
/// combined by TCP, which is why the PCAP/TCP harness records segment payload
/// lengths separately.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimedSocketWriteObservation {
    pub requested_bytes: usize,
    pub accepted_bytes: usize,
}

/// Completion state relative to the next public epoch boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimedCompletion {
    BeforeNextDeadline,
    OverranNextDeadline,
}

/// Full endpoint-local timing and byte accounting for one epoch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimedEndpointEpochObservation {
    pub endpoint: EndpointId,
    pub epoch: u64,
    /// Common trace-schema timing fields.
    pub trace: TimedEpochObservation,
    /// `true` when the configured absolute local-clock offset exceeds the
    /// stated public skew tolerance, independently of scheduler jitter.
    pub clock_skew_exceeded: bool,
    /// Clock offsets in this harness are explicit experimental controls rather
    /// than estimates inferred from the data stream.
    pub clock_offset_was_simulated: bool,
    pub catch_up_without_sleep: bool,
    pub late_send: bool,
    pub actual_completion_ns: u64,
    pub scheduled_next_start_ns: u64,
    pub completion: TimedCompletion,
    pub overrun_ns: u64,
    pub send_procedure_duration_ns: u64,
    pub tcp_exchange_duration_ns: u64,
    pub receive_procedure_duration_ns: u64,
    pub close_update_duration_ns: u64,
    pub live_at_start: bool,
    pub input_disposition: InputDisposition,
    pub scheduled_bd_fep_api_bytes: Option<usize>,
    pub bd_fep_api_output_bytes: usize,
    pub bd_fep_api_output_sha256: String,
    pub socket_writes: Vec<TimedSocketWriteObservation>,
    pub peer_bd_fep_api_bytes_read: usize,
    pub application_data_chunks: Vec<Vec<u8>>,
    pub send_close_output: bool,
    pub receive_close_output: bool,
    pub combined_close_output: bool,
    pub visibly_closed_after_update: bool,
    /// Present only in the first epoch whose absorbing update makes this
    /// endpoint visibly closed. The adapter invokes graceful TCP write-half
    /// shutdown after the epoch's full scheduled API output was written.
    pub protocol_close_write_shutdown_clean: Option<bool>,
    pub protocol_close_write_shutdown_duration_ns: Option<u64>,
}

impl TimedEndpointEpochObservation {
    pub fn total_socket_write_bytes(&self) -> usize {
        self.socket_writes
            .iter()
            .map(|write| write.accepted_bytes)
            .sum()
    }
}

/// Direct comparison with the deterministic logical-coordinator oracle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimedOracleComparison {
    pub endpoint: EndpointId,
    pub epoch: u64,
    pub scheduled_length_matches: bool,
    pub api_output_length_matches: bool,
    pub api_output_sha256_matches: bool,
    pub application_output_matches: bool,
    pub send_close_matches: bool,
    pub receive_close_matches: bool,
    pub absorbing_close_state_matches: bool,
    pub all_fields_match: bool,
}

/// Paired endpoint observations and oracle comparisons for one logical epoch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimedEpochResult {
    pub epoch: u64,
    pub endpoint_a: TimedEndpointEpochObservation,
    pub endpoint_b: TimedEndpointEpochObservation,
    pub oracle_a: TimedOracleComparison,
    pub oracle_b: TimedOracleComparison,
}

/// Aggregate counts for a timed trial.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimedTrialSummary {
    pub logical_epochs_requested: usize,
    pub logical_epochs_executed_a: usize,
    pub logical_epochs_executed_b: usize,
    pub deadline_misses_a: usize,
    pub deadline_misses_b: usize,
    pub clock_skew_violations_a: usize,
    pub clock_skew_violations_b: usize,
    pub overruns_a: usize,
    pub overruns_b: usize,
    pub total_bd_fep_api_bytes_a_to_b: u64,
    pub total_bd_fep_api_bytes_b_to_a: u64,
    pub all_oracle_comparisons_passed: bool,
}

/// Classification of TCP write-half shutdowns performed by the timed adapter.
///
/// A FIN at `protocol_close_shutdown_epoch_{a,b}` implements the selected
/// adapter mapping from the first protocol-visible full close, after that
/// epoch's complete scheduled write. If no such close occurs, an unconditional
/// shutdown after the final requested epoch is only harness teardown.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimedTcpTeardownObservation {
    pub adapter_policy: String,
    pub protocol_close_shutdown_after_full_epoch_write: bool,
    pub protocol_close_shutdown_epoch_a: Option<u64>,
    pub protocol_close_shutdown_epoch_b: Option<u64>,
    pub protocol_close_shutdown_clean_a: Option<bool>,
    pub protocol_close_shutdown_clean_b: Option<bool>,
    pub end_of_trial_shutdown_only_if_still_write_open: bool,
    pub end_of_trial_shutdown_performed_a: bool,
    pub end_of_trial_shutdown_performed_b: bool,
    pub end_of_trial_shutdown_clean_a: Option<bool>,
    pub end_of_trial_shutdown_clean_b: Option<bool>,
    pub possible_tcp_fin_classification: String,
}

/// Serializable output of one real TCP loopback timed systems trial.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimedTrialResult {
    pub harness: String,
    pub timing_semantics: String,
    pub transport: String,
    pub loopback_address: String,
    pub endpoint_worker_tasks: usize,
    pub coordinator_control_transport: String,
    pub coordinator_control_traffic_measured: bool,
    pub clock_source: String,
    pub timestamp_origin: String,
    pub public_session_start_ns: u64,
    pub public_epoch_duration_ns: u64,
    pub allowed_clock_skew_ns: u64,
    pub missed_deadline_behavior: String,
    pub tcp_teardown: TimedTcpTeardownObservation,
    pub session: SessionConfig,
    pub trial: TimedTrialConfig,
    pub epochs: Vec<TimedEpochResult>,
    pub summary: TimedTrialSummary,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::enum_variant_names)]
enum PeerEpochControl {
    SendComplete { epoch: u64, bd_fep_api_bytes: usize },
    ReceiveComplete { epoch: u64 },
    CloseUpdateComplete { epoch: u64 },
}

impl PeerEpochControl {
    const fn epoch(self) -> u64 {
        match self {
            Self::SendComplete { epoch, .. }
            | Self::ReceiveComplete { epoch }
            | Self::CloseUpdateComplete { epoch } => epoch,
        }
    }

    const fn phase(self) -> &'static str {
        match self {
            Self::SendComplete { .. } => "send_complete",
            Self::ReceiveComplete { .. } => "receive_complete",
            Self::CloseUpdateComplete { .. } => "close_update_complete",
        }
    }
}

struct WorkerEpochResult {
    observation: TimedEndpointEpochObservation,
    api_output: Vec<u8>,
}

struct WorkerResult {
    epochs: Vec<WorkerEpochResult>,
    protocol_close_shutdown_epoch: Option<u64>,
    protocol_close_shutdown_clean: Option<bool>,
    end_of_trial_shutdown_performed: bool,
    end_of_trial_shutdown_clean: Option<bool>,
}

struct WorkerArguments {
    endpoint_id: EndpointId,
    endpoint: Endpoint,
    schedule: ScheduleConfig,
    inputs: Vec<ApplicationInput>,
    stream: TcpStream,
    peer_control_tx: mpsc::Sender<PeerEpochControl>,
    peer_control_rx: mpsc::Receiver<PeerEpochControl>,
    session_start: Instant,
    monotonic_origin: Instant,
    clock_offset_ns: i64,
    epoch_duration: Duration,
    allowed_skew: Duration,
    receive_timeout: Duration,
}

/// Run the optional independently timed implementation experiment.
///
/// The data plane is one real `127.0.0.1` TCP connection.  The only
/// coordinator messages are peer byte counts carried over in-memory Tokio
/// channels, so no coordinator framing or instrumentation bytes enter the
/// measured BD-FEP stream.  A deterministic identity-MiTM coordinator is run
/// separately as the logical oracle.
pub async fn run_timed_trial(
    session: SessionConfig,
    trial: TimedTrialConfig,
) -> Result<TimedTrialResult, TimedHarnessError> {
    session
        .validate()
        .map_err(|error| TimedHarnessError::InvalidConfiguration(error.to_string()))?;
    validate_trial(&session, &trial)?;

    // Build the authoritative logical oracle before selecting the wall-clock
    // start.  Oracle work therefore cannot create artificial timed jitter.
    let oracle = run_oracle(&session, &trial.inputs)?;

    let keys = KeyMaterial::deterministic(session.deterministic_seed);
    let endpoint_a = Endpoint::initialize(
        EndpointId::A,
        &session,
        &keys,
        labeled_seed(session.deterministic_seed, b"dummy/A"),
    )?;
    let endpoint_b = Endpoint::initialize(
        EndpointId::B,
        &session,
        &keys,
        labeled_seed(session.deterministic_seed, b"dummy/B"),
    )?;

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(TimedHarnessError::LoopbackSetup)?;
    let loopback_address = listener
        .local_addr()
        .map_err(TimedHarnessError::LoopbackSetup)?;
    let client_connect = TcpStream::connect(loopback_address);
    let server_accept = listener.accept();
    let (client, accepted) = tokio::join!(client_connect, server_accept);
    let stream_a = client.map_err(TimedHarnessError::LoopbackSetup)?;
    let (stream_b, accepted_peer) = accepted.map_err(TimedHarnessError::LoopbackSetup)?;
    verify_loopback_peers(loopback_address, accepted_peer)?;
    stream_a
        .set_nodelay(true)
        .map_err(TimedHarnessError::LoopbackSetup)?;
    stream_b
        .set_nodelay(true)
        .map_err(TimedHarnessError::LoopbackSetup)?;

    let epoch_duration = Duration::from_millis(session.timed_epoch_duration_ms);
    let allowed_skew = Duration::from_millis(session.timed_clock_skew_tolerance_ms);
    let receive_timeout = Duration::from_millis(session.tcp_receive_timeout_ms);
    let session_start = Instant::now()
        .checked_add(Duration::from_millis(trial.session_start_lead_ms))
        .ok_or(TimedHarnessError::TimingOverflow("session start"))?;
    let first_a = add_signed_ns(session_start, trial.clock_offset_a_ns)
        .ok_or(TimedHarnessError::TimingOverflow("A clock offset"))?;
    let first_b = add_signed_ns(session_start, trial.clock_offset_b_ns)
        .ok_or(TimedHarnessError::TimingOverflow("B clock offset"))?;
    // Place the trace origin before both first deadlines, including deliberate
    // past deadlines, so the shared trace schema can use unsigned timestamps.
    let earliest_first = first_a.min(first_b);
    let monotonic_origin = earliest_first
        .checked_sub(Duration::from_millis(1))
        .unwrap_or(earliest_first);

    // Separate, unmeasured control plane.  Each message says how many bytes the
    // peer must read from the unframed TCP byte stream for this logical epoch.
    let (a_to_b_control_tx, a_to_b_control_rx) = mpsc::channel(1);
    let (b_to_a_control_tx, b_to_a_control_rx) = mpsc::channel(1);

    let inputs_a = trial.inputs.iter().map(|input| input.a.clone()).collect();
    let inputs_b = trial.inputs.iter().map(|input| input.b.clone()).collect();

    let task_a = tokio::spawn(endpoint_worker(WorkerArguments {
        endpoint_id: EndpointId::A,
        endpoint: endpoint_a,
        schedule: session.schedule.clone(),
        inputs: inputs_a,
        stream: stream_a,
        peer_control_tx: a_to_b_control_tx,
        peer_control_rx: b_to_a_control_rx,
        session_start,
        monotonic_origin,
        clock_offset_ns: trial.clock_offset_a_ns,
        epoch_duration,
        allowed_skew,
        receive_timeout,
    }));
    let task_b = tokio::spawn(endpoint_worker(WorkerArguments {
        endpoint_id: EndpointId::B,
        endpoint: endpoint_b,
        schedule: session.schedule.clone(),
        inputs: inputs_b,
        stream: stream_b,
        peer_control_tx: b_to_a_control_tx,
        peer_control_rx: a_to_b_control_rx,
        session_start,
        monotonic_origin,
        clock_offset_ns: trial.clock_offset_b_ns,
        epoch_duration,
        allowed_skew,
        receive_timeout,
    }));

    let (worker_a, worker_b) = tokio::join!(task_a, task_b);
    let worker_a = worker_a
        .map_err(|error| TimedHarnessError::WorkerJoin {
            endpoint: EndpointId::A,
            detail: error.to_string(),
        })?
        .map_err(TimedHarnessError::Worker)?;
    let worker_b = worker_b
        .map_err(|error| TimedHarnessError::WorkerJoin {
            endpoint: EndpointId::B,
            detail: error.to_string(),
        })?
        .map_err(TimedHarnessError::Worker)?;

    if worker_a.epochs.len() != oracle.len() || worker_b.epochs.len() != oracle.len() {
        return Err(TimedHarnessError::WorkerEpochCount {
            expected: oracle.len(),
            a: worker_a.epochs.len(),
            b: worker_b.epochs.len(),
        });
    }

    let mut epochs = Vec::with_capacity(oracle.len());
    for (index, oracle_epoch) in oracle.iter().enumerate() {
        let actual_a = &worker_a.epochs[index];
        let actual_b = &worker_b.epochs[index];
        let oracle_a = compare_with_oracle(actual_a, oracle_epoch, EndpointId::A);
        let oracle_b = compare_with_oracle(actual_b, oracle_epoch, EndpointId::B);
        epochs.push(TimedEpochResult {
            epoch: oracle_epoch.epoch,
            endpoint_a: actual_a.observation.clone(),
            endpoint_b: actual_b.observation.clone(),
            oracle_a,
            oracle_b,
        });
    }

    let summary = summarize(&epochs);
    Ok(TimedTrialResult {
        harness: "timed_tcp_loopback".to_owned(),
        timing_semantics: "implementation_diagnostic_only_not_normative_protocol_time".to_owned(),
        transport: "real_tcp_ipv4_loopback_unframed_bd_fep_stream".to_owned(),
        loopback_address: loopback_address.to_string(),
        endpoint_worker_tasks: 2,
        coordinator_control_transport: "in_memory_tokio_mpsc".to_owned(),
        coordinator_control_traffic_measured: false,
        clock_source: "tokio_time_instant_monotonic".to_owned(),
        timestamp_origin: "one_millisecond_before_earliest_endpoint_first_deadline".to_owned(),
        public_session_start_ns: since_ns(monotonic_origin, session_start),
        public_epoch_duration_ns: duration_ns(epoch_duration),
        allowed_clock_skew_ns: duration_ns(allowed_skew),
        missed_deadline_behavior: MISSED_DEADLINE_BEHAVIOR.to_owned(),
        tcp_teardown: TimedTcpTeardownObservation {
            adapter_policy:
                "graceful_tcp_write_shutdown_after_first_protocol_visible_full_close"
                    .to_owned(),
            protocol_close_shutdown_after_full_epoch_write: true,
            protocol_close_shutdown_epoch_a: worker_a.protocol_close_shutdown_epoch,
            protocol_close_shutdown_epoch_b: worker_b.protocol_close_shutdown_epoch,
            protocol_close_shutdown_clean_a: worker_a.protocol_close_shutdown_clean,
            protocol_close_shutdown_clean_b: worker_b.protocol_close_shutdown_clean,
            end_of_trial_shutdown_only_if_still_write_open: true,
            end_of_trial_shutdown_performed_a: worker_a.end_of_trial_shutdown_performed,
            end_of_trial_shutdown_performed_b: worker_b.end_of_trial_shutdown_performed,
            end_of_trial_shutdown_clean_a: worker_a.end_of_trial_shutdown_clean,
            end_of_trial_shutdown_clean_b: worker_b.end_of_trial_shutdown_clean,
            possible_tcp_fin_classification: "fin_at_logged_protocol_close_epoch_is_timed_adapter_close_mapping; otherwise_fin_is_unconditional_harness_teardown".to_owned(),
        },
        session,
        trial,
        epochs,
        summary,
    })
}

async fn endpoint_worker(mut arguments: WorkerArguments) -> Result<WorkerResult, TimedWorkerError> {
    let (mut reader, mut writer) = tokio::io::split(arguments.stream);
    let mut epochs = Vec::with_capacity(arguments.inputs.len());
    let mut protocol_close_shutdown_epoch = None;
    let mut protocol_close_shutdown_clean = None;

    for (index, input) in arguments.inputs.into_iter().enumerate() {
        let epoch = u64::try_from(index)
            .ok()
            .and_then(|value| value.checked_add(1))
            .ok_or(TimedWorkerError::CounterOverflow {
                endpoint: arguments.endpoint_id,
                field: "epoch",
            })?;
        let epoch_offset = arguments
            .epoch_duration
            .checked_mul(
                u32::try_from(index).map_err(|_| TimedWorkerError::CounterOverflow {
                    endpoint: arguments.endpoint_id,
                    field: "epoch duration multiplier",
                })?,
            )
            .ok_or(TimedWorkerError::CounterOverflow {
                endpoint: arguments.endpoint_id,
                field: "scheduled epoch offset",
            })?;
        let base_deadline = arguments.session_start.checked_add(epoch_offset).ok_or(
            TimedWorkerError::CounterOverflow {
                endpoint: arguments.endpoint_id,
                field: "scheduled base deadline",
            },
        )?;
        let scheduled_start = add_signed_ns(base_deadline, arguments.clock_offset_ns).ok_or(
            TimedWorkerError::CounterOverflow {
                endpoint: arguments.endpoint_id,
                field: "clock-adjusted deadline",
            },
        )?;
        let scheduled_next_start = scheduled_start
            .checked_add(arguments.epoch_duration)
            .ok_or(TimedWorkerError::CounterOverflow {
                endpoint: arguments.endpoint_id,
                field: "next epoch deadline",
            })?;

        let before_wait = Instant::now();
        let catch_up_without_sleep = before_wait >= scheduled_start;
        if !catch_up_without_sleep {
            tokio::time::sleep_until(scheduled_start).await;
        }
        let actual_start = Instant::now();
        let jitter_ns = signed_instant_delta_ns(actual_start, scheduled_start);
        let tolerance_ns = duration_ns(arguments.allowed_skew);
        let deadline_missed = jitter_ns > saturating_i64(tolerance_ns);
        let clock_skew_exceeded = arguments.clock_offset_ns.unsigned_abs() > tolerance_ns;

        let live_at_start = !arguments.endpoint.instrumentation_snapshot().visibly_closed;
        let scheduled_bd_fep_api_bytes = if live_at_start {
            Some(
                arguments
                    .schedule
                    .gamma(arguments.endpoint_id, epoch)
                    .ok_or(TimedWorkerError::MissingSchedule {
                        endpoint: arguments.endpoint_id,
                        epoch,
                    })?,
            )
        } else {
            None
        };

        let send_started = Instant::now();
        let SendOutput {
            bytes: api_output,
            close: send_close_output,
            input_disposition,
        } = arguments.endpoint.epoch_send(epoch, input)?;
        let send_finished = Instant::now();
        let peer_control = exchange_control(
            &arguments.peer_control_tx,
            &mut arguments.peer_control_rx,
            PeerEpochControl::SendComplete {
                epoch,
                bd_fep_api_bytes: api_output.len(),
            },
            arguments.endpoint_id,
            epoch,
            arguments.receive_timeout,
        )
        .await?;
        let peer_api_bytes = match peer_control {
            PeerEpochControl::SendComplete {
                bd_fep_api_bytes, ..
            } => bd_fep_api_bytes,
            other => {
                return Err(TimedWorkerError::ControlPhaseMismatch {
                    endpoint: arguments.endpoint_id,
                    epoch,
                    expected: "send_complete",
                    actual: other.phase(),
                });
            }
        };

        let exchange_started = Instant::now();
        let mut peer_bytes = vec![0_u8; peer_api_bytes];
        let write_future = timeout(
            arguments.receive_timeout,
            write_all_observed(&mut writer, &api_output),
        );
        let read_future = timeout(
            arguments.receive_timeout,
            reader.read_exact(&mut peer_bytes),
        );
        let (write_result, read_result) = tokio::join!(write_future, read_future);
        let socket_writes = write_result
            .map_err(|_| TimedWorkerError::DataTimeout {
                endpoint: arguments.endpoint_id,
                epoch,
                operation: "socket write",
            })?
            .map_err(|source| TimedWorkerError::DataIo {
                endpoint: arguments.endpoint_id,
                epoch,
                operation: "socket write",
                source,
            })?;
        read_result
            .map_err(|_| TimedWorkerError::DataTimeout {
                endpoint: arguments.endpoint_id,
                epoch,
                operation: "socket read",
            })?
            .map_err(|source| TimedWorkerError::DataIo {
                endpoint: arguments.endpoint_id,
                epoch,
                operation: "socket read",
                source,
            })?;
        let exchange_finished = Instant::now();

        let receive_started = Instant::now();
        let ReceiveOutput {
            application_data,
            close: receive_close_output,
        } = arguments.endpoint.epoch_receive(epoch, &peer_bytes)?;
        let receive_finished = Instant::now();

        // Keep the construction's phase boundary: neither worker applies its
        // absorbing close update until both receive procedures have returned.
        let peer_receive = exchange_control(
            &arguments.peer_control_tx,
            &mut arguments.peer_control_rx,
            PeerEpochControl::ReceiveComplete { epoch },
            arguments.endpoint_id,
            epoch,
            arguments.receive_timeout,
        )
        .await?;
        if !matches!(peer_receive, PeerEpochControl::ReceiveComplete { .. }) {
            return Err(TimedWorkerError::ControlPhaseMismatch {
                endpoint: arguments.endpoint_id,
                epoch,
                expected: "receive_complete",
                actual: peer_receive.phase(),
            });
        }

        let combined_close_output = send_close_output || receive_close_output;
        let close_update_started = Instant::now();
        arguments
            .endpoint
            .apply_close_state_update(combined_close_output);
        let close_update_finished = Instant::now();
        let visibly_closed_after_update =
            arguments.endpoint.instrumentation_snapshot().visibly_closed;

        // The adapter maps the first visible full close to a graceful TCP
        // write-half shutdown. All scheduled bytes for this epoch completed in
        // the exchange above; later endpoint API outputs are necessarily empty
        // because close is absorbing.
        let (epoch_shutdown_clean, epoch_shutdown_duration_ns) =
            if visibly_closed_after_update && protocol_close_shutdown_epoch.is_none() {
                let shutdown_started = Instant::now();
                let clean = matches!(
                    timeout(arguments.receive_timeout, writer.shutdown()).await,
                    Ok(Ok(()))
                );
                let shutdown_finished = Instant::now();
                protocol_close_shutdown_epoch = Some(epoch);
                protocol_close_shutdown_clean = Some(clean);
                (
                    Some(clean),
                    Some(elapsed_ns(shutdown_started, shutdown_finished)),
                )
            } else {
                (None, None)
            };

        // Prevent a fast worker from entering epoch t+1 before its peer has
        // completed epoch t's absorbing update.
        let peer_update = exchange_control(
            &arguments.peer_control_tx,
            &mut arguments.peer_control_rx,
            PeerEpochControl::CloseUpdateComplete { epoch },
            arguments.endpoint_id,
            epoch,
            arguments.receive_timeout,
        )
        .await?;
        if !matches!(peer_update, PeerEpochControl::CloseUpdateComplete { .. }) {
            return Err(TimedWorkerError::ControlPhaseMismatch {
                endpoint: arguments.endpoint_id,
                epoch,
                expected: "close_update_complete",
                actual: peer_update.phase(),
            });
        }

        let completion = Instant::now();
        let overrun_signed = signed_instant_delta_ns(completion, scheduled_next_start);
        let (completion_kind, overrun_ns) = if overrun_signed > 0 {
            (
                TimedCompletion::OverranNextDeadline,
                u64::try_from(overrun_signed).unwrap_or(u64::MAX),
            )
        } else {
            (TimedCompletion::BeforeNextDeadline, 0)
        };

        let api_output_sha256 = sha256_hex(&api_output);
        let api_output_len = api_output.len();
        epochs.push(WorkerEpochResult {
            api_output,
            observation: TimedEndpointEpochObservation {
                endpoint: arguments.endpoint_id,
                epoch,
                trace: TimedEpochObservation {
                    public_epoch_duration_ns: duration_ns(arguments.epoch_duration),
                    scheduled_start_ns: since_ns(arguments.monotonic_origin, scheduled_start),
                    actual_start_ns: since_ns(arguments.monotonic_origin, actual_start),
                    observed_clock_offset_ns: arguments.clock_offset_ns,
                    allowed_clock_skew_ns: tolerance_ns,
                    jitter_ns,
                    deadline_missed,
                    missed_deadline_behavior: MISSED_DEADLINE_BEHAVIOR.to_owned(),
                },
                clock_skew_exceeded,
                clock_offset_was_simulated: true,
                catch_up_without_sleep,
                late_send: jitter_ns > 0,
                actual_completion_ns: since_ns(arguments.monotonic_origin, completion),
                scheduled_next_start_ns: since_ns(arguments.monotonic_origin, scheduled_next_start),
                completion: completion_kind,
                overrun_ns,
                send_procedure_duration_ns: elapsed_ns(send_started, send_finished),
                tcp_exchange_duration_ns: elapsed_ns(exchange_started, exchange_finished),
                receive_procedure_duration_ns: elapsed_ns(receive_started, receive_finished),
                close_update_duration_ns: elapsed_ns(close_update_started, close_update_finished),
                live_at_start,
                input_disposition,
                scheduled_bd_fep_api_bytes,
                bd_fep_api_output_bytes: api_output_len,
                bd_fep_api_output_sha256: api_output_sha256,
                socket_writes,
                peer_bd_fep_api_bytes_read: peer_bytes.len(),
                application_data_chunks: application_data,
                send_close_output,
                receive_close_output,
                combined_close_output,
                visibly_closed_after_update,
                protocol_close_write_shutdown_clean: epoch_shutdown_clean,
                protocol_close_write_shutdown_duration_ns: epoch_shutdown_duration_ns,
            },
        });
    }

    let end_of_trial_shutdown_performed = protocol_close_shutdown_epoch.is_none();
    let end_of_trial_shutdown_clean = if end_of_trial_shutdown_performed {
        Some(matches!(
            timeout(arguments.receive_timeout, writer.shutdown()).await,
            Ok(Ok(()))
        ))
    } else {
        None
    };
    Ok(WorkerResult {
        epochs,
        protocol_close_shutdown_epoch,
        protocol_close_shutdown_clean,
        end_of_trial_shutdown_performed,
        end_of_trial_shutdown_clean,
    })
}

async fn exchange_control(
    tx: &mpsc::Sender<PeerEpochControl>,
    rx: &mut mpsc::Receiver<PeerEpochControl>,
    local: PeerEpochControl,
    endpoint: EndpointId,
    epoch: u64,
    receive_timeout: Duration,
) -> Result<PeerEpochControl, TimedWorkerError> {
    tx.send(local)
        .await
        .map_err(|_| TimedWorkerError::ControlChannelClosed { endpoint, epoch })?;
    let peer = timeout(receive_timeout, rx.recv())
        .await
        .map_err(|_| TimedWorkerError::ControlTimeout { endpoint, epoch })?
        .ok_or(TimedWorkerError::ControlChannelClosed { endpoint, epoch })?;
    if peer.epoch() != epoch {
        return Err(TimedWorkerError::ControlEpochMismatch {
            endpoint,
            expected: epoch,
            actual: peer.epoch(),
        });
    }
    Ok(peer)
}

async fn write_all_observed(
    writer: &mut WriteHalf<TcpStream>,
    bytes: &[u8],
) -> io::Result<Vec<TimedSocketWriteObservation>> {
    // After protocol-visible close the state machine emits empty strings in
    // later bookkeeping epochs. Avoid touching an already-shut write half.
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let mut offset = 0;
    let mut observations = Vec::new();
    while offset < bytes.len() {
        let requested = bytes.len() - offset;
        let accepted = writer.write(&bytes[offset..]).await?;
        if accepted == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "TCP socket accepted zero bytes",
            ));
        }
        observations.push(TimedSocketWriteObservation {
            requested_bytes: requested,
            accepted_bytes: accepted,
        });
        offset += accepted;
    }
    writer.flush().await?;
    Ok(observations)
}

fn validate_trial(
    session: &SessionConfig,
    trial: &TimedTrialConfig,
) -> Result<(), TimedHarnessError> {
    if trial.inputs.is_empty() {
        return Err(TimedHarnessError::EmptyTrial);
    }
    if u64::try_from(trial.inputs.len()).unwrap_or(u64::MAX) > session.max_epochs {
        return Err(TimedHarnessError::TooManyEpochs {
            requested: trial.inputs.len(),
            maximum: session.max_epochs,
        });
    }
    Ok(())
}

fn run_oracle(
    session: &SessionConfig,
    inputs: &[EpochInput],
) -> Result<Vec<EpochTrace>, TimedHarnessError> {
    let mut coordinator =
        EpochCoordinator::new(session.clone(), BidirectionalMitmConfig::default())?;
    inputs
        .iter()
        .cloned()
        .map(|input| coordinator.run_epoch(input).map_err(Into::into))
        .collect()
}

fn compare_with_oracle(
    actual: &WorkerEpochResult,
    oracle: &EpochTrace,
    endpoint: EndpointId,
) -> TimedOracleComparison {
    let oracle_endpoint = oracle.endpoint(endpoint);
    let scheduled_length_matches = actual.observation.scheduled_bd_fep_api_bytes
        == oracle_endpoint.send.scheduled_output_bytes;
    let api_output_length_matches =
        actual.api_output.len() == oracle_endpoint.send.bd_fep_api_output.len();
    let api_output_sha256_matches =
        sha256_hex(&actual.api_output) == sha256_hex(&oracle_endpoint.send.bd_fep_api_output);
    let application_output_matches = actual.observation.application_data_chunks
        == oracle_endpoint.receive.application_data_chunks;
    let send_close_matches =
        actual.observation.send_close_output == oracle_endpoint.send.send_close_output;
    let receive_close_matches =
        actual.observation.receive_close_output == oracle_endpoint.receive.receive_close_output;
    let absorbing_close_state_matches = actual.observation.visibly_closed_after_update
        == oracle_endpoint.state_after_close_update.closed;
    let all_fields_match = scheduled_length_matches
        && api_output_length_matches
        && api_output_sha256_matches
        && application_output_matches
        && send_close_matches
        && receive_close_matches
        && absorbing_close_state_matches;
    TimedOracleComparison {
        endpoint,
        epoch: oracle.epoch,
        scheduled_length_matches,
        api_output_length_matches,
        api_output_sha256_matches,
        application_output_matches,
        send_close_matches,
        receive_close_matches,
        absorbing_close_state_matches,
        all_fields_match,
    }
}

fn summarize(epochs: &[TimedEpochResult]) -> TimedTrialSummary {
    let total_a = epochs
        .iter()
        .map(|epoch| epoch.endpoint_a.bd_fep_api_output_bytes as u64)
        .sum();
    let total_b = epochs
        .iter()
        .map(|epoch| epoch.endpoint_b.bd_fep_api_output_bytes as u64)
        .sum();
    TimedTrialSummary {
        logical_epochs_requested: epochs.len(),
        logical_epochs_executed_a: epochs.len(),
        logical_epochs_executed_b: epochs.len(),
        deadline_misses_a: epochs
            .iter()
            .filter(|epoch| epoch.endpoint_a.trace.deadline_missed)
            .count(),
        deadline_misses_b: epochs
            .iter()
            .filter(|epoch| epoch.endpoint_b.trace.deadline_missed)
            .count(),
        clock_skew_violations_a: epochs
            .iter()
            .filter(|epoch| epoch.endpoint_a.clock_skew_exceeded)
            .count(),
        clock_skew_violations_b: epochs
            .iter()
            .filter(|epoch| epoch.endpoint_b.clock_skew_exceeded)
            .count(),
        overruns_a: epochs
            .iter()
            .filter(|epoch| epoch.endpoint_a.completion == TimedCompletion::OverranNextDeadline)
            .count(),
        overruns_b: epochs
            .iter()
            .filter(|epoch| epoch.endpoint_b.completion == TimedCompletion::OverranNextDeadline)
            .count(),
        total_bd_fep_api_bytes_a_to_b: total_a,
        total_bd_fep_api_bytes_b_to_a: total_b,
        all_oracle_comparisons_passed: epochs
            .iter()
            .all(|epoch| epoch.oracle_a.all_fields_match && epoch.oracle_b.all_fields_match),
    }
}

fn verify_loopback_peers(
    listener_address: SocketAddr,
    accepted_peer: SocketAddr,
) -> Result<(), TimedHarnessError> {
    if !listener_address.ip().is_loopback() || !accepted_peer.ip().is_loopback() {
        return Err(TimedHarnessError::NonLoopbackAddress {
            listener: listener_address,
            peer: accepted_peer,
        });
    }
    Ok(())
}

fn labeled_seed(seed: u64, label: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"BD-FEP deterministic harness seed");
    hash.update(seed.to_be_bytes());
    hash.update(label);
    hash.finalize().into()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn add_signed_ns(base: Instant, offset_ns: i64) -> Option<Instant> {
    if offset_ns >= 0 {
        base.checked_add(Duration::from_nanos(offset_ns as u64))
    } else {
        base.checked_sub(Duration::from_nanos(offset_ns.unsigned_abs()))
    }
}

fn since_ns(origin: Instant, at: Instant) -> u64 {
    duration_ns(at.saturating_duration_since(origin))
}

fn elapsed_ns(start: Instant, finish: Instant) -> u64 {
    duration_ns(finish.saturating_duration_since(start))
}

fn duration_ns(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

fn saturating_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn signed_instant_delta_ns(actual: Instant, scheduled: Instant) -> i64 {
    if actual >= scheduled {
        saturating_i64(duration_ns(actual.duration_since(scheduled)))
    } else {
        -saturating_i64(duration_ns(scheduled.duration_since(actual)))
    }
}

#[derive(Debug, Error)]
pub enum TimedHarnessError {
    #[error("invalid session configuration: {0}")]
    InvalidConfiguration(String),
    #[error("a timed trial must contain at least one logical epoch")]
    EmptyTrial,
    #[error("timed trial requests {requested} epochs, maximum is {maximum}")]
    TooManyEpochs { requested: usize, maximum: u64 },
    #[error("timing value overflow while computing {0}")]
    TimingOverflow(&'static str),
    #[error("failed to set up the TCP loopback data connection: {0}")]
    LoopbackSetup(#[source] io::Error),
    #[error("timed harness resolved a non-loopback address: listener {listener}, peer {peer}")]
    NonLoopbackAddress {
        listener: SocketAddr,
        peer: SocketAddr,
    },
    #[error("endpoint {endpoint:?} worker task failed to join: {detail}")]
    WorkerJoin {
        endpoint: EndpointId,
        detail: String,
    },
    #[error(transparent)]
    Worker(#[from] TimedWorkerError),
    #[error("timed workers returned wrong epoch counts: expected {expected}, A {a}, B {b}")]
    WorkerEpochCount { expected: usize, a: usize, b: usize },
    #[error(transparent)]
    Endpoint(#[from] EndpointError),
    #[error(transparent)]
    Coordinator(#[from] CoordinatorError),
}

#[derive(Debug, Error)]
pub enum TimedWorkerError {
    #[error("endpoint {endpoint:?} has no scheduled output length for live epoch {epoch}")]
    MissingSchedule { endpoint: EndpointId, epoch: u64 },
    #[error("endpoint {endpoint:?} overflowed {field}")]
    CounterOverflow {
        endpoint: EndpointId,
        field: &'static str,
    },
    #[error("endpoint {endpoint:?} control channel closed in epoch {epoch}")]
    ControlChannelClosed { endpoint: EndpointId, epoch: u64 },
    #[error("endpoint {endpoint:?} timed out waiting for peer control in epoch {epoch}")]
    ControlTimeout { endpoint: EndpointId, epoch: u64 },
    #[error(
        "endpoint {endpoint:?} expected peer control for epoch {expected}, received epoch {actual}"
    )]
    ControlEpochMismatch {
        endpoint: EndpointId,
        expected: u64,
        actual: u64,
    },
    #[error(
        "endpoint {endpoint:?} expected control phase {expected} in epoch {epoch}, received {actual}"
    )]
    ControlPhaseMismatch {
        endpoint: EndpointId,
        epoch: u64,
        expected: &'static str,
        actual: &'static str,
    },
    #[error("endpoint {endpoint:?} timed out during {operation} in epoch {epoch}")]
    DataTimeout {
        endpoint: EndpointId,
        epoch: u64,
        operation: &'static str,
    },
    #[error("endpoint {endpoint:?} {operation} failed in epoch {epoch}: {source}")]
    DataIo {
        endpoint: EndpointId,
        epoch: u64,
        operation: &'static str,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Endpoint(#[from] EndpointError),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_session(epochs: u64) -> SessionConfig {
        SessionConfig {
            max_epochs: epochs,
            timed_epoch_duration_ms: 3,
            timed_clock_skew_tolerance_ms: 20,
            tcp_receive_timeout_ms: 500,
            ..SessionConfig::default()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_loopback_run_matches_logical_oracle_and_exact_schedules() {
        let session = fast_session(2);
        let trial = TimedTrialConfig {
            inputs: vec![
                EpochInput::new(
                    ApplicationInput::Data(b"request".to_vec()),
                    ApplicationInput::Data(b"response".to_vec()),
                ),
                EpochInput::idle(),
            ],
            clock_offset_a_ns: -250_000,
            clock_offset_b_ns: 250_000,
            session_start_lead_ms: 5,
        };
        let result = run_timed_trial(session.clone(), trial).await.unwrap();

        assert_eq!(
            result.transport,
            "real_tcp_ipv4_loopback_unframed_bd_fep_stream"
        );
        assert!(!result.coordinator_control_traffic_measured);
        assert_eq!(result.endpoint_worker_tasks, 2);
        assert_eq!(result.epochs.len(), 2);
        assert!(result.summary.all_oracle_comparisons_passed);
        assert_eq!(result.tcp_teardown.protocol_close_shutdown_epoch_a, None);
        assert_eq!(result.tcp_teardown.protocol_close_shutdown_epoch_b, None);
        assert!(result.tcp_teardown.end_of_trial_shutdown_performed_a);
        assert!(result.tcp_teardown.end_of_trial_shutdown_performed_b);
        for epoch in &result.epochs {
            assert_eq!(
                epoch.endpoint_a.bd_fep_api_output_bytes,
                session.schedule.gamma(EndpointId::A, epoch.epoch).unwrap()
            );
            assert_eq!(
                epoch.endpoint_b.bd_fep_api_output_bytes,
                session.schedule.gamma(EndpointId::B, epoch.epoch).unwrap()
            );
            assert_eq!(
                epoch.endpoint_a.total_socket_write_bytes(),
                epoch.endpoint_a.bd_fep_api_output_bytes
            );
            assert_eq!(
                epoch.endpoint_b.total_socket_write_bytes(),
                epoch.endpoint_b.bd_fep_api_output_bytes
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn past_deadlines_trigger_catch_up_without_dropping_epochs() {
        let mut session = fast_session(3);
        session.timed_clock_skew_tolerance_ms = 1;
        let trial = TimedTrialConfig {
            inputs: vec![EpochInput::idle(), EpochInput::idle(), EpochInput::idle()],
            clock_offset_a_ns: -20_000_000,
            clock_offset_b_ns: -20_000_000,
            session_start_lead_ms: 1,
        };
        let result = run_timed_trial(session, trial).await.unwrap();

        assert_eq!(result.summary.logical_epochs_executed_a, 3);
        assert_eq!(result.summary.logical_epochs_executed_b, 3);
        assert!(result.epochs[0].endpoint_a.catch_up_without_sleep);
        assert!(result.epochs[0].endpoint_b.catch_up_without_sleep);
        assert!(result.epochs[0].endpoint_a.trace.deadline_missed);
        assert!(result.epochs[0].endpoint_b.trace.deadline_missed);
        assert!(result.summary.all_oracle_comparisons_passed);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closing_epoch_still_emits_full_schedule_and_later_epochs_are_empty() {
        let mut session = fast_session(3);
        session.schedule.close_epochs = [2].into_iter().collect();
        let trial = TimedTrialConfig {
            inputs: vec![
                EpochInput::new(
                    ApplicationInput::CloseRequest,
                    ApplicationInput::CloseRequest,
                ),
                EpochInput::idle(),
                EpochInput::idle(),
            ],
            session_start_lead_ms: 3,
            ..TimedTrialConfig::default()
        };
        let result = run_timed_trial(session.clone(), trial).await.unwrap();

        let closing = &result.epochs[1];
        assert!(closing.endpoint_a.visibly_closed_after_update);
        assert!(closing.endpoint_b.visibly_closed_after_update);
        assert_eq!(
            closing.endpoint_a.bd_fep_api_output_bytes,
            session.schedule.gamma(EndpointId::A, 2).unwrap()
        );
        assert_eq!(
            closing.endpoint_b.bd_fep_api_output_bytes,
            session.schedule.gamma(EndpointId::B, 2).unwrap()
        );
        let after = &result.epochs[2];
        assert!(!after.endpoint_a.live_at_start);
        assert!(!after.endpoint_b.live_at_start);
        assert_eq!(after.endpoint_a.bd_fep_api_output_bytes, 0);
        assert_eq!(after.endpoint_b.bd_fep_api_output_bytes, 0);
        assert_eq!(result.tcp_teardown.protocol_close_shutdown_epoch_a, Some(2));
        assert_eq!(result.tcp_teardown.protocol_close_shutdown_epoch_b, Some(2));
        assert!(!result.tcp_teardown.end_of_trial_shutdown_performed_a);
        assert!(!result.tcp_teardown.end_of_trial_shutdown_performed_b);
        assert!(result.summary.all_oracle_comparisons_passed);
    }
}
