//! Reproducible evaluation for the bidirectional datagram construction.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::Serialize;

use crate::config::{ByteSchedule, EndpointId, SessionConfig};
use crate::datagram::{
    AtomicDatagram, AtomicDatagramChannel, DatagramEndpoint, DatagramInputDisposition,
    DatagramKeyMaterial, DatagramReceiveClassification, MAX_UDP_PAYLOAD_BYTES,
    MIN_AUTHENTICATED_WRAPPER_BYTES, maximum_application_payload,
};
use crate::endpoint::ApplicationInput;
use crate::evaluation::{EXECUTABLE_SOURCE_HASH_SCOPE, executable_source_tree_sha256};

#[derive(Clone, Debug)]
pub struct DatagramEvaluationOptions {
    pub session: SessionConfig,
    pub output_dir: PathBuf,
    pub active_repetitions: u32,
    pub performance_repetitions: u32,
    pub passive_sessions: u32,
}

impl DatagramEvaluationOptions {
    pub fn full(session: SessionConfig, output_dir: PathBuf) -> Self {
        Self {
            session,
            output_dir,
            active_repetitions: 30,
            performance_repetitions: 30,
            passive_sessions: 64,
        }
    }

    pub fn quick(session: SessionConfig, output_dir: PathBuf) -> Self {
        Self {
            session,
            output_dir,
            active_repetitions: 3,
            performance_repetitions: 3,
            passive_sessions: 8,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct DatagramConformanceSummary {
    pub assertions_total: u64,
    pub assertions_failed: u64,
    pub exact_chaff_lengths: usize,
    pub authenticated_data_boundary_cases: usize,
    pub active_trials: u32,
    pub replay_trials: u32,
    pub reordered_deliveries: usize,
    pub close_with_loss_first_visible_epoch: Option<u64>,
    pub failures: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ByteDiagnostics {
    pub samples: usize,
    pub bytes: usize,
    pub entropy_bits_per_byte: f64,
    pub bit_one_rate: f64,
    pub byte_chi_square: f64,
    pub lag1_correlation: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DatagramPassiveSummary {
    pub sessions: u32,
    pub epochs_per_session: u32,
    pub data: ByteDiagnostics,
    pub chaff: ByteDiagnostics,
    pub authenticated_nonce_count: usize,
    pub unique_authenticated_nonces: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct DatagramPerformanceSummary {
    pub repetitions: u32,
    pub operations_per_repetition: usize,
    pub requested_payload_bytes: usize,
    pub application_bytes: usize,
    pub median_nanoseconds_per_send_receive: u64,
    pub p95_nanoseconds_per_send_receive: u64,
    pub median_output_throughput_mib_s: f64,
    pub median_goodput_mib_s: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DatagramUdpLoopbackSummary {
    pub identity_epochs: u64,
    pub api_payload_bytes: u64,
    pub socket_sent_payload_bytes: u64,
    pub socket_received_payload_bytes: u64,
    pub useful_application_bytes: u64,
    pub delivered_application_bytes: u64,
    pub close_first_visible_epoch_a: Option<u64>,
    pub close_first_visible_epoch_b: Option<u64>,
    pub datagram_length_mismatches: u64,
    pub elapsed_microseconds: u128,
    pub packet_capture_used: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct DatagramEvaluationSummary {
    pub schema_version: u32,
    pub construction: &'static str,
    pub source_sha256: Option<String>,
    pub source_hash_scope: &'static str,
    pub conformance: DatagramConformanceSummary,
    pub passive: DatagramPassiveSummary,
    pub performance: DatagramPerformanceSummary,
    pub udp_loopback: DatagramUdpLoopbackSummary,
    pub all_protocol_assertions_passed: bool,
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

pub fn run_datagram_evaluation(
    options: &DatagramEvaluationOptions,
) -> Result<DatagramEvaluationSummary, DatagramEvaluationError> {
    options
        .session
        .validate()
        .map_err(|error| DatagramEvaluationError::Configuration(error.to_string()))?;
    fs::create_dir_all(&options.output_dir)?;

    let conformance = run_conformance(options)?;
    let passive = run_passive(options)?;
    let performance = run_performance(options)?;
    let udp_loopback = run_udp_loopback(&options.session)?;
    let source_sha256 = executable_source_tree_sha256(Path::new("."))
        .map_err(|error| DatagramEvaluationError::Evaluation(error.to_string()))?;
    let all_protocol_assertions_passed = conformance.assertions_failed == 0
        && udp_loopback.datagram_length_mismatches == 0
        && udp_loopback.useful_application_bytes == udp_loopback.delivered_application_bytes;

    let summary = DatagramEvaluationSummary {
        schema_version: 1,
        construction: "bidirectional_datagram_fep_with_hidden_fin_ack",
        source_sha256,
        source_hash_scope: EXECUTABLE_SOURCE_HASH_SCOPE,
        conformance,
        passive,
        performance,
        udp_loopback,
        all_protocol_assertions_passed,
        interpretation: "Finite conformance, passive diagnostics, performance, and one-host UDP loopback observations; these measurements do not replace the cryptographic proof or characterize Internet paths.",
    };

    write_json(options.output_dir.join("summary.json"), &summary)?;
    write_report(options.output_dir.join("report.md"), &summary)?;
    write_conformance_csv(
        options.output_dir.join("conformance.csv"),
        &summary.conformance,
    )?;
    write_performance_csv(
        options.output_dir.join("performance.csv"),
        &summary.performance,
    )?;
    Ok(summary)
}

fn run_conformance(
    options: &DatagramEvaluationOptions,
) -> Result<DatagramConformanceSummary, DatagramEvaluationError> {
    let mut assertions = Assertions::default();
    let channel = AtomicDatagramChannel::new([0x31; 32]);
    let mut rng = ChaCha20Rng::seed_from_u64(0x4447_4c45_4e47_5448);

    let mut lengths: Vec<usize> = (0..=1500).collect();
    lengths.push(MAX_UDP_PAYLOAD_BYTES);
    for length in &lengths {
        let ciphertext = channel.send_chaff(*length, &mut rng)?;
        assertions.check(
            format!("chaff_exact_length_{length}"),
            ciphertext.len() == *length,
        );
        assertions.check(
            format!("chaff_decodes_null_{length}"),
            channel.receive(&ciphertext).message == AtomicDatagram::Chaff,
        );
    }

    let data_lengths = [
        MIN_AUTHENTICATED_WRAPPER_BYTES,
        41,
        64,
        128,
        512,
        1000,
        1200,
        1400,
        1500,
        MAX_UDP_PAYLOAD_BYTES,
    ];
    let mut boundary_cases = 0;
    for requested in data_lengths {
        let maximum = maximum_application_payload(requested).unwrap();
        for payload_len in [0, maximum / 2, maximum] {
            boundary_cases += 1;
            let payload: Vec<u8> = (0..payload_len).map(|index| index as u8).collect();
            let mut frame = vec![0_u8; 9];
            frame.extend_from_slice(&payload);
            let ciphertext = channel.send_data(&frame, requested, &mut rng)?;
            assertions.check(
                format!("data_exact_length_{requested}_{payload_len}"),
                ciphertext.len() == requested,
            );
            assertions.check(
                format!("data_round_trip_{requested}_{payload_len}"),
                channel.receive(&ciphertext).message == AtomicDatagram::Data(frame),
            );
        }
    }

    run_varying_schedule_checks(&options.session, &mut assertions)?;
    run_backpressure_checks(&options.session, &mut assertions)?;

    let active_trials = options.active_repetitions.saturating_mul(2);
    let mut replay_trials = 0;
    for repetition in 0..options.active_repetitions {
        for direction in [EndpointId::A, EndpointId::B] {
            run_active_trial(&options.session, repetition, direction, &mut assertions)?;
            replay_trials += 1;
        }
    }

    let reordered_deliveries = run_reordering_check(&options.session, &mut assertions)?;
    let close_epoch = run_close_loss_check(&options.session, &mut assertions)?;

    Ok(DatagramConformanceSummary {
        assertions_total: assertions.total,
        assertions_failed: assertions.failures.len() as u64,
        exact_chaff_lengths: lengths.len(),
        authenticated_data_boundary_cases: boundary_cases,
        active_trials,
        replay_trials,
        reordered_deliveries,
        close_with_loss_first_visible_epoch: close_epoch,
        failures: assertions.failures,
    })
}

fn run_varying_schedule_checks(
    baseline: &SessionConfig,
    assertions: &mut Assertions,
) -> Result<(), DatagramEvaluationError> {
    let mut config = baseline.clone();
    config.max_epochs = 6;
    let a_lengths = vec![40, 41, 64, 512, 1200, 1400];
    let b_lengths = vec![1400, 1200, 512, 64, 41, 40];
    config.schedule.gamma_a = ByteSchedule::Sequence {
        bytes: a_lengths.clone(),
        repeat: false,
    };
    config.schedule.gamma_b = ByteSchedule::Sequence {
        bytes: b_lengths.clone(),
        repeat: false,
    };
    let keys = DatagramKeyMaterial::deterministic(0x51);
    let mut a = DatagramEndpoint::initialize(EndpointId::A, &config, &keys, [0x51; 32])?;
    let mut b = DatagramEndpoint::initialize(EndpointId::B, &config, &keys, [0x52; 32])?;
    for epoch in 1..=config.max_epochs {
        let a_send = a.epoch_send(epoch, ApplicationInput::NoData)?;
        let b_send = b.epoch_send(epoch, ApplicationInput::NoData)?;
        assertions.check(
            format!("varying_schedule_a_{epoch}"),
            a_send.bytes.len() == a_lengths[(epoch - 1) as usize],
        );
        assertions.check(
            format!("varying_schedule_b_{epoch}"),
            b_send.bytes.len() == b_lengths[(epoch - 1) as usize],
        );
        let _ = a.epoch_receive(epoch, &b_send.bytes)?;
        let _ = b.epoch_receive(epoch, &a_send.bytes)?;
    }
    Ok(())
}

fn run_backpressure_checks(
    baseline: &SessionConfig,
    assertions: &mut Assertions,
) -> Result<(), DatagramEvaluationError> {
    let mut config = baseline.clone();
    config.max_epochs = 2;
    config.schedule.gamma_a = ByteSchedule::Sequence {
        bytes: vec![
            MIN_AUTHENTICATED_WRAPPER_BYTES - 1,
            MIN_AUTHENTICATED_WRAPPER_BYTES,
        ],
        repeat: false,
    };
    config.schedule.gamma_b = config.schedule.gamma_a.clone();
    let keys = DatagramKeyMaterial::deterministic(0x61);
    let mut a = DatagramEndpoint::initialize(EndpointId::A, &config, &keys, [0x61; 32])?;
    let first = a.epoch_send(1, ApplicationInput::Data(Vec::new()))?;
    let second = a.epoch_send(2, ApplicationInput::Data(Vec::new()))?;
    assertions.check(
        "data_backpressured_below_control_fit",
        first.input_disposition == DatagramInputDisposition::DataBackpressured,
    );
    assertions.check(
        "empty_data_accepted_at_control_fit",
        second.input_disposition == DatagramInputDisposition::DataAccepted,
    );
    Ok(())
}

fn run_active_trial(
    config: &SessionConfig,
    repetition: u32,
    target_sender: EndpointId,
    assertions: &mut Assertions,
) -> Result<(), DatagramEvaluationError> {
    let seed = 0xAC71_0000_u64 + u64::from(repetition) * 2 + target_sender as u64;
    let keys = DatagramKeyMaterial::deterministic(seed);
    let mut a = DatagramEndpoint::initialize(EndpointId::A, config, &keys, seed_bytes(seed, 0xA1))?;
    let mut b = DatagramEndpoint::initialize(EndpointId::B, config, &keys, seed_bytes(seed, 0xB2))?;
    let a_payload = format!("a-{repetition}").into_bytes();
    let b_payload = format!("b-{repetition}").into_bytes();
    let a_send = a.epoch_send(1, ApplicationInput::Data(a_payload.clone()))?;
    let b_send = b.epoch_send(1, ApplicationInput::Data(b_payload.clone()))?;

    let mut targeted = if target_sender == EndpointId::A {
        a_send.bytes.clone()
    } else {
        b_send.bytes.clone()
    };
    match repetition % 4 {
        0 => {
            let middle = targeted.len() / 2;
            targeted[middle] ^= 1;
        }
        1 => {
            targeted.pop();
        }
        2 => targeted.push(0xA5),
        _ => {
            let mut mutation_rng = ChaCha20Rng::seed_from_u64(seed ^ 0x4d55_5441_5445);
            mutation_rng.fill(&mut targeted[..]);
        }
    }

    let (a_receive, b_receive) = if target_sender == EndpointId::A {
        (
            a.epoch_receive(1, &b_send.bytes)?,
            b.epoch_receive(1, &targeted)?,
        )
    } else {
        (
            a.epoch_receive(1, &targeted)?,
            b.epoch_receive(1, &a_send.bytes)?,
        )
    };
    let target_receive = if target_sender == EndpointId::A {
        &b_receive
    } else {
        &a_receive
    };
    let opposite_receive = if target_sender == EndpointId::A {
        &a_receive
    } else {
        &b_receive
    };
    let opposite_payload = if target_sender == EndpointId::A {
        &b_payload
    } else {
        &a_payload
    };
    assertions.check(
        format!("active_no_forgery_{repetition}_{target_sender:?}"),
        target_receive.application_data.is_none()
            && target_receive.classification
                == DatagramReceiveClassification::AuthenticationFailure,
    );
    assertions.check(
        format!("active_cross_direction_{repetition}_{target_sender:?}"),
        opposite_receive.application_data.as_ref() == Some(opposite_payload),
    );

    let recovery_payload = format!("recovery-{repetition}-{target_sender:?}").into_bytes();
    let a_input = if target_sender == EndpointId::A {
        ApplicationInput::Data(recovery_payload.clone())
    } else {
        ApplicationInput::NoData
    };
    let b_input = if target_sender == EndpointId::B {
        ApplicationInput::Data(recovery_payload.clone())
    } else {
        ApplicationInput::NoData
    };
    let a_recovery = a.epoch_send(2, a_input)?;
    let b_recovery = b.epoch_send(2, b_input)?;
    let a_receive_recovery = a.epoch_receive(2, &b_recovery.bytes)?;
    let b_receive_recovery = b.epoch_receive(2, &a_recovery.bytes)?;
    let recovered = if target_sender == EndpointId::A {
        &b_receive_recovery
    } else {
        &a_receive_recovery
    };
    assertions.check(
        format!("active_independent_recovery_{repetition}_{target_sender:?}"),
        recovered.application_data.as_ref() == Some(&recovery_payload),
    );

    let _ = a.epoch_send(3, ApplicationInput::NoData)?;
    let _ = b.epoch_send(3, ApplicationInput::NoData)?;
    let replayed = if target_sender == EndpointId::A {
        b.epoch_receive(3, &a_recovery.bytes)?
    } else {
        a.epoch_receive(3, &b_recovery.bytes)?
    };
    assertions.check(
        format!("replay_rejected_{repetition}_{target_sender:?}"),
        replayed.application_data.is_none()
            && replayed.classification == DatagramReceiveClassification::Replay,
    );
    Ok(())
}

fn run_reordering_check(
    config: &SessionConfig,
    assertions: &mut Assertions,
) -> Result<usize, DatagramEvaluationError> {
    let keys = DatagramKeyMaterial::deterministic(0x7007);
    let mut a = DatagramEndpoint::initialize(EndpointId::A, config, &keys, [0x71; 32])?;
    let mut b = DatagramEndpoint::initialize(EndpointId::B, config, &keys, [0x72; 32])?;
    let mut from_a = Vec::new();
    let mut from_b = Vec::new();
    for epoch in 1..=6 {
        from_a.push(
            a.epoch_send(epoch, ApplicationInput::Data(vec![epoch as u8]))?
                .bytes,
        );
        from_b.push(b.epoch_send(epoch, ApplicationInput::NoData)?.bytes);
    }
    let order = [2_usize, 0, 5, 1, 4, 3];
    for (receive_index, source_index) in order.iter().enumerate() {
        let epoch = receive_index as u64 + 1;
        let at_b = b.epoch_receive(epoch, &from_a[*source_index])?;
        let _ = a.epoch_receive(epoch, &from_b[*source_index])?;
        assertions.check(
            format!("out_of_order_delivery_{receive_index}"),
            at_b.application_data == Some(vec![(*source_index + 1) as u8]),
        );
    }
    Ok(order.len())
}

fn run_close_loss_check(
    baseline: &SessionConfig,
    assertions: &mut Assertions,
) -> Result<Option<u64>, DatagramEvaluationError> {
    let mut config = baseline.clone();
    config.max_epochs = 8;
    let keys = DatagramKeyMaterial::deterministic(0xC105E);
    let mut a = DatagramEndpoint::initialize(EndpointId::A, &config, &keys, [0xCA; 32])?;
    let mut b = DatagramEndpoint::initialize(EndpointId::B, &config, &keys, [0xCB; 32])?;
    let mut first_visible = None;

    for epoch in 1..=8 {
        let input = if epoch == 2 {
            ApplicationInput::CloseRequest
        } else {
            ApplicationInput::NoData
        };
        let a_send = a.epoch_send(epoch, input.clone())?;
        let b_send = b.epoch_send(epoch, input)?;
        let a_to_b: &[u8] = if epoch == 2 || epoch == 3 {
            &[]
        } else {
            &a_send.bytes
        };
        let b_to_a: &[u8] = if epoch == 2 { &[] } else { &b_send.bytes };
        let b_receive = b.epoch_receive(epoch, a_to_b)?;
        let a_receive = a.epoch_receive(epoch, b_to_a)?;
        let close_a = a_send.close || a_receive.close;
        let close_b = b_send.close || b_receive.close;
        if first_visible.is_none() && (close_a || close_b) {
            first_visible = Some(epoch);
        }
        a.apply_close_state_update(close_a);
        b.apply_close_state_update(close_b);
    }
    assertions.check(
        "loss_delays_close_to_public_bucket",
        first_visible == Some(8),
    );
    assertions.check("close_eventually_visible_at_a", a.snapshot().visibly_closed);
    assertions.check("close_eventually_visible_at_b", b.snapshot().visibly_closed);
    assertions.check(
        "close_ack_sent_both_directions",
        a.snapshot().peer_fin_ack_sent && b.snapshot().peer_fin_ack_sent,
    );
    Ok(first_visible)
}

fn run_passive(
    options: &DatagramEvaluationOptions,
) -> Result<DatagramPassiveSummary, DatagramEvaluationError> {
    const EPOCHS: u32 = 8;
    let mut data_bytes = Vec::new();
    let mut chaff_bytes = Vec::new();
    let mut nonces = Vec::new();
    for session in 0..options.passive_sessions {
        let keys = DatagramKeyMaterial::deterministic(0x5000_0000 + u64::from(session));
        let channel = AtomicDatagramChannel::new(keys.a_to_b);
        let mut rng = ChaCha20Rng::seed_from_u64(0x6000_0000 + u64::from(session));
        for epoch in 0..EPOCHS {
            let payload = vec![(session as u8).wrapping_add(epoch as u8); 600];
            let data = channel.send_data(&payload, 1200, &mut rng)?;
            let chaff = channel.send_chaff(1200, &mut rng)?;
            nonces.push(data[..12].to_vec());
            nonces.push(chaff[..12].to_vec());
            data_bytes.extend_from_slice(&data);
            chaff_bytes.extend_from_slice(&chaff);
        }
    }
    let unique: HashSet<Vec<u8>> = nonces.iter().cloned().collect();
    Ok(DatagramPassiveSummary {
        sessions: options.passive_sessions,
        epochs_per_session: EPOCHS,
        data: byte_diagnostics(&data_bytes, (options.passive_sessions * EPOCHS) as usize),
        chaff: byte_diagnostics(&chaff_bytes, (options.passive_sessions * EPOCHS) as usize),
        authenticated_nonce_count: nonces.len(),
        unique_authenticated_nonces: unique.len(),
    })
}

fn byte_diagnostics(bytes: &[u8], samples: usize) -> ByteDiagnostics {
    let mut counts = [0_u64; 256];
    let mut ones = 0_u64;
    for byte in bytes {
        counts[*byte as usize] += 1;
        ones += u64::from(byte.count_ones());
    }
    let length = bytes.len() as f64;
    let entropy = counts
        .iter()
        .filter(|count| **count != 0)
        .map(|count| {
            let probability = *count as f64 / length;
            -probability * probability.log2()
        })
        .sum();
    let expected = length / 256.0;
    let chi_square = counts
        .iter()
        .map(|count| {
            let delta = *count as f64 - expected;
            delta * delta / expected
        })
        .sum();
    let correlation = if bytes.len() < 2 {
        0.0
    } else {
        let mean = bytes.iter().map(|byte| f64::from(*byte)).sum::<f64>() / length;
        let numerator = bytes
            .windows(2)
            .map(|pair| (f64::from(pair[0]) - mean) * (f64::from(pair[1]) - mean))
            .sum::<f64>();
        let denominator = bytes
            .iter()
            .map(|byte| {
                let delta = f64::from(*byte) - mean;
                delta * delta
            })
            .sum::<f64>();
        numerator / denominator
    };
    ByteDiagnostics {
        samples,
        bytes: bytes.len(),
        entropy_bits_per_byte: entropy,
        bit_one_rate: ones as f64 / (length * 8.0),
        byte_chi_square: chi_square,
        lag1_correlation: correlation,
    }
}

fn run_performance(
    options: &DatagramEvaluationOptions,
) -> Result<DatagramPerformanceSummary, DatagramEvaluationError> {
    const OPERATIONS: usize = 512;
    const REQUESTED: usize = 1200;
    const APPLICATION: usize = 600;
    let mut samples = Vec::new();
    for repetition in 0..options.performance_repetitions {
        let keys = DatagramKeyMaterial::deterministic(0x8000_0000 + u64::from(repetition));
        let channel = AtomicDatagramChannel::new(keys.a_to_b);
        let mut rng = ChaCha20Rng::seed_from_u64(0x9000_0000 + u64::from(repetition));
        let payload = vec![repetition as u8; APPLICATION];
        let start = Instant::now();
        for _ in 0..OPERATIONS {
            let ciphertext = channel.send_data(&payload, REQUESTED, &mut rng)?;
            let round_trip_matches = matches!(
                channel.receive(&ciphertext).message,
                AtomicDatagram::Data(received) if received == payload
            );
            if !round_trip_matches {
                return Err(DatagramEvaluationError::Assertion(
                    "performance round trip mismatch".into(),
                ));
            }
        }
        samples.push(start.elapsed().as_nanos() as u64 / OPERATIONS as u64);
    }
    samples.sort_unstable();
    let median = percentile(&samples, 50);
    let p95 = percentile(&samples, 95);
    let seconds = median as f64 / 1_000_000_000.0;
    Ok(DatagramPerformanceSummary {
        repetitions: options.performance_repetitions,
        operations_per_repetition: OPERATIONS,
        requested_payload_bytes: REQUESTED,
        application_bytes: APPLICATION,
        median_nanoseconds_per_send_receive: median,
        p95_nanoseconds_per_send_receive: p95,
        median_output_throughput_mib_s: REQUESTED as f64 / seconds / (1024.0 * 1024.0),
        median_goodput_mib_s: APPLICATION as f64 / seconds / (1024.0 * 1024.0),
    })
}

fn run_udp_loopback(
    config: &SessionConfig,
) -> Result<DatagramUdpLoopbackSummary, DatagramEvaluationError> {
    let socket_a = UdpSocket::bind("127.0.0.1:0")?;
    let socket_b = UdpSocket::bind("127.0.0.1:0")?;
    socket_a.connect(socket_b.local_addr()?)?;
    socket_b.connect(socket_a.local_addr()?)?;
    socket_a.set_read_timeout(Some(Duration::from_secs(1)))?;
    socket_b.set_read_timeout(Some(Duration::from_secs(1)))?;

    let keys = DatagramKeyMaterial::deterministic(0x5544_505f_4c4f_4f50);
    let mut a = DatagramEndpoint::initialize(EndpointId::A, config, &keys, [0xDA; 32])?;
    let mut b = DatagramEndpoint::initialize(EndpointId::B, config, &keys, [0xDB; 32])?;
    let mut buffer_a = vec![0_u8; MAX_UDP_PAYLOAD_BYTES];
    let mut buffer_b = vec![0_u8; MAX_UDP_PAYLOAD_BYTES];
    let mut api = 0_u64;
    let mut sent = 0_u64;
    let mut received = 0_u64;
    let mut useful = 0_u64;
    let mut delivered = 0_u64;
    let mut mismatches = 0_u64;
    let start = Instant::now();

    for epoch in 1..=10 {
        let a_payload = vec![epoch as u8; 600];
        let b_payload = vec![(epoch as u8).wrapping_add(0x40); 500];
        useful += (a_payload.len() + b_payload.len()) as u64;
        let a_send = a.epoch_send(epoch, ApplicationInput::Data(a_payload.clone()))?;
        let b_send = b.epoch_send(epoch, ApplicationInput::Data(b_payload.clone()))?;
        api += (a_send.bytes.len() + b_send.bytes.len()) as u64;
        let sent_a = socket_a.send(&a_send.bytes)?;
        let sent_b = socket_b.send(&b_send.bytes)?;
        sent += (sent_a + sent_b) as u64;
        let read_at_a = socket_a.recv(&mut buffer_a)?;
        let read_at_b = socket_b.recv(&mut buffer_b)?;
        received += (read_at_a + read_at_b) as u64;
        if sent_a != a_send.bytes.len()
            || sent_b != b_send.bytes.len()
            || read_at_a != b_send.bytes.len()
            || read_at_b != a_send.bytes.len()
        {
            mismatches += 1;
        }
        let at_a = a.epoch_receive(epoch, &buffer_a[..read_at_a])?;
        let at_b = b.epoch_receive(epoch, &buffer_b[..read_at_b])?;
        if at_a.application_data.as_ref() == Some(&b_payload) {
            delivered += b_payload.len() as u64;
        }
        if at_b.application_data.as_ref() == Some(&a_payload) {
            delivered += a_payload.len() as u64;
        }
    }

    let close_config = config.clone();
    let close_keys = DatagramKeyMaterial::deterministic(0xC105_E100);
    let mut close_a =
        DatagramEndpoint::initialize(EndpointId::A, &close_config, &close_keys, [0xEA; 32])?;
    let mut close_b =
        DatagramEndpoint::initialize(EndpointId::B, &close_config, &close_keys, [0xEB; 32])?;
    let mut first_a = None;
    let mut first_b = None;
    for epoch in 1..=8 {
        let input = if epoch == 2 {
            ApplicationInput::CloseRequest
        } else {
            ApplicationInput::NoData
        };
        let a_send = close_a.epoch_send(epoch, input.clone())?;
        let b_send = close_b.epoch_send(epoch, input)?;
        if !a_send.bytes.is_empty() {
            socket_a.send(&a_send.bytes)?;
        }
        if !b_send.bytes.is_empty() {
            socket_b.send(&b_send.bytes)?;
        }
        let read_at_a = if b_send.bytes.is_empty() {
            0
        } else {
            socket_a.recv(&mut buffer_a)?
        };
        let read_at_b = if a_send.bytes.is_empty() {
            0
        } else {
            socket_b.recv(&mut buffer_b)?
        };
        let at_a = close_a.epoch_receive(epoch, &buffer_a[..read_at_a])?;
        let at_b = close_b.epoch_receive(epoch, &buffer_b[..read_at_b])?;
        let visible_a = a_send.close || at_a.close;
        let visible_b = b_send.close || at_b.close;
        if visible_a && first_a.is_none() {
            first_a = Some(epoch);
        }
        if visible_b && first_b.is_none() {
            first_b = Some(epoch);
        }
        close_a.apply_close_state_update(visible_a);
        close_b.apply_close_state_update(visible_b);
    }

    Ok(DatagramUdpLoopbackSummary {
        identity_epochs: 10,
        api_payload_bytes: api,
        socket_sent_payload_bytes: sent,
        socket_received_payload_bytes: received,
        useful_application_bytes: useful,
        delivered_application_bytes: delivered,
        close_first_visible_epoch_a: first_a,
        close_first_visible_epoch_b: first_b,
        datagram_length_mismatches: mismatches,
        elapsed_microseconds: start.elapsed().as_micros(),
        packet_capture_used: false,
    })
}

fn percentile(sorted: &[u64], percentile: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (percentile * sorted.len()).div_ceil(100).max(1);
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

fn seed_bytes(seed: u64, marker: u8) -> [u8; 32] {
    let mut output = [marker; 32];
    output[..8].copy_from_slice(&seed.to_be_bytes());
    output
}

fn write_json(path: PathBuf, value: &impl Serialize) -> Result<(), DatagramEvaluationError> {
    let file = File::create(path)?;
    serde_json::to_writer_pretty(BufWriter::new(file), value)?;
    Ok(())
}

fn write_conformance_csv(
    path: PathBuf,
    summary: &DatagramConformanceSummary,
) -> Result<(), DatagramEvaluationError> {
    let mut writer = csv::Writer::from_path(path)?;
    writer.write_record(["metric", "value"])?;
    for (metric, value) in [
        ("assertions_total", summary.assertions_total.to_string()),
        ("assertions_failed", summary.assertions_failed.to_string()),
        (
            "exact_chaff_lengths",
            summary.exact_chaff_lengths.to_string(),
        ),
        ("active_trials", summary.active_trials.to_string()),
        ("replay_trials", summary.replay_trials.to_string()),
        (
            "reordered_deliveries",
            summary.reordered_deliveries.to_string(),
        ),
    ] {
        writer.write_record([metric, &value])?;
    }
    writer.flush()?;
    Ok(())
}

fn write_performance_csv(
    path: PathBuf,
    summary: &DatagramPerformanceSummary,
) -> Result<(), DatagramEvaluationError> {
    let mut writer = csv::Writer::from_path(path)?;
    writer.write_record([
        "repetitions",
        "operations_per_repetition",
        "requested_payload_bytes",
        "application_bytes",
        "median_ns",
        "p95_ns",
        "median_output_mib_s",
        "median_goodput_mib_s",
    ])?;
    writer.serialize((
        summary.repetitions,
        summary.operations_per_repetition,
        summary.requested_payload_bytes,
        summary.application_bytes,
        summary.median_nanoseconds_per_send_receive,
        summary.p95_nanoseconds_per_send_receive,
        summary.median_output_throughput_mib_s,
        summary.median_goodput_mib_s,
    ))?;
    writer.flush()?;
    Ok(())
}

fn write_report(
    path: PathBuf,
    summary: &DatagramEvaluationSummary,
) -> Result<(), DatagramEvaluationError> {
    let mut writer = BufWriter::new(File::create(path)?);
    writeln!(writer, "# Bidirectional datagram FEP evaluation")?;
    writeln!(writer)?;
    writeln!(
        writer,
        "All protocol assertions passed: **{}**.",
        summary.all_protocol_assertions_passed
    )?;
    writeln!(writer)?;
    writeln!(writer, "## Conformance and active behavior")?;
    writeln!(writer)?;
    writeln!(writer, "| Metric | Result |")?;
    writeln!(writer, "|---|---:|")?;
    writeln!(
        writer,
        "| Assertions | {} / {} passed |",
        summary.conformance.assertions_total - summary.conformance.assertions_failed,
        summary.conformance.assertions_total
    )?;
    writeln!(
        writer,
        "| Exact chaff lengths | {} |",
        summary.conformance.exact_chaff_lengths
    )?;
    writeln!(
        writer,
        "| Authenticated data boundary cases | {} |",
        summary.conformance.authenticated_data_boundary_cases
    )?;
    writeln!(
        writer,
        "| Active mutation trials | {} |",
        summary.conformance.active_trials
    )?;
    writeln!(
        writer,
        "| Replay trials | {} |",
        summary.conformance.replay_trials
    )?;
    writeln!(
        writer,
        "| Reordered deliveries | {} |",
        summary.conformance.reordered_deliveries
    )?;
    writeln!(
        writer,
        "| Loss-delayed close epoch | {} |",
        summary
            .conformance
            .close_with_loss_first_visible_epoch
            .map_or_else(|| "none".to_string(), |epoch| epoch.to_string())
    )?;
    writeln!(writer)?;
    writeln!(writer, "## Passive byte diagnostics")?;
    writeln!(writer)?;
    writeln!(
        writer,
        "| Class | Bytes | Entropy (bits/B) | Bit-one rate | Chi-square | Lag-1 corr. |"
    )?;
    writeln!(writer, "|---|---:|---:|---:|---:|---:|")?;
    for (name, row) in [
        ("DATA", &summary.passive.data),
        ("CHAFF", &summary.passive.chaff),
    ] {
        writeln!(
            writer,
            "| {name} | {} | {:.6} | {:.6} | {:.3} | {:.6} |",
            row.bytes,
            row.entropy_bits_per_byte,
            row.bit_one_rate,
            row.byte_chi_square,
            row.lag1_correlation
        )?;
    }
    writeln!(writer)?;
    writeln!(
        writer,
        "Authenticated nonce prefixes were unique in {}/{} observed outputs.",
        summary.passive.unique_authenticated_nonces, summary.passive.authenticated_nonce_count
    )?;
    writeln!(writer)?;
    writeln!(writer, "## Performance and UDP loopback")?;
    writeln!(writer)?;
    writeln!(
        writer,
        "The median atomic 600-byte send/receive at a 1,200-byte public length was {} ns (p95 {} ns), {:.3} MiB/s output throughput and {:.3} MiB/s goodput.",
        summary.performance.median_nanoseconds_per_send_receive,
        summary.performance.p95_nanoseconds_per_send_receive,
        summary.performance.median_output_throughput_mib_s,
        summary.performance.median_goodput_mib_s
    )?;
    writeln!(
        writer,
        "The real UDP loopback run accounted for {}/{}/{} bytes at the API/socket-send/socket-receive layers, delivered {}/{} useful bytes, and observed visible close at epochs {}/{}. No packet capture was used; IP/UDP headers and path fragmentation are therefore unmeasured.",
        summary.udp_loopback.api_payload_bytes,
        summary.udp_loopback.socket_sent_payload_bytes,
        summary.udp_loopback.socket_received_payload_bytes,
        summary.udp_loopback.delivered_application_bytes,
        summary.udp_loopback.useful_application_bytes,
        summary
            .udp_loopback
            .close_first_visible_epoch_a
            .map_or_else(|| "none".to_string(), |epoch| epoch.to_string()),
        summary
            .udp_loopback
            .close_first_visible_epoch_b
            .map_or_else(|| "none".to_string(), |epoch| epoch.to_string())
    )?;
    writeln!(writer)?;
    writeln!(writer, "## Interpretation")?;
    writeln!(writer)?;
    writeln!(writer, "{}", summary.interpretation)?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum DatagramEvaluationError {
    #[error("invalid evaluation configuration: {0}")]
    Configuration(String),
    #[error("evaluation support failed: {0}")]
    Evaluation(String),
    #[error("evaluation assertion failed: {0}")]
    Assertion(String),
    #[error(transparent)]
    Datagram(#[from] crate::datagram::DatagramError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Csv(#[from] csv::Error),
}
