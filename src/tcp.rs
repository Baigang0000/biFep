//! Real TCP loopback adapter and offline packet-capture analysis.
//!
//! TCP is an adapter around the same [`Endpoint`](crate::endpoint::Endpoint)
//! state machines used by the deterministic conformance harness.  Logical
//! epochs are coordinated over in-process Tokio channels, not inferred from
//! TCP reads, writes, packets, or timing.  The byte-mutating proxy is told the
//! exact pre-MiTM API output length for each direction, transforms both
//! immutable same-epoch byte strings with [`DeterministicMitm`], and then
//! forwards the selected delivery streams.
//!
//! The deterministic harness remains authoritative for exact datastream
//! mutation assertions.  This module records implementation observations:
//! BD-FEP API output, every socket-write request and accepted length, actual
//! read fragmentation, timeouts/EOF, and TCP FIN/RST evidence from a capture.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use pcap_parser::pcapng::Block;
use pcap_parser::traits::PcapNGPacketBlock;
use pcap_parser::{LegacyPcapSlice, Linktype, PcapBlockOwned, PcapNGSlice};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant as TokioInstant, timeout_at};

use crate::config::{Direction, EndpointId, SessionConfig};
use crate::coordinator::EpochInput;
use crate::crypto::KeyMaterial;
use crate::endpoint::{
    ApplicationInput, Endpoint, EndpointError, EndpointSnapshot, InputDisposition, ReceiveOutput,
    SendOutput,
};
use crate::mitm::{
    BidirectionalMitmConfig, BidirectionalMitmEpochResult, DeterministicMitm, DirectionMitmConfig,
    DirectionMitmResult, EpochMitmPlan, MitmError, Mutation,
};
use crate::trace::{
    ApplicationInputTrace, AssertionTrace, CloseUpdateTrace, DirectionEpochTrace,
    EndpointEpochTrace, EndpointStateTrace, EpochTimingTrace, EpochTrace, HarnessKind,
    OperationTimingTrace, ReceiveCompletion, ReceiveOperationTrace, RunManifestTrace, RunTrace,
    SendOperationTrace, SocketWriteTrace, TcpFlagsTrace, TcpSegmentTrace,
    authoritative_operation_order,
};

const CONTROL_QUEUE_CAPACITY: usize = 16;
const SOCKET_READ_CHUNK: usize = 16 * 1024;

/// Addresses of the two real data connections.
///
/// The coordinator channels are Tokio MPSC queues and therefore have no
/// socket address and cannot accidentally enter a packet capture.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpTopology {
    pub endpoint_a_local: String,
    pub proxy_a_local: String,
    pub endpoint_b_local: String,
    pub proxy_b_local: String,
    pub endpoint_a_port: u16,
    pub proxy_a_port: u16,
    pub endpoint_b_port: u16,
    pub proxy_b_port: u16,
    pub control_transport: String,
}

impl TcpTopology {
    pub const fn capture_ports(&self) -> TcpDataPorts {
        TcpDataPorts {
            proxy_a_port: self.proxy_a_port,
            proxy_b_port: self.proxy_b_port,
        }
    }
}

/// The stable listener-side port mapping needed to interpret both proxy hops.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpDataPorts {
    /// Listener adjacent to endpoint A.
    pub proxy_a_port: u16,
    /// Listener adjacent to endpoint B.
    pub proxy_b_port: u16,
}

impl TcpDataPorts {
    pub fn validate(self) -> Result<(), PcapAnalysisError> {
        if self.proxy_a_port == 0 || self.proxy_b_port == 0 {
            return Err(PcapAnalysisError::InvalidPortMap(
                "TCP data ports must be nonzero".to_owned(),
            ));
        }
        if self.proxy_a_port == self.proxy_b_port {
            return Err(PcapAnalysisError::InvalidPortMap(
                "proxy A and proxy B must use distinct ports".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn as_set(self) -> BTreeSet<u16> {
        [self.proxy_a_port, self.proxy_b_port].into_iter().collect()
    }
}

/// Which measured socket call produced an observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpIoHop {
    EndpointToProxy,
    ProxyToEndpoint,
}

/// The endpoint-adjacent side of one proxy hop.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpEndpointSide {
    A,
    B,
}

impl From<EndpointId> for TcpEndpointSide {
    fn from(value: EndpointId) -> Self {
        match value {
            EndpointId::A => Self::A,
            EndpointId::B => Self::B,
        }
    }
}

/// An actual `read` return, including the exact bytes returned by the OS.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpReadFragment {
    pub direction: Direction,
    pub hop: TcpIoHop,
    pub side: TcpEndpointSide,
    pub read_index: u64,
    pub requested_capacity_bytes: usize,
    pub bytes: Vec<u8>,
    pub timing: OperationTimingTrace,
}

/// Result of reading a coordinator-authorized byte count.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpReadReport {
    pub direction: Direction,
    pub hop: TcpIoHop,
    pub side: TcpEndpointSide,
    pub authorized_bytes: usize,
    pub received_bytes: usize,
    pub deadline_ms: u64,
    pub fragments: Vec<TcpReadFragment>,
    pub timed_out: bool,
    pub eof_before_authorized_length: bool,
    pub io_error: Option<String>,
}

impl TcpReadReport {
    pub fn stream(&self) -> Vec<u8> {
        self.fragments
            .iter()
            .flat_map(|fragment| fragment.bytes.iter().copied())
            .collect()
    }

    pub fn completion(&self) -> ReceiveCompletion {
        if self.timed_out {
            ReceiveCompletion::Timeout
        } else if self.eof_before_authorized_length || self.io_error.is_some() {
            ReceiveCompletion::Stall
        } else {
            ReceiveCompletion::Completed
        }
    }
}

/// Socket observations for one wire direction and epoch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpDirectionDiagnostics {
    pub direction: Direction,
    /// Endpoint-side socket writes of the exact BD-FEP API output.
    pub endpoint_socket_writes: Vec<SocketWriteTrace>,
    /// Actual proxy reads collecting that API output.
    pub proxy_collection: TcpReadReport,
    /// Proxy-side writes of the transformed/queued delivery stream.
    pub proxy_delivery_socket_writes: Vec<SocketWriteTrace>,
    /// Actual receiver reads before its single epoch receive call.
    pub receiver_reads: TcpReadReport,
}

/// A conservative implementation-level denial-of-service classification.
///
/// These labels are observations, not new protocol outputs.  In particular,
/// `ProtocolBufferingStall` does not create resynchronization or application
/// EOF; it merely records that a length-changing active attack left an
/// authenticated-stream parser unable to produce more objects in this epoch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TcpDosClassification {
    ReceiveDeadlineExpired {
        direction: Direction,
        authorized_bytes: usize,
        received_bytes: usize,
    },
    PrematureTransportEof {
        direction: Direction,
        authorized_bytes: usize,
        received_bytes: usize,
    },
    TransportError {
        direction: Direction,
        detail: String,
    },
    ProtocolBufferingStall {
        direction: Direction,
        api_bytes: usize,
        post_mitm_bytes: usize,
        delivered_bytes: usize,
        detail: String,
    },
    AuthenticationOrParsingFailure {
        direction: Direction,
        detail: String,
    },
}

/// TCP-specific evidence attached to one logical epoch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpEpochDiagnostics {
    pub epoch: u64,
    pub a_to_b: TcpDirectionDiagnostics,
    pub b_to_a: TcpDirectionDiagnostics,
    pub denial_of_service: Vec<TcpDosClassification>,
}

/// A FIN/EOF/RST-related adapter observation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TcpCloseObservation {
    EndpointWriteShutdown {
        epoch: u64,
        endpoint: EndpointId,
        after_visible_close: bool,
    },
    ProxyObservedEndpointEof {
        epoch: u64,
        direction: Direction,
        observed: bool,
        timed_out: bool,
        detail: Option<String>,
    },
    ProxyPropagatedFin {
        epoch: u64,
        direction: Direction,
        receiver_was_visibly_closed: bool,
    },
    EndpointObservedProxyEof {
        epoch: u64,
        endpoint: EndpointId,
        observed: bool,
        timed_out: bool,
        detail: Option<String>,
    },
    /// Cleanup after the requested workload, not a protocol close signal.
    TrialTeardown {
        endpoint: EndpointId,
        protocol_was_visibly_closed: bool,
        protocol_write_shutdown_already_done: bool,
        teardown_write_shutdown_performed: bool,
    },
    SocketError {
        epoch: u64,
        endpoint: Option<EndpointId>,
        direction: Option<Direction>,
        detail: String,
    },
}

/// Complete result of one real TCP loopback run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpTrialResult {
    pub trace: RunTrace,
    pub topology: TcpTopology,
    pub network_epochs: Vec<TcpEpochDiagnostics>,
    pub close_observations: Vec<TcpCloseObservation>,
}

/// Listener binding options for a TCP trial.
///
/// Fixed ports allow PktMon filters to be installed before a run. Ephemeral
/// ports remain the default for tests and concurrent trials.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpTrialOptions {
    pub proxy_a_port: Option<u16>,
    pub proxy_b_port: Option<u16>,
}

impl TcpTrialOptions {
    pub fn fixed(proxy_a_port: u16, proxy_b_port: u16) -> Result<Self, TcpHarnessError> {
        let options = Self {
            proxy_a_port: Some(proxy_a_port),
            proxy_b_port: Some(proxy_b_port),
        };
        options.validate()?;
        Ok(options)
    }

    fn validate(&self) -> Result<(), TcpHarnessError> {
        match (self.proxy_a_port, self.proxy_b_port) {
            (Some(a), Some(b)) if a == 0 || b == 0 || a == b => {
                Err(TcpHarnessError::InvalidNetworkOptions(
                    "fixed ports must be nonzero and distinct".to_owned(),
                ))
            }
            (Some(_), None) | (None, Some(_)) => Err(TcpHarnessError::InvalidNetworkOptions(
                "set both proxy listener ports or leave both ephemeral".to_owned(),
            )),
            _ => Ok(()),
        }
    }

    pub fn planned_capture_ports(&self) -> Option<TcpDataPorts> {
        Some(TcpDataPorts {
            proxy_a_port: self.proxy_a_port?,
            proxy_b_port: self.proxy_b_port?,
        })
    }
}

/// Run a logical-epoch trial over two real loopback TCP connections.
///
/// Ordering is literal: input A/B, send A, send B, collect both exact API
/// outputs, transform both, receive B, receive A, combine close outputs, then
/// apply both absorbing updates.  TCP reads are bounded by
/// `config.tcp_receive_timeout_ms`.
pub async fn run_tcp_trial(
    config: SessionConfig,
    mitm_config: BidirectionalMitmConfig,
    inputs: Vec<EpochInput>,
) -> Result<TcpTrialResult, TcpHarnessError> {
    let keys = KeyMaterial::deterministic(config.deterministic_seed);
    run_tcp_trial_with_keys_and_options(
        config,
        keys,
        mitm_config,
        inputs,
        TcpTrialOptions::default(),
    )
    .await
}

/// Run with optional fixed proxy listener ports.
pub async fn run_tcp_trial_with_options(
    config: SessionConfig,
    mitm_config: BidirectionalMitmConfig,
    inputs: Vec<EpochInput>,
    options: TcpTrialOptions,
) -> Result<TcpTrialResult, TcpHarnessError> {
    let keys = KeyMaterial::deterministic(config.deterministic_seed);
    run_tcp_trial_with_keys_and_options(config, keys, mitm_config, inputs, options).await
}

/// Equivalent to [`run_tcp_trial`] with explicitly provisioned key material.
pub async fn run_tcp_trial_with_keys(
    config: SessionConfig,
    keys: KeyMaterial,
    mitm_config: BidirectionalMitmConfig,
    inputs: Vec<EpochInput>,
) -> Result<TcpTrialResult, TcpHarnessError> {
    run_tcp_trial_with_keys_and_options(
        config,
        keys,
        mitm_config,
        inputs,
        TcpTrialOptions::default(),
    )
    .await
}

pub async fn run_tcp_trial_with_keys_and_options(
    config: SessionConfig,
    keys: KeyMaterial,
    mitm_config: BidirectionalMitmConfig,
    inputs: Vec<EpochInput>,
    options: TcpTrialOptions,
) -> Result<TcpTrialResult, TcpHarnessError> {
    config
        .validate()
        .map_err(|error| TcpHarnessError::InvalidConfiguration(error.to_string()))?;
    mitm_config.validate()?;
    options.validate()?;
    if u64::try_from(inputs.len()).unwrap_or(u64::MAX) > config.max_epochs {
        return Err(TcpHarnessError::EpochLimit {
            requested: inputs.len(),
            maximum: config.max_epochs,
        });
    }

    let timeout = Duration::from_millis(config.tcp_receive_timeout_ms);
    let origin = Instant::now();
    let (endpoint_a_stream, proxy_a_stream, endpoint_b_stream, proxy_b_stream, topology) =
        create_loopback_topology(&options).await?;

    let endpoint_a = Endpoint::initialize(
        EndpointId::A,
        &config,
        &keys,
        labeled_seed(config.deterministic_seed, b"tcp-dummy/A"),
    )?;
    let endpoint_b = Endpoint::initialize(
        EndpointId::B,
        &config,
        &keys,
        labeled_seed(config.deterministic_seed, b"tcp-dummy/B"),
    )?;

    let (endpoint_a_tx, endpoint_a_task) =
        spawn_endpoint_actor(endpoint_a, endpoint_a_stream, timeout, origin);
    let (endpoint_b_tx, endpoint_b_task) =
        spawn_endpoint_actor(endpoint_b, endpoint_b_stream, timeout, origin);
    let (proxy_tx, proxy_task) = spawn_proxy_actor(
        proxy_a_stream,
        proxy_b_stream,
        timeout,
        origin,
        DeterministicMitm::new(mitm_config.clone())?,
    );

    let mut manifest = RunManifestTrace::new(
        format!("tcp-{:016x}", config.deterministic_seed),
        HarnessKind::TcpLoopback,
        config.deterministic_seed,
        json!({
            "session": config,
            "mitm": mitm_config,
            "topology": topology,
        }),
    );
    manifest.traffic_accounting_rule = format!(
        "Only loopback TCP connections whose proxy listener ports are {} and {} are measured. \
         Tokio MPSC coordinator commands, instrumentation snapshots, and logs are excluded.",
        topology.proxy_a_port, topology.proxy_b_port
    );
    manifest.environment = json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "control_channel": "in_process_tokio_mpsc",
        "tcp_nodelay": true,
        "receive_timeout_ms": config.tcp_receive_timeout_ms,
    });
    let mut run_trace = RunTrace::new(manifest);
    let mut network_epochs = Vec::with_capacity(inputs.len());
    let mut close_observations = Vec::new();

    let mut endpoint_a_shutdown = false;
    let mut endpoint_b_shutdown = false;
    let mut a_to_b_fin_propagated = false;
    let mut b_to_a_fin_propagated = false;

    for (index, input) in inputs.into_iter().enumerate() {
        let epoch = u64::try_from(index)
            .unwrap_or(u64::MAX)
            .checked_add(1)
            .ok_or(TcpHarnessError::CounterOverflow("epoch"))?;
        let epoch_started = Instant::now();
        let a_input_trace = ApplicationInputTrace::from(&input.a);
        let b_input_trace = ApplicationInputTrace::from(&input.b);

        let a_start = endpoint_inspect(&endpoint_a_tx).await?;
        let b_start = endpoint_inspect(&endpoint_b_tx).await?;
        let a_live = !a_start.visibly_closed;
        let b_live = !b_start.visibly_closed;
        let scheduled_a = a_live
            .then(|| config.schedule.gamma(EndpointId::A, epoch))
            .flatten();
        let scheduled_b = b_live
            .then(|| config.schedule.gamma(EndpointId::B, epoch))
            .flatten();

        // Arm both proxy reads before either endpoint writes. This permits
        // socket-buffer drainage for arbitrarily large schedules, while the
        // coordinator does not consume either collection result until both
        // authoritative send procedures have completed.
        let collect_a_rx =
            proxy_collect(&proxy_tx, Direction::AToB, scheduled_a.unwrap_or(0)).await?;
        let collect_b_rx =
            proxy_collect(&proxy_tx, Direction::BToA, scheduled_b.unwrap_or(0)).await?;

        let send_a = endpoint_send(&endpoint_a_tx, epoch, input.a).await?;
        let send_b = endpoint_send(&endpoint_b_tx, epoch, input.b).await?;

        let collect_a = receive_control_reply(collect_a_rx, "proxy collect A->B").await??;
        let collect_b = receive_control_reply(collect_b_rx, "proxy collect B->A").await??;
        verify_collection(Direction::AToB, &send_a.output.bytes, &collect_a)?;
        verify_collection(Direction::BToA, &send_b.output.bytes, &collect_b)?;

        let transform_started = Instant::now();
        let transform = proxy_transform(&proxy_tx, epoch).await?;
        let mitm_duration_ns = duration_ns(transform_started, Instant::now());

        // Receive B, then A.  Each forwarding write is concurrent with only
        // its intended endpoint read, so large deliveries cannot deadlock.
        let deliver_a_rx = proxy_deliver(&proxy_tx, Direction::AToB).await?;
        let receive_b = endpoint_receive(
            &endpoint_b_tx,
            epoch,
            transform.a_to_b.delivery.delivered_stream.len(),
            Direction::AToB,
        )
        .await?;
        let deliver_a = receive_control_reply(deliver_a_rx, "proxy deliver A->B").await??;

        let deliver_b_rx = proxy_deliver(&proxy_tx, Direction::BToA).await?;
        let receive_a = endpoint_receive(
            &endpoint_a_tx,
            epoch,
            transform.b_to_a.delivery.delivered_stream.len(),
            Direction::BToA,
        )
        .await?;
        let deliver_b = receive_control_reply(deliver_b_rx, "proxy deliver B->A").await??;

        let close_update_started = Instant::now();
        let close_a = send_a.output.close || receive_a.output.close;
        let close_b = send_b.output.close || receive_b.output.close;
        let a_after_close = endpoint_apply_close(&endpoint_a_tx, close_a).await?;
        let b_after_close = endpoint_apply_close(&endpoint_b_tx, close_b).await?;
        let close_update_finished = Instant::now();

        let a_endpoint_writes = send_a.writes.clone();
        let b_endpoint_writes = send_b.writes.clone();
        let a_receiver_reads = receive_a.reads.clone();
        let b_receiver_reads = receive_b.reads.clone();
        let a_input_disposition = send_a.output.input_disposition;
        let b_input_disposition = send_b.output.input_disposition;
        let a_generated_dummy_payload_bytes = send_a
            .after_snapshot
            .generated_dummy_payload_bytes
            .saturating_sub(send_a.start_snapshot.generated_dummy_payload_bytes);
        let b_generated_dummy_payload_bytes = send_b
            .after_snapshot
            .generated_dummy_payload_bytes
            .saturating_sub(send_b.start_snapshot.generated_dummy_payload_bytes);
        let a_authenticated_dummy_payload_bytes = receive_a
            .after_snapshot
            .accepted_dummy_payload_bytes
            .saturating_sub(receive_a.before_snapshot.accepted_dummy_payload_bytes);
        let b_authenticated_dummy_payload_bytes = receive_b
            .after_snapshot
            .accepted_dummy_payload_bytes
            .saturating_sub(receive_b.before_snapshot.accepted_dummy_payload_bytes);

        let a_trace = endpoint_epoch_trace(
            EndpointId::A,
            a_live,
            a_input_trace,
            scheduled_a,
            send_a,
            receive_a,
            close_a,
            a_after_close.clone(),
        );
        let b_trace = endpoint_epoch_trace(
            EndpointId::B,
            b_live,
            b_input_trace,
            scheduled_b,
            send_b,
            receive_b,
            close_b,
            b_after_close.clone(),
        );

        let a_to_b_diagnostics = TcpDirectionDiagnostics {
            direction: Direction::AToB,
            endpoint_socket_writes: a_endpoint_writes,
            proxy_collection: collect_a,
            proxy_delivery_socket_writes: deliver_a.writes,
            receiver_reads: b_receiver_reads,
        };
        let b_to_a_diagnostics = TcpDirectionDiagnostics {
            direction: Direction::BToA,
            endpoint_socket_writes: b_endpoint_writes,
            proxy_collection: collect_b,
            proxy_delivery_socket_writes: deliver_b.writes,
            receiver_reads: a_receiver_reads,
        };

        // Restore socket writes in the canonical direction trace while also
        // preserving the richer hop-specific diagnostics above.
        let mut a_to_b = direction_epoch_trace(
            Direction::AToB,
            scheduled_a,
            transform.a_to_b,
            useful_input_bytes(&a_trace.application_input),
            a_input_disposition,
            a_generated_dummy_payload_bytes,
            b_authenticated_dummy_payload_bytes,
            a_to_b_diagnostics.endpoint_socket_writes.clone(),
            &a_to_b_diagnostics,
        );
        let mut b_to_a = direction_epoch_trace(
            Direction::BToA,
            scheduled_b,
            transform.b_to_a,
            useful_input_bytes(&b_trace.application_input),
            b_input_disposition,
            b_generated_dummy_payload_bytes,
            a_authenticated_dummy_payload_bytes,
            b_to_a_diagnostics.endpoint_socket_writes.clone(),
            &b_to_a_diagnostics,
        );
        // Captures are attached later by `attach_pcap_to_trial`; packet
        // boundaries are never used by the live coordinator.
        a_to_b.tcp_segments.clear();
        b_to_a.tcp_segments.clear();

        let mut denial_of_service = Vec::new();
        classify_dos(
            &a_to_b,
            &b_trace.state_after_receive,
            &a_to_b_diagnostics.receiver_reads,
            &mut denial_of_service,
        );
        classify_dos(
            &b_to_a,
            &a_trace.state_after_receive,
            &b_to_a_diagnostics.receiver_reads,
            &mut denial_of_service,
        );

        let epoch_finished = Instant::now();
        let mut epoch_trace = EpochTrace {
            epoch,
            operation_order: authoritative_operation_order(),
            endpoint_a: a_trace,
            endpoint_b: b_trace,
            a_to_b,
            b_to_a,
            timing: EpochTimingTrace {
                epoch_started_ns: since_ns(origin, epoch_started),
                mitm_duration_ns,
                delivery_selection_duration_ns: None,
                close_update_duration_ns: duration_ns(close_update_started, close_update_finished),
                total_duration_ns: duration_ns(epoch_started, epoch_finished),
                timed_epoch: None,
                extensions: BTreeMap::from([(
                    "logical_control_channel".to_owned(),
                    json!("tokio_mpsc_excluded_from_measured_traffic"),
                )]),
            },
            assertions: Vec::new(),
            extensions: BTreeMap::new(),
        };
        append_tcp_assertions(&mut epoch_trace, &a_to_b_diagnostics, &b_to_a_diagnostics);

        network_epochs.push(TcpEpochDiagnostics {
            epoch,
            a_to_b: a_to_b_diagnostics,
            b_to_a: b_to_a_diagnostics,
            denial_of_service,
        });
        run_trace.epochs.push(epoch_trace);

        // A socket write half is closed only after the formal absorbing
        // wrapper-close update made that endpoint visibly closed.
        if a_after_close.visibly_closed && !endpoint_a_shutdown {
            endpoint_shutdown_write(&endpoint_a_tx).await?;
            endpoint_a_shutdown = true;
            close_observations.push(TcpCloseObservation::EndpointWriteShutdown {
                epoch,
                endpoint: EndpointId::A,
                after_visible_close: true,
            });
            let observation = proxy_observe_eof(&proxy_tx, Direction::AToB).await?;
            close_observations.push(TcpCloseObservation::ProxyObservedEndpointEof {
                epoch,
                direction: Direction::AToB,
                observed: observation.observed,
                timed_out: observation.timed_out,
                detail: observation.detail,
            });
        }
        if b_after_close.visibly_closed && !endpoint_b_shutdown {
            endpoint_shutdown_write(&endpoint_b_tx).await?;
            endpoint_b_shutdown = true;
            close_observations.push(TcpCloseObservation::EndpointWriteShutdown {
                epoch,
                endpoint: EndpointId::B,
                after_visible_close: true,
            });
            let observation = proxy_observe_eof(&proxy_tx, Direction::BToA).await?;
            close_observations.push(TcpCloseObservation::ProxyObservedEndpointEof {
                epoch,
                direction: Direction::BToA,
                observed: observation.observed,
                timed_out: observation.timed_out,
                detail: observation.detail,
            });
        }

        // The proxy never exposes transport EOF to an endpoint that is not
        // already visibly closed at the wrapper layer.
        if endpoint_a_shutdown && b_after_close.visibly_closed && !a_to_b_fin_propagated {
            proxy_propagate_fin(&proxy_tx, Direction::AToB).await?;
            a_to_b_fin_propagated = true;
            close_observations.push(TcpCloseObservation::ProxyPropagatedFin {
                epoch,
                direction: Direction::AToB,
                receiver_was_visibly_closed: true,
            });
            let observation = endpoint_observe_eof(&endpoint_b_tx).await?;
            close_observations.push(TcpCloseObservation::EndpointObservedProxyEof {
                epoch,
                endpoint: EndpointId::B,
                observed: observation.observed,
                timed_out: observation.timed_out,
                detail: observation.detail,
            });
        }
        if endpoint_b_shutdown && a_after_close.visibly_closed && !b_to_a_fin_propagated {
            proxy_propagate_fin(&proxy_tx, Direction::BToA).await?;
            b_to_a_fin_propagated = true;
            close_observations.push(TcpCloseObservation::ProxyPropagatedFin {
                epoch,
                direction: Direction::BToA,
                receiver_was_visibly_closed: true,
            });
            let observation = endpoint_observe_eof(&endpoint_a_tx).await?;
            close_observations.push(TcpCloseObservation::EndpointObservedProxyEof {
                epoch,
                endpoint: EndpointId::A,
                observed: observation.observed,
                timed_out: observation.timed_out,
                detail: observation.detail,
            });
        }
    }

    let final_a = endpoint_inspect(&endpoint_a_tx).await?;
    let final_b = endpoint_inspect(&endpoint_b_tx).await?;
    let a_was_shutdown = endpoint_a_shutdown;
    let b_was_shutdown = endpoint_b_shutdown;
    if !endpoint_a_shutdown {
        endpoint_shutdown_write(&endpoint_a_tx).await?;
    }
    if !endpoint_b_shutdown {
        endpoint_shutdown_write(&endpoint_b_tx).await?;
    }
    close_observations.push(TcpCloseObservation::TrialTeardown {
        endpoint: EndpointId::A,
        protocol_was_visibly_closed: final_a.visibly_closed,
        protocol_write_shutdown_already_done: a_was_shutdown,
        teardown_write_shutdown_performed: !a_was_shutdown,
    });
    close_observations.push(TcpCloseObservation::TrialTeardown {
        endpoint: EndpointId::B,
        protocol_was_visibly_closed: final_b.visibly_closed,
        protocol_write_shutdown_already_done: b_was_shutdown,
        teardown_write_shutdown_performed: !b_was_shutdown,
    });

    terminate_endpoint(&endpoint_a_tx).await;
    terminate_endpoint(&endpoint_b_tx).await;
    terminate_proxy(&proxy_tx).await;
    join_actor(endpoint_a_task, "endpoint A").await?;
    join_actor(endpoint_b_task, "endpoint B").await?;
    join_actor(proxy_task, "proxy").await?;

    let dos_events: usize = network_epochs
        .iter()
        .map(|epoch| epoch.denial_of_service.len())
        .sum();
    run_trace.summary.insert(
        "tcp_data_ports".to_owned(),
        json!([topology.proxy_a_port, topology.proxy_b_port]),
    );
    run_trace
        .summary
        .insert("logical_epochs".to_owned(), json!(run_trace.epochs.len()));
    run_trace
        .summary
        .insert("dos_classifications".to_owned(), json!(dos_events));
    run_trace.summary.insert(
        "pcap_status".to_owned(),
        json!("not_attached; capture is an independently privileged operation"),
    );

    Ok(TcpTrialResult {
        trace: run_trace,
        topology,
        network_epochs,
        close_observations,
    })
}

#[derive(Debug)]
struct EndpointSendReply {
    output: SendOutput,
    start_snapshot: EndpointSnapshot,
    after_snapshot: EndpointSnapshot,
    writes: Vec<SocketWriteTrace>,
    timing: OperationTimingTrace,
}

#[derive(Debug)]
struct EndpointReceiveReply {
    output: ReceiveOutput,
    before_snapshot: EndpointSnapshot,
    after_snapshot: EndpointSnapshot,
    reads: TcpReadReport,
    timing: OperationTimingTrace,
}

enum EndpointCommand {
    Inspect {
        reply: oneshot::Sender<EndpointSnapshot>,
    },
    Send {
        epoch: u64,
        input: ApplicationInput,
        reply: oneshot::Sender<Result<EndpointSendReply, TcpHarnessError>>,
    },
    Receive {
        epoch: u64,
        expected_bytes: usize,
        direction: Direction,
        reply: oneshot::Sender<Result<EndpointReceiveReply, TcpHarnessError>>,
    },
    ApplyClose {
        combined: bool,
        reply: oneshot::Sender<EndpointSnapshot>,
    },
    ShutdownWrite {
        reply: oneshot::Sender<Result<(), TcpHarnessError>>,
    },
    ObserveEof {
        reply: oneshot::Sender<EofObservation>,
    },
    Terminate,
}

fn spawn_endpoint_actor(
    mut endpoint: Endpoint,
    mut stream: TcpStream,
    timeout: Duration,
    origin: Instant,
) -> (
    mpsc::Sender<EndpointCommand>,
    tokio::task::JoinHandle<Result<(), TcpHarnessError>>,
) {
    let (tx, mut rx) = mpsc::channel(CONTROL_QUEUE_CAPACITY);
    let handle = tokio::spawn(async move {
        let mut write_index = 0_u64;
        let mut read_index = 0_u64;
        while let Some(command) = rx.recv().await {
            match command {
                EndpointCommand::Inspect { reply } => {
                    let _ = reply.send(endpoint.instrumentation_snapshot());
                }
                EndpointCommand::Send {
                    epoch,
                    input,
                    reply,
                } => {
                    let started = Instant::now();
                    let start_snapshot = endpoint.instrumentation_snapshot();
                    let result = async {
                        let output = endpoint.epoch_send(epoch, input)?;
                        let writes = write_bytes_traced(
                            &mut stream,
                            &output.bytes,
                            Direction::for_sender(endpoint.id()),
                            timeout,
                            origin,
                            &mut write_index,
                        )
                        .await?;
                        Ok(EndpointSendReply {
                            output,
                            start_snapshot,
                            after_snapshot: endpoint.instrumentation_snapshot(),
                            writes,
                            timing: operation_timing(origin, started, Instant::now()),
                        })
                    }
                    .await;
                    let _ = reply.send(result);
                }
                EndpointCommand::Receive {
                    epoch,
                    expected_bytes,
                    direction,
                    reply,
                } => {
                    let started = Instant::now();
                    let before_snapshot = endpoint.instrumentation_snapshot();
                    let side = TcpEndpointSide::from(endpoint.id());
                    let reads = read_authorized(
                        &mut stream,
                        expected_bytes,
                        direction,
                        TcpIoHop::ProxyToEndpoint,
                        side,
                        timeout,
                        origin,
                        &mut read_index,
                    )
                    .await;
                    let delivered = reads.stream();
                    let result = endpoint
                        .epoch_receive(epoch, &delivered)
                        .map(|output| EndpointReceiveReply {
                            output,
                            before_snapshot,
                            after_snapshot: endpoint.instrumentation_snapshot(),
                            reads,
                            timing: operation_timing(origin, started, Instant::now()),
                        })
                        .map_err(TcpHarnessError::from);
                    let _ = reply.send(result);
                }
                EndpointCommand::ApplyClose { combined, reply } => {
                    endpoint.apply_close_state_update(combined);
                    let _ = reply.send(endpoint.instrumentation_snapshot());
                }
                EndpointCommand::ShutdownWrite { reply } => {
                    let result = stream.shutdown().await.map_err(TcpHarnessError::Io);
                    let _ = reply.send(result);
                }
                EndpointCommand::ObserveEof { reply } => {
                    let observation = observe_eof(&mut stream, timeout).await;
                    let _ = reply.send(observation);
                }
                EndpointCommand::Terminate => break,
            }
        }
        Ok(())
    });
    (tx, handle)
}

#[derive(Debug)]
struct ProxyDeliveryReply {
    writes: Vec<SocketWriteTrace>,
}

#[derive(Clone, Debug)]
struct EofObservation {
    observed: bool,
    timed_out: bool,
    detail: Option<String>,
}

enum ProxyCommand {
    Collect {
        direction: Direction,
        expected_bytes: usize,
        reply: oneshot::Sender<Result<TcpReadReport, TcpHarnessError>>,
    },
    Transform {
        epoch: u64,
        reply: oneshot::Sender<Result<BidirectionalMitmEpochResult, TcpHarnessError>>,
    },
    Deliver {
        direction: Direction,
        reply: oneshot::Sender<Result<ProxyDeliveryReply, TcpHarnessError>>,
    },
    ObserveEndpointEof {
        direction: Direction,
        reply: oneshot::Sender<EofObservation>,
    },
    PropagateFin {
        direction: Direction,
        reply: oneshot::Sender<Result<(), TcpHarnessError>>,
    },
    Terminate,
}

fn spawn_proxy_actor(
    mut proxy_a: TcpStream,
    mut proxy_b: TcpStream,
    timeout: Duration,
    origin: Instant,
    mut mitm: DeterministicMitm,
) -> (
    mpsc::Sender<ProxyCommand>,
    tokio::task::JoinHandle<Result<(), TcpHarnessError>>,
) {
    let (tx, mut rx) = mpsc::channel(CONTROL_QUEUE_CAPACITY);
    let handle = tokio::spawn(async move {
        let mut collected_a: Option<Vec<u8>> = None;
        let mut collected_b: Option<Vec<u8>> = None;
        let mut pending: Option<BidirectionalMitmEpochResult> = None;
        let mut write_index = 0_u64;
        let mut read_index = 0_u64;
        while let Some(command) = rx.recv().await {
            match command {
                ProxyCommand::Collect {
                    direction,
                    expected_bytes,
                    reply,
                } => {
                    let (stream, side) = match direction {
                        Direction::AToB => (&mut proxy_a, TcpEndpointSide::A),
                        Direction::BToA => (&mut proxy_b, TcpEndpointSide::B),
                    };
                    let report = read_authorized(
                        stream,
                        expected_bytes,
                        direction,
                        TcpIoHop::EndpointToProxy,
                        side,
                        timeout,
                        origin,
                        &mut read_index,
                    )
                    .await;
                    let result = if report.received_bytes == expected_bytes
                        && !report.timed_out
                        && !report.eof_before_authorized_length
                        && report.io_error.is_none()
                    {
                        let bytes = report.stream();
                        match direction {
                            Direction::AToB => collected_a = Some(bytes),
                            Direction::BToA => collected_b = Some(bytes),
                        }
                        Ok(report)
                    } else {
                        Err(TcpHarnessError::CollectionIncomplete {
                            direction,
                            expected: expected_bytes,
                            actual: report.received_bytes,
                            timed_out: report.timed_out,
                            eof: report.eof_before_authorized_length,
                            io_error: report.io_error.clone(),
                        })
                    };
                    let _ = reply.send(result);
                }
                ProxyCommand::Transform { epoch, reply } => {
                    let result = match (collected_a.take(), collected_b.take()) {
                        (Some(a), Some(b)) => mitm
                            .process_epoch(epoch, &a, &b)
                            .map_err(TcpHarnessError::from)
                            .inspect(|result| {
                                pending = Some(result.clone());
                            }),
                        _ => Err(TcpHarnessError::ProxyState(
                            "transform requested before both directions were collected".to_owned(),
                        )),
                    };
                    let _ = reply.send(result);
                }
                ProxyCommand::Deliver { direction, reply } => {
                    let result = if let Some(result) = pending.as_ref() {
                        let direction_result = result.direction(direction);
                        let stream = match direction {
                            Direction::AToB => &mut proxy_b,
                            Direction::BToA => &mut proxy_a,
                        };
                        let mut writes = Vec::new();
                        for fragment in &direction_result.delivery.fragments {
                            writes.extend(
                                write_bytes_traced(
                                    stream,
                                    &fragment.bytes,
                                    direction,
                                    timeout,
                                    origin,
                                    &mut write_index,
                                )
                                .await?,
                            );
                        }
                        Ok(ProxyDeliveryReply { writes })
                    } else {
                        Err(TcpHarnessError::ProxyState(
                            "delivery requested without a transformed epoch".to_owned(),
                        ))
                    };
                    let _ = reply.send(result);
                }
                ProxyCommand::ObserveEndpointEof { direction, reply } => {
                    let stream = match direction {
                        Direction::AToB => &mut proxy_a,
                        Direction::BToA => &mut proxy_b,
                    };
                    let _ = reply.send(observe_eof(stream, timeout).await);
                }
                ProxyCommand::PropagateFin { direction, reply } => {
                    let stream = match direction {
                        Direction::AToB => &mut proxy_b,
                        Direction::BToA => &mut proxy_a,
                    };
                    let _ = reply.send(stream.shutdown().await.map_err(TcpHarnessError::Io));
                }
                ProxyCommand::Terminate => break,
            }
        }
        Ok(())
    });
    (tx, handle)
}

async fn create_loopback_topology(
    options: &TcpTrialOptions,
) -> Result<(TcpStream, TcpStream, TcpStream, TcpStream, TcpTopology), TcpHarnessError> {
    let listener_a =
        TcpListener::bind((Ipv4Addr::LOCALHOST, options.proxy_a_port.unwrap_or(0))).await?;
    let listener_b =
        TcpListener::bind((Ipv4Addr::LOCALHOST, options.proxy_b_port.unwrap_or(0))).await?;
    let proxy_a_address = listener_a.local_addr()?;
    let proxy_b_address = listener_b.local_addr()?;

    let endpoint_a = TcpStream::connect(proxy_a_address).await?;
    let (proxy_a, _) = listener_a.accept().await?;
    let endpoint_b = TcpStream::connect(proxy_b_address).await?;
    let (proxy_b, _) = listener_b.accept().await?;

    for stream in [&endpoint_a, &proxy_a, &endpoint_b, &proxy_b] {
        stream.set_nodelay(true)?;
    }

    let endpoint_a_local = endpoint_a.local_addr()?;
    let endpoint_b_local = endpoint_b.local_addr()?;
    let topology = TcpTopology {
        endpoint_a_local: endpoint_a_local.to_string(),
        proxy_a_local: proxy_a_address.to_string(),
        endpoint_b_local: endpoint_b_local.to_string(),
        proxy_b_local: proxy_b_address.to_string(),
        endpoint_a_port: endpoint_a_local.port(),
        proxy_a_port: proxy_a_address.port(),
        endpoint_b_port: endpoint_b_local.port(),
        proxy_b_port: proxy_b_address.port(),
        control_transport: "in_process_tokio_mpsc".to_owned(),
    };
    Ok((endpoint_a, proxy_a, endpoint_b, proxy_b, topology))
}

async fn write_bytes_traced(
    stream: &mut TcpStream,
    bytes: &[u8],
    direction: Direction,
    timeout: Duration,
    origin: Instant,
    write_index: &mut u64,
) -> Result<Vec<SocketWriteTrace>, TcpHarnessError> {
    let mut writes = Vec::new();
    let mut offset = 0;
    let deadline = TokioInstant::now() + timeout;
    while offset < bytes.len() {
        let requested = &bytes[offset..];
        let started = Instant::now();
        let accepted = match timeout_at(deadline, stream.write(requested)).await {
            Ok(Ok(0)) => {
                return Err(TcpHarnessError::WriteZero {
                    direction,
                    remaining: requested.len(),
                });
            }
            Ok(Ok(value)) => value,
            Ok(Err(error)) => return Err(TcpHarnessError::Io(error)),
            Err(_) => {
                return Err(TcpHarnessError::WriteTimeout {
                    direction,
                    remaining: requested.len(),
                });
            }
        };
        *write_index = write_index
            .checked_add(1)
            .ok_or(TcpHarnessError::CounterOverflow("socket write index"))?;
        writes.push(SocketWriteTrace {
            direction,
            write_index: *write_index,
            requested_socket_write_bytes: requested.len(),
            accepted_socket_write_bytes: accepted,
            socket_write_payload: Some(requested.to_vec()),
            timing: operation_timing(origin, started, Instant::now()),
        });
        offset += accepted;
    }
    Ok(writes)
}

#[allow(clippy::too_many_arguments)]
async fn read_authorized(
    stream: &mut TcpStream,
    expected_bytes: usize,
    direction: Direction,
    hop: TcpIoHop,
    side: TcpEndpointSide,
    timeout: Duration,
    origin: Instant,
    read_index: &mut u64,
) -> TcpReadReport {
    let mut report = TcpReadReport {
        direction,
        hop,
        side,
        authorized_bytes: expected_bytes,
        received_bytes: 0,
        deadline_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
        fragments: Vec::new(),
        timed_out: false,
        eof_before_authorized_length: false,
        io_error: None,
    };
    let deadline = TokioInstant::now() + timeout;
    while report.received_bytes < expected_bytes {
        let remaining = expected_bytes - report.received_bytes;
        let capacity = remaining.min(SOCKET_READ_CHUNK);
        let mut buffer = vec![0_u8; capacity];
        let started = Instant::now();
        match timeout_at(deadline, stream.read(&mut buffer)).await {
            Ok(Ok(0)) => {
                report.eof_before_authorized_length = true;
                break;
            }
            Ok(Ok(count)) => {
                buffer.truncate(count);
                *read_index = read_index.saturating_add(1);
                report.received_bytes += count;
                report.fragments.push(TcpReadFragment {
                    direction,
                    hop,
                    side,
                    read_index: *read_index,
                    requested_capacity_bytes: capacity,
                    bytes: buffer,
                    timing: operation_timing(origin, started, Instant::now()),
                });
            }
            Ok(Err(error)) => {
                report.io_error = Some(error.to_string());
                break;
            }
            Err(_) => {
                report.timed_out = true;
                break;
            }
        }
    }
    report
}

async fn observe_eof(stream: &mut TcpStream, timeout: Duration) -> EofObservation {
    let mut byte = [0_u8; 1];
    let deadline = TokioInstant::now() + timeout;
    match timeout_at(deadline, stream.read(&mut byte)).await {
        Ok(Ok(0)) => EofObservation {
            observed: true,
            timed_out: false,
            detail: None,
        },
        Ok(Ok(_)) => EofObservation {
            observed: false,
            timed_out: false,
            detail: Some("unexpected data preceded transport EOF".to_owned()),
        },
        Ok(Err(error)) => EofObservation {
            observed: false,
            timed_out: false,
            detail: Some(error.to_string()),
        },
        Err(_) => EofObservation {
            observed: false,
            timed_out: true,
            detail: Some("EOF observation deadline expired".to_owned()),
        },
    }
}

async fn endpoint_inspect(
    tx: &mpsc::Sender<EndpointCommand>,
) -> Result<EndpointSnapshot, TcpHarnessError> {
    let (reply, receive) = oneshot::channel();
    tx.send(EndpointCommand::Inspect { reply })
        .await
        .map_err(|_| TcpHarnessError::ControlClosed("endpoint inspect"))?;
    receive
        .await
        .map_err(|_| TcpHarnessError::ControlClosed("endpoint inspect reply"))
}

async fn endpoint_send(
    tx: &mpsc::Sender<EndpointCommand>,
    epoch: u64,
    input: ApplicationInput,
) -> Result<EndpointSendReply, TcpHarnessError> {
    let (reply, receive) = oneshot::channel();
    tx.send(EndpointCommand::Send {
        epoch,
        input,
        reply,
    })
    .await
    .map_err(|_| TcpHarnessError::ControlClosed("endpoint send"))?;
    receive_control_reply(receive, "endpoint send").await?
}

async fn endpoint_receive(
    tx: &mpsc::Sender<EndpointCommand>,
    epoch: u64,
    expected_bytes: usize,
    direction: Direction,
) -> Result<EndpointReceiveReply, TcpHarnessError> {
    let (reply, receive) = oneshot::channel();
    tx.send(EndpointCommand::Receive {
        epoch,
        expected_bytes,
        direction,
        reply,
    })
    .await
    .map_err(|_| TcpHarnessError::ControlClosed("endpoint receive"))?;
    receive_control_reply(receive, "endpoint receive").await?
}

async fn endpoint_apply_close(
    tx: &mpsc::Sender<EndpointCommand>,
    combined: bool,
) -> Result<EndpointSnapshot, TcpHarnessError> {
    let (reply, receive) = oneshot::channel();
    tx.send(EndpointCommand::ApplyClose { combined, reply })
        .await
        .map_err(|_| TcpHarnessError::ControlClosed("endpoint close update"))?;
    receive
        .await
        .map_err(|_| TcpHarnessError::ControlClosed("endpoint close update reply"))
}

async fn endpoint_shutdown_write(
    tx: &mpsc::Sender<EndpointCommand>,
) -> Result<(), TcpHarnessError> {
    let (reply, receive) = oneshot::channel();
    tx.send(EndpointCommand::ShutdownWrite { reply })
        .await
        .map_err(|_| TcpHarnessError::ControlClosed("endpoint write shutdown"))?;
    receive_control_reply(receive, "endpoint write shutdown").await?
}

async fn endpoint_observe_eof(
    tx: &mpsc::Sender<EndpointCommand>,
) -> Result<EofObservation, TcpHarnessError> {
    let (reply, receive) = oneshot::channel();
    tx.send(EndpointCommand::ObserveEof { reply })
        .await
        .map_err(|_| TcpHarnessError::ControlClosed("endpoint EOF observation"))?;
    receive
        .await
        .map_err(|_| TcpHarnessError::ControlClosed("endpoint EOF observation reply"))
}

async fn proxy_collect(
    tx: &mpsc::Sender<ProxyCommand>,
    direction: Direction,
    expected_bytes: usize,
) -> Result<oneshot::Receiver<Result<TcpReadReport, TcpHarnessError>>, TcpHarnessError> {
    let (reply, receive) = oneshot::channel();
    tx.send(ProxyCommand::Collect {
        direction,
        expected_bytes,
        reply,
    })
    .await
    .map_err(|_| TcpHarnessError::ControlClosed("proxy collect"))?;
    Ok(receive)
}

async fn proxy_transform(
    tx: &mpsc::Sender<ProxyCommand>,
    epoch: u64,
) -> Result<BidirectionalMitmEpochResult, TcpHarnessError> {
    let (reply, receive) = oneshot::channel();
    tx.send(ProxyCommand::Transform { epoch, reply })
        .await
        .map_err(|_| TcpHarnessError::ControlClosed("proxy transform"))?;
    receive_control_reply(receive, "proxy transform").await?
}

async fn proxy_deliver(
    tx: &mpsc::Sender<ProxyCommand>,
    direction: Direction,
) -> Result<oneshot::Receiver<Result<ProxyDeliveryReply, TcpHarnessError>>, TcpHarnessError> {
    let (reply, receive) = oneshot::channel();
    tx.send(ProxyCommand::Deliver { direction, reply })
        .await
        .map_err(|_| TcpHarnessError::ControlClosed("proxy deliver"))?;
    Ok(receive)
}

async fn proxy_observe_eof(
    tx: &mpsc::Sender<ProxyCommand>,
    direction: Direction,
) -> Result<EofObservation, TcpHarnessError> {
    let (reply, receive) = oneshot::channel();
    tx.send(ProxyCommand::ObserveEndpointEof { direction, reply })
        .await
        .map_err(|_| TcpHarnessError::ControlClosed("proxy EOF observation"))?;
    receive
        .await
        .map_err(|_| TcpHarnessError::ControlClosed("proxy EOF observation reply"))
}

async fn proxy_propagate_fin(
    tx: &mpsc::Sender<ProxyCommand>,
    direction: Direction,
) -> Result<(), TcpHarnessError> {
    let (reply, receive) = oneshot::channel();
    tx.send(ProxyCommand::PropagateFin { direction, reply })
        .await
        .map_err(|_| TcpHarnessError::ControlClosed("proxy FIN propagation"))?;
    receive_control_reply(receive, "proxy FIN propagation").await?
}

async fn receive_control_reply<T>(
    receiver: oneshot::Receiver<T>,
    operation: &'static str,
) -> Result<T, TcpHarnessError> {
    receiver
        .await
        .map_err(|_| TcpHarnessError::ControlClosed(operation))
}

async fn terminate_endpoint(tx: &mpsc::Sender<EndpointCommand>) {
    let _ = tx.send(EndpointCommand::Terminate).await;
}

async fn terminate_proxy(tx: &mpsc::Sender<ProxyCommand>) {
    let _ = tx.send(ProxyCommand::Terminate).await;
}

async fn join_actor(
    handle: tokio::task::JoinHandle<Result<(), TcpHarnessError>>,
    name: &'static str,
) -> Result<(), TcpHarnessError> {
    handle
        .await
        .map_err(|error| TcpHarnessError::ActorPanicked {
            actor: name,
            detail: error.to_string(),
        })?
}

fn verify_collection(
    direction: Direction,
    expected: &[u8],
    report: &TcpReadReport,
) -> Result<(), TcpHarnessError> {
    let actual = report.stream();
    if actual != expected {
        return Err(TcpHarnessError::CollectionMismatch {
            direction,
            expected: expected.len(),
            actual: actual.len(),
        });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn endpoint_epoch_trace(
    endpoint: EndpointId,
    live_at_start: bool,
    application_input: ApplicationInputTrace,
    schedule: Option<usize>,
    send: EndpointSendReply,
    receive: EndpointReceiveReply,
    combined_close: bool,
    after_close: EndpointSnapshot,
) -> EndpointEpochTrace {
    let completion = receive.reads.completion();
    let delivered_fragments: Vec<Vec<u8>> = receive
        .reads
        .fragments
        .iter()
        .map(|fragment| fragment.bytes.clone())
        .collect();
    let delivered_stream = receive.reads.stream();
    let mut send_extensions = BTreeMap::from([(
        "input_disposition".to_owned(),
        json!(send.output.input_disposition),
    )]);
    send_extensions.insert(
        "socket_write_trace".to_owned(),
        serde_json::to_value(&send.writes).unwrap_or(Value::Null),
    );
    let receive_extensions = BTreeMap::from([
        (
            "state_before_receive_matches_after_send".to_owned(),
            json!(send.after_snapshot == receive.before_snapshot),
        ),
        (
            "transport_eof".to_owned(),
            json!(receive.reads.eof_before_authorized_length),
        ),
        ("transport_error".to_owned(), json!(receive.reads.io_error)),
        (
            "authorized_delivery_bytes".to_owned(),
            json!(receive.reads.authorized_bytes),
        ),
    ]);
    EndpointEpochTrace {
        endpoint,
        live_at_start,
        application_input,
        state_at_epoch_start: EndpointStateTrace::from(&send.start_snapshot),
        send: SendOperationTrace {
            endpoint,
            scheduled_output_bytes: schedule,
            bd_fep_api_output: send.output.bytes,
            send_close_output: send.output.close,
            timing: send.timing,
            extensions: send_extensions,
        },
        state_after_send: EndpointStateTrace::from(&send.after_snapshot),
        receive: ReceiveOperationTrace {
            endpoint,
            delivered_fragments,
            delivered_stream,
            application_data_chunks: receive.output.application_data,
            receive_close_output: receive.output.close,
            completion,
            deadline_ms: Some(receive.reads.deadline_ms),
            timing: receive.timing,
            extensions: receive_extensions,
        },
        state_after_receive: EndpointStateTrace::from(&receive.after_snapshot),
        close_update: CloseUpdateTrace {
            send_side_close: send.output.close,
            receive_side_close: receive.output.close,
            combined_close,
            closed_before_update: receive.after_snapshot.visibly_closed,
            closed_after_update: after_close.visibly_closed,
        },
        state_after_close_update: EndpointStateTrace::from(&after_close),
    }
}

#[allow(clippy::too_many_arguments)]
fn direction_epoch_trace(
    direction: Direction,
    schedule: Option<usize>,
    mitm: DirectionMitmResult,
    offered_application_bytes: usize,
    input_disposition: InputDisposition,
    generated_dummy_payload_bytes: u64,
    authenticated_dummy_payload_bytes: u64,
    socket_writes: Vec<SocketWriteTrace>,
    diagnostics: &TcpDirectionDiagnostics,
) -> DirectionEpochTrace {
    let admitted_application_bytes = if input_disposition == InputDisposition::DataAccepted {
        offered_application_bytes
    } else {
        0
    };
    DirectionEpochTrace {
        direction,
        scheduled_bd_fep_api_bytes: schedule,
        mitm,
        socket_writes,
        tcp_segments: Vec::new(),
        useful_application_bytes: Some(admitted_application_bytes),
        authenticated_dummy_payload_bytes: Some(
            usize::try_from(authenticated_dummy_payload_bytes).unwrap_or(usize::MAX),
        ),
        extensions: BTreeMap::from([
            (
                "offered_application_bytes".to_owned(),
                json!(offered_application_bytes),
            ),
            (
                "admitted_application_bytes".to_owned(),
                json!(admitted_application_bytes),
            ),
            (
                "generated_dummy_payload_bytes".to_owned(),
                json!(generated_dummy_payload_bytes),
            ),
            (
                "proxy_collection_read_sizes".to_owned(),
                json!(
                    diagnostics
                        .proxy_collection
                        .fragments
                        .iter()
                        .map(|fragment| fragment.bytes.len())
                        .collect::<Vec<_>>()
                ),
            ),
            (
                "proxy_delivery_socket_write_sizes".to_owned(),
                json!(
                    diagnostics
                        .proxy_delivery_socket_writes
                        .iter()
                        .map(|write| write.accepted_socket_write_bytes)
                        .collect::<Vec<_>>()
                ),
            ),
            (
                "receiver_actual_read_sizes".to_owned(),
                json!(
                    diagnostics
                        .receiver_reads
                        .fragments
                        .iter()
                        .map(|fragment| fragment.bytes.len())
                        .collect::<Vec<_>>()
                ),
            ),
            (
                "length_layers".to_owned(),
                json!({
                    "bd_fep_api_output": diagnostics.proxy_collection.authorized_bytes,
                    "endpoint_socket_accepted": diagnostics.endpoint_socket_writes.iter()
                        .map(|write| write.accepted_socket_write_bytes).sum::<usize>(),
                    "post_mitm_delivery": diagnostics.receiver_reads.authorized_bytes,
                    "tcp_segments": "available only after PCAP attachment",
                }),
            ),
        ]),
    }
}

fn classify_dos(
    direction: &DirectionEpochTrace,
    receiver_state: &EndpointStateTrace,
    reads: &TcpReadReport,
    output: &mut Vec<TcpDosClassification>,
) {
    if reads.timed_out {
        output.push(TcpDosClassification::ReceiveDeadlineExpired {
            direction: direction.direction,
            authorized_bytes: reads.authorized_bytes,
            received_bytes: reads.received_bytes,
        });
    }
    if reads.eof_before_authorized_length {
        output.push(TcpDosClassification::PrematureTransportEof {
            direction: direction.direction,
            authorized_bytes: reads.authorized_bytes,
            received_bytes: reads.received_bytes,
        });
    }
    if let Some(detail) = &reads.io_error {
        output.push(TcpDosClassification::TransportError {
            direction: direction.direction,
            detail: detail.clone(),
        });
    }

    let length_changed =
        direction.mitm.post_mitm_stream.len() != direction.mitm.bd_fep_api_output.len();
    if length_changed {
        let lower_buffered = receiver_state
            .extensions
            .get("buffered_lower_ciphertext_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let lower_pending = receiver_state
            .extensions
            .get("pending_lower_payload_bytes")
            .is_some_and(|value| !value.is_null());
        let wrapper_buffered = receiver_state.wrapper_receive_buffer_bytes.unwrap_or(0);
        if lower_buffered > 0 || lower_pending || wrapper_buffered > 0 {
            output.push(TcpDosClassification::ProtocolBufferingStall {
                direction: direction.direction,
                api_bytes: direction.mitm.bd_fep_api_output.len(),
                post_mitm_bytes: direction.mitm.post_mitm_stream.len(),
                delivered_bytes: direction.mitm.delivery.delivered_stream.len(),
                detail: format!(
                    "length-changing mutation left lower_buffered={lower_buffered}, \
                     lower_pending={lower_pending}, wrapper_buffered={wrapper_buffered}; \
                     the receiver did not resynchronize"
                ),
            });
        }
    }
    if !direction.mitm.applied_mutations.is_empty() && receiver_state.bad {
        output.push(TcpDosClassification::AuthenticationOrParsingFailure {
            direction: direction.direction,
            detail:
                "active mutation caused sticky lower failure or wrapper authentication/parsing failure"
                    .to_owned(),
        });
    }
}

fn append_tcp_assertions(
    trace: &mut EpochTrace,
    a_to_b: &TcpDirectionDiagnostics,
    b_to_a: &TcpDirectionDiagnostics,
) {
    for endpoint in [&trace.endpoint_a, &trace.endpoint_b] {
        let expected = if endpoint.live_at_start {
            endpoint.send.scheduled_output_bytes.unwrap_or(0)
        } else {
            0
        };
        trace.assertions.push(AssertionTrace {
            name: format!("tcp_exact_schedule_{:?}", endpoint.endpoint).to_lowercase(),
            passed: endpoint.send.bd_fep_api_output.len() == expected,
            expected: json!(expected),
            actual: json!(endpoint.send.bd_fep_api_output.len()),
            detail: "BD-FEP API output is measured before any socket call.".to_owned(),
        });
        trace.assertions.push(AssertionTrace {
            name: format!("tcp_close_or_{:?}", endpoint.endpoint).to_lowercase(),
            passed: endpoint.close_update.combined_close
                == (endpoint.close_update.send_side_close
                    || endpoint.close_update.receive_side_close),
            expected: json!(
                endpoint.close_update.send_side_close || endpoint.close_update.receive_side_close
            ),
            actual: json!(endpoint.close_update.combined_close),
            detail: "Send and receive close outputs are combined before the absorbing update."
                .to_owned(),
        });
        trace.assertions.push(AssertionTrace {
            name: format!("tcp_absorbing_close_{:?}", endpoint.endpoint).to_lowercase(),
            passed: endpoint.close_update.closed_after_update
                == endpoint.close_update.expected_after(),
            expected: json!(endpoint.close_update.expected_after()),
            actual: json!(endpoint.close_update.closed_after_update),
            detail: "Visible close first affects output in later epochs.".to_owned(),
        });
    }
    for (direction_trace, diagnostics) in [(&trace.a_to_b, a_to_b), (&trace.b_to_a, b_to_a)] {
        let accepted: usize = diagnostics
            .endpoint_socket_writes
            .iter()
            .map(|write| write.accepted_socket_write_bytes)
            .sum();
        trace.assertions.push(AssertionTrace {
            name: format!("tcp_socket_write_{:?}", direction_trace.direction).to_lowercase(),
            passed: accepted == direction_trace.mitm.bd_fep_api_output.len(),
            expected: json!(direction_trace.mitm.bd_fep_api_output.len()),
            actual: json!(accepted),
            detail: "Endpoint socket writes transport exactly the pre-MiTM BD-FEP API byte string."
                .to_owned(),
        });
        trace.assertions.push(AssertionTrace {
            name: format!("tcp_proxy_collection_{:?}", direction_trace.direction).to_lowercase(),
            passed: diagnostics.proxy_collection.stream() == direction_trace.mitm.bd_fep_api_output,
            expected: json!(direction_trace.mitm.bd_fep_api_output.len()),
            actual: json!(diagnostics.proxy_collection.received_bytes),
            detail: "Proxy collection length is authorized over the unmeasured control channel."
                .to_owned(),
        });
        trace.assertions.push(AssertionTrace {
            name: format!("tcp_delivery_{:?}", direction_trace.direction).to_lowercase(),
            passed: diagnostics.receiver_reads.stream()
                == direction_trace.mitm.delivery.delivered_stream,
            expected: json!(direction_trace.mitm.delivery.delivered_stream.len()),
            actual: json!(diagnostics.receiver_reads.received_bytes),
            detail: "Actual TCP read fragments concatenate to the one epoch receive input."
                .to_owned(),
        });
    }
}

fn useful_input_bytes(input: &ApplicationInputTrace) -> usize {
    match input {
        ApplicationInputTrace::Data { bytes, .. } => bytes.len(),
        ApplicationInputTrace::Idle | ApplicationInputTrace::CloseRequest => 0,
    }
}

fn labeled_seed(seed: u64, label: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"BD-FEP TCP harness seed");
    hash.update(seed.to_be_bytes());
    hash.update(label);
    hash.finalize().into()
}

fn operation_timing(origin: Instant, start: Instant, finish: Instant) -> OperationTimingTrace {
    OperationTimingTrace {
        started_ns: since_ns(origin, start),
        duration_ns: duration_ns(start, finish),
    }
}

fn since_ns(origin: Instant, at: Instant) -> u64 {
    u64::try_from(at.saturating_duration_since(origin).as_nanos()).unwrap_or(u64::MAX)
}

fn duration_ns(start: Instant, finish: Instant) -> u64 {
    u64::try_from(finish.saturating_duration_since(start).as_nanos()).unwrap_or(u64::MAX)
}

/// Configuration for a plain, unencrypted TCP ping-pong baseline.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlainTcpBaselineConfig {
    pub bytes_per_direction: usize,
    pub repetitions: usize,
    pub timeout_ms: u64,
    pub listener_port: Option<u16>,
}

impl Default for PlainTcpBaselineConfig {
    fn default() -> Self {
        Self {
            bytes_per_direction: 1_200,
            repetitions: 100,
            timeout_ms: 1_000,
            listener_port: None,
        }
    }
}

/// One request/echo observation from the plain TCP baseline.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlainTcpBaselineSample {
    pub repetition: usize,
    pub bytes_per_direction: usize,
    pub total_socket_payload_bytes: usize,
    pub round_trip_ns: u64,
    pub throughput_bytes_per_second: f64,
    pub client_socket_writes: Vec<SocketWriteTrace>,
    pub server_socket_writes: Vec<SocketWriteTrace>,
    pub server_read_fragment_bytes: Vec<usize>,
    pub client_read_fragment_bytes: Vec<usize>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlainTcpBaselineResult {
    pub listener_port: u16,
    pub endpoint_port: u16,
    pub samples: Vec<PlainTcpBaselineSample>,
    pub median_round_trip_ns: u64,
    pub p95_round_trip_ns: u64,
    pub mean_throughput_bytes_per_second: f64,
    pub teardown_is_not_protocol_close: bool,
}

#[derive(Debug)]
struct BaselineServerSample {
    writes: Vec<SocketWriteTrace>,
    read_sizes: Vec<usize>,
}

/// Measure the loopback/socket cost without BD-FEP, encryption, MiTM, or
/// logical-epoch control traffic.
pub async fn run_plain_tcp_baseline(
    config: PlainTcpBaselineConfig,
) -> Result<PlainTcpBaselineResult, TcpHarnessError> {
    if config.bytes_per_direction == 0
        || config.repetitions == 0
        || config.timeout_ms == 0
        || config.listener_port == Some(0)
    {
        return Err(TcpHarnessError::InvalidNetworkOptions(
            "baseline byte count, repetitions, timeout, and any fixed port must be positive"
                .to_owned(),
        ));
    }
    let timeout = Duration::from_millis(config.timeout_ms);
    let origin = Instant::now();
    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, config.listener_port.unwrap_or(0))).await?;
    let listener_address = listener.local_addr()?;
    let mut client = TcpStream::connect(listener_address).await?;
    let (mut server, _) = listener.accept().await?;
    client.set_nodelay(true)?;
    server.set_nodelay(true)?;
    let endpoint_port = client.local_addr()?.port();
    let repetitions = config.repetitions;
    let byte_count = config.bytes_per_direction;

    let server_task = tokio::spawn(async move {
        let mut samples = Vec::with_capacity(repetitions);
        let mut read_index = 0_u64;
        let mut write_index = 0_u64;
        for _ in 0..repetitions {
            let read = read_authorized(
                &mut server,
                byte_count,
                Direction::AToB,
                TcpIoHop::EndpointToProxy,
                TcpEndpointSide::B,
                timeout,
                origin,
                &mut read_index,
            )
            .await;
            if read.received_bytes != byte_count
                || read.completion() != ReceiveCompletion::Completed
            {
                return Err(TcpHarnessError::BaselineIncomplete {
                    phase: "server request read",
                    expected: byte_count,
                    actual: read.received_bytes,
                });
            }
            let mut writes = write_bytes_traced(
                &mut server,
                &read.stream(),
                Direction::BToA,
                timeout,
                origin,
                &mut write_index,
            )
            .await?;
            for write in &mut writes {
                write.socket_write_payload = None;
            }
            samples.push(BaselineServerSample {
                writes,
                read_sizes: read
                    .fragments
                    .iter()
                    .map(|fragment| fragment.bytes.len())
                    .collect(),
            });
        }
        server.shutdown().await?;
        Ok::<_, TcpHarnessError>(samples)
    });

    let mut pending_samples = Vec::with_capacity(config.repetitions);
    let mut client_read_index = 0_u64;
    let mut client_write_index = 0_u64;
    for repetition in 0..config.repetitions {
        let fill = u8::try_from((repetition % 251) + 1).unwrap_or(1);
        let payload = vec![fill; config.bytes_per_direction];
        let started = Instant::now();
        let mut client_writes = write_bytes_traced(
            &mut client,
            &payload,
            Direction::AToB,
            timeout,
            origin,
            &mut client_write_index,
        )
        .await?;
        for write in &mut client_writes {
            write.socket_write_payload = None;
        }
        let response = read_authorized(
            &mut client,
            config.bytes_per_direction,
            Direction::BToA,
            TcpIoHop::ProxyToEndpoint,
            TcpEndpointSide::A,
            timeout,
            origin,
            &mut client_read_index,
        )
        .await;
        let finished = Instant::now();
        if response.received_bytes != config.bytes_per_direction
            || response.completion() != ReceiveCompletion::Completed
            || response.stream() != payload
        {
            return Err(TcpHarnessError::BaselineIncomplete {
                phase: "client echo read",
                expected: config.bytes_per_direction,
                actual: response.received_bytes,
            });
        }
        pending_samples.push((
            repetition,
            client_writes,
            response
                .fragments
                .iter()
                .map(|fragment| fragment.bytes.len())
                .collect::<Vec<_>>(),
            duration_ns(started, finished),
        ));
    }
    client.shutdown().await?;
    let server_samples = server_task
        .await
        .map_err(|error| TcpHarnessError::ActorPanicked {
            actor: "plain TCP baseline server",
            detail: error.to_string(),
        })??;

    let mut samples = Vec::with_capacity(config.repetitions);
    for ((repetition, client_writes, client_reads, round_trip_ns), server_sample) in
        pending_samples.into_iter().zip(server_samples)
    {
        let total_socket_payload_bytes = config.bytes_per_direction.saturating_mul(2);
        let seconds = (round_trip_ns as f64) / 1_000_000_000_f64;
        samples.push(PlainTcpBaselineSample {
            repetition,
            bytes_per_direction: config.bytes_per_direction,
            total_socket_payload_bytes,
            round_trip_ns,
            throughput_bytes_per_second: if seconds > 0.0 {
                (total_socket_payload_bytes as f64) / seconds
            } else {
                f64::INFINITY
            },
            client_socket_writes: client_writes,
            server_socket_writes: server_sample.writes,
            server_read_fragment_bytes: server_sample.read_sizes,
            client_read_fragment_bytes: client_reads,
        });
    }
    let mut latencies: Vec<u64> = samples.iter().map(|sample| sample.round_trip_ns).collect();
    latencies.sort_unstable();
    let median_round_trip_ns = percentile_nearest_rank(&latencies, 50);
    let p95_round_trip_ns = percentile_nearest_rank(&latencies, 95);
    let mean_throughput_bytes_per_second = samples
        .iter()
        .map(|sample| sample.throughput_bytes_per_second)
        .sum::<f64>()
        / (samples.len() as f64);
    Ok(PlainTcpBaselineResult {
        listener_port: listener_address.port(),
        endpoint_port,
        samples,
        median_round_trip_ns,
        p95_round_trip_ns,
        mean_throughput_bytes_per_second,
        teardown_is_not_protocol_close: true,
    })
}

fn percentile_nearest_rank(sorted: &[u64], percentile: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = percentile.saturating_mul(sorted.len()).saturating_add(99) / 100;
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Section9XorOffset {
    Beginning,
    Middle,
    End,
    Absolute { offset: usize },
}

impl Section9XorOffset {
    fn resolve(&self, emission_bytes: usize) -> Result<usize, TcpHarnessError> {
        if emission_bytes == 0 {
            return Err(TcpHarnessError::InvalidSection9Suite(
                "targeted live emission is empty".to_owned(),
            ));
        }
        let offset = match self {
            Self::Beginning => 0,
            Self::Middle => emission_bytes / 2,
            Self::End => emission_bytes - 1,
            Self::Absolute { offset } => *offset,
        };
        if offset >= emission_bytes {
            return Err(TcpHarnessError::InvalidSection9Suite(format!(
                "XOR offset {offset} is outside {emission_bytes}-byte emission"
            )));
        }
        Ok(offset)
    }
}

/// Section-9-style TCP workload and mutation matrix.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Section9TcpSuiteOptions {
    pub base_seeds: Vec<u64>,
    pub target_emissions: Vec<u64>,
    pub directions: Vec<Direction>,
    pub xor_offsets: Vec<Section9XorOffset>,
    pub request_bytes: usize,
    pub response_bytes: usize,
    pub trial_options: TcpTrialOptions,
}

impl Default for Section9TcpSuiteOptions {
    fn default() -> Self {
        Self {
            base_seeds: Vec::new(),
            target_emissions: vec![1, 2, 3, 5, 10],
            directions: vec![Direction::AToB, Direction::BToA],
            xor_offsets: vec![
                Section9XorOffset::Beginning,
                Section9XorOffset::Middle,
                Section9XorOffset::End,
            ],
            request_bytes: 600,
            response_bytes: 500,
            trial_options: TcpTrialOptions::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Section9TcpPairedTrial {
    pub pair_id: String,
    pub seed: u64,
    pub direction: Direction,
    pub target_emission: u64,
    pub offset_kind: Section9XorOffset,
    pub resolved_offset: usize,
    pub xor_mask: u8,
    pub control: TcpTrialResult,
    pub mutated: TcpTrialResult,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Section9TcpSuiteResult {
    pub workload_epochs: usize,
    pub request_bytes: usize,
    pub response_bytes: usize,
    pub pairs: Vec<Section9TcpPairedTrial>,
}

/// Run paired control/mutation trials for ten distinguishable, simultaneous
/// request/response epochs. Targets 1, 2, 3, 5, and 10 are logical emission
/// ordinals, never TCP packet ordinals.
pub async fn run_section9_tcp_suite(
    config: SessionConfig,
    options: Section9TcpSuiteOptions,
) -> Result<Section9TcpSuiteResult, TcpHarnessError> {
    options.trial_options.validate()?;
    if options.request_bytes == 0
        || options.response_bytes == 0
        || options.target_emissions.is_empty()
        || options.directions.is_empty()
        || options.xor_offsets.is_empty()
    {
        return Err(TcpHarnessError::InvalidSection9Suite(
            "workload sizes and mutation dimensions must be nonempty".to_owned(),
        ));
    }
    if config.max_epochs < 10 {
        return Err(TcpHarnessError::InvalidSection9Suite(
            "session max_epochs must be at least ten".to_owned(),
        ));
    }
    if options
        .target_emissions
        .iter()
        .any(|target| !(1..=10).contains(target))
    {
        return Err(TcpHarnessError::InvalidSection9Suite(
            "target emissions must be logical ordinals from one through ten".to_owned(),
        ));
    }
    let seeds = if options.base_seeds.is_empty() {
        vec![config.deterministic_seed]
    } else {
        options.base_seeds.clone()
    };
    let inputs = section9_workload(options.request_bytes, options.response_bytes);
    let mut pairs = Vec::new();
    let mut pair_index = 0_u64;
    for base_seed in seeds {
        for direction in &options.directions {
            for target in &options.target_emissions {
                let sender = direction.sender();
                let emission_bytes = config.schedule.gamma(sender, *target).ok_or_else(|| {
                    TcpHarnessError::InvalidSection9Suite(format!(
                        "missing schedule for {sender:?} emission {target}"
                    ))
                })?;
                for offset_kind in &options.xor_offsets {
                    let resolved_offset = offset_kind.resolve(emission_bytes)?;
                    let seed = suite_pair_seed(
                        base_seed,
                        *direction,
                        *target,
                        resolved_offset,
                        pair_index,
                    );
                    pair_index = pair_index.saturating_add(1);
                    let mut paired_config = config.clone();
                    paired_config.deterministic_seed = seed;
                    let control = run_tcp_trial_with_options(
                        paired_config.clone(),
                        BidirectionalMitmConfig::default(),
                        inputs.clone(),
                        options.trial_options.clone(),
                    )
                    .await?;

                    let plan = EpochMitmPlan {
                        mutations: vec![Mutation::Xor {
                            offset: resolved_offset,
                            mask: vec![0x01],
                        }],
                        delivery: Default::default(),
                    };
                    let mut mutated_config = BidirectionalMitmConfig::default();
                    let direction_config = DirectionMitmConfig {
                        default: EpochMitmPlan::default(),
                        epochs: BTreeMap::from([(*target, plan)]),
                    };
                    match direction {
                        Direction::AToB => mutated_config.a_to_b = direction_config,
                        Direction::BToA => mutated_config.b_to_a = direction_config,
                    }
                    let mutated = run_tcp_trial_with_options(
                        paired_config,
                        mutated_config,
                        inputs.clone(),
                        options.trial_options.clone(),
                    )
                    .await?;
                    pairs.push(Section9TcpPairedTrial {
                        pair_id: format!("{direction:?}-e{target}-o{resolved_offset}-s{seed:016x}")
                            .to_lowercase(),
                        seed,
                        direction: *direction,
                        target_emission: *target,
                        offset_kind: offset_kind.clone(),
                        resolved_offset,
                        xor_mask: 0x01,
                        control,
                        mutated,
                    });
                }
            }
        }
    }
    Ok(Section9TcpSuiteResult {
        workload_epochs: 10,
        request_bytes: options.request_bytes,
        response_bytes: options.response_bytes,
        pairs,
    })
}

fn section9_workload(request_bytes: usize, response_bytes: usize) -> Vec<EpochInput> {
    (0..10)
        .map(|index| {
            let request_marker = u8::try_from(index + 1).unwrap_or(1);
            let response_marker = 0x80_u8.saturating_add(request_marker);
            EpochInput::new(
                ApplicationInput::Data(vec![request_marker; request_bytes]),
                ApplicationInput::Data(vec![response_marker; response_bytes]),
            )
        })
        .collect()
}

fn suite_pair_seed(
    base: u64,
    direction: Direction,
    epoch: u64,
    offset: usize,
    pair_index: u64,
) -> u64 {
    let mut hash = Sha256::new();
    hash.update(b"BD-FEP Section 9 TCP pair");
    hash.update(base.to_be_bytes());
    hash.update([match direction {
        Direction::AToB => 0,
        Direction::BToA => 1,
    }]);
    hash.update(epoch.to_be_bytes());
    hash.update(u64::try_from(offset).unwrap_or(u64::MAX).to_be_bytes());
    hash.update(pair_index.to_be_bytes());
    let digest: [u8; 32] = hash.finalize().into();
    u64::from_be_bytes(digest[..8].try_into().expect("eight-byte prefix"))
}

/// A reproducible PktMon command plan.  Creating a plan does not run anything.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PktmonCapturePlan {
    pub executable: String,
    pub ports: TcpDataPorts,
    /// `0` means full packets in PktMon syntax.
    pub packet_size: u32,
    pub component_id: Option<u32>,
    pub etl_path: PathBuf,
    pub pcapng_path: PathBuf,
    pub prepare_commands: Vec<Vec<String>>,
    pub start_command: Vec<String>,
    pub stop_command: Vec<String>,
    pub convert_command: Vec<String>,
    pub accounting_note: String,
}

impl PktmonCapturePlan {
    pub fn new(
        ports: TcpDataPorts,
        etl_path: impl Into<PathBuf>,
        pcapng_path: impl Into<PathBuf>,
        component_id: Option<u32>,
    ) -> Result<Self, PcapAnalysisError> {
        ports.validate()?;
        let etl_path = etl_path.into();
        let pcapng_path = pcapng_path.into();
        let mut start_command = vec![
            "start".to_owned(),
            "--capture".to_owned(),
            "--pkt-size".to_owned(),
            "0".to_owned(),
            "--file-name".to_owned(),
            etl_path.to_string_lossy().into_owned(),
        ];
        if let Some(component) = component_id {
            start_command.push("--comp".to_owned());
            start_command.push(component.to_string());
        }
        Ok(Self {
            executable: "pktmon.exe".to_owned(),
            ports,
            packet_size: 0,
            component_id,
            etl_path: etl_path.clone(),
            pcapng_path: pcapng_path.clone(),
            prepare_commands: vec![
                vec!["filter".to_owned(), "remove".to_owned()],
                vec![
                    "filter".to_owned(),
                    "add".to_owned(),
                    "-t".to_owned(),
                    "TCP".to_owned(),
                    "-p".to_owned(),
                    ports.proxy_a_port.to_string(),
                ],
                vec![
                    "filter".to_owned(),
                    "add".to_owned(),
                    "-t".to_owned(),
                    "TCP".to_owned(),
                    "-p".to_owned(),
                    ports.proxy_b_port.to_string(),
                ],
            ],
            start_command,
            stop_command: vec!["stop".to_owned()],
            convert_command: vec![
                "etl2pcap".to_owned(),
                etl_path.to_string_lossy().into_owned(),
                "--out".to_owned(),
                pcapng_path.to_string_lossy().into_owned(),
            ],
            accounting_note:
                "Capture only the two proxy listener ports, use --pkt-size 0, and either select \
                 one PktMon component or apply the analyzer's documented near-time duplicate rule."
                    .to_owned(),
        })
    }

    /// Run filter setup followed by `pktmon start`.
    ///
    /// PktMon commonly requires an elevated shell.  This helper never attempts
    /// privilege escalation and returns the exact command results.
    pub fn prepare_and_start(&self) -> Result<Vec<CaptureCommandResult>, CaptureCommandError> {
        let mut results = Vec::new();
        for command in self
            .prepare_commands
            .iter()
            .chain(std::iter::once(&self.start_command))
        {
            let result = run_capture_command(&self.executable, command)?;
            let success = result.success;
            results.push(result);
            if !success {
                return Err(CaptureCommandError::CommandFailed(results));
            }
        }
        Ok(results)
    }

    /// Run `pktmon stop` and convert the ETL file to PCAPNG.
    pub fn stop_and_convert(&self) -> Result<Vec<CaptureCommandResult>, CaptureCommandError> {
        let mut results = Vec::new();
        let mut command_failed = false;
        for command in [&self.stop_command, &self.convert_command] {
            let result = run_capture_command(&self.executable, command)?;
            command_failed |= !result.success;
            results.push(result);
        }
        if command_failed {
            Err(CaptureCommandError::CommandFailed(results))
        } else {
            Ok(results)
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureCommandResult {
    pub executable: String,
    pub arguments: Vec<String>,
    pub success: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

fn run_capture_command(
    executable: &str,
    arguments: &[String],
) -> Result<CaptureCommandResult, CaptureCommandError> {
    let output = Command::new(executable)
        .args(arguments)
        .output()
        .map_err(CaptureCommandError::Spawn)?;
    Ok(capture_command_result(executable, arguments, output))
}

fn capture_command_result(
    executable: &str,
    arguments: &[String],
    output: Output,
) -> CaptureCommandResult {
    CaptureCommandResult {
        executable: executable.to_owned(),
        arguments: arguments.to_vec(),
        success: output.status.success(),
        exit_code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

#[derive(Debug, Error)]
pub enum CaptureCommandError {
    #[error("could not start PktMon: {0}")]
    Spawn(io::Error),
    #[error("a PktMon command failed")]
    CommandFailed(Vec<CaptureCommandResult>),
}

/// Validation error for a combined PktMon/TCP trial.
///
/// This check is deliberately side-effect free and runs before capture filters
/// or global PktMon state are changed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Error)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PktmonCapturedTrialValidationError {
    #[error("captured trials require two fixed proxy listener ports")]
    FixedPortsRequired,
    #[error("invalid TCP trial options: {detail}")]
    InvalidTrialOptions { detail: String },
    #[error("PktMon ports {actual:?} do not match fixed trial ports {expected:?}")]
    CapturePortMismatch {
        expected: TcpDataPorts,
        actual: TcpDataPorts,
    },
    #[error("PCAP analyzer ports {actual:?} do not match fixed trial ports {expected:?}")]
    AnalyzerPortMismatch {
        expected: TcpDataPorts,
        actual: TcpDataPorts,
    },
    #[error("captured trials require full packets (`--pkt-size 0`), got {packet_size}")]
    FullPacketCaptureRequired { packet_size: u32 },
    #[error("captured trials require a nonempty PktMon executable")]
    EmptyExecutable,
    #[error("captured trials require nonempty ETL and PCAPNG paths")]
    EmptyCapturePath,
}

/// Validate all port and full-capture invariants without running PktMon.
pub fn validate_pktmon_captured_tcp_trial(
    options: &TcpTrialOptions,
    plan: &PktmonCapturePlan,
    analysis: &PcapAnalysisConfig,
) -> Result<TcpDataPorts, PktmonCapturedTrialValidationError> {
    options.validate().map_err(|error| {
        PktmonCapturedTrialValidationError::InvalidTrialOptions {
            detail: error.to_string(),
        }
    })?;
    let expected = options
        .planned_capture_ports()
        .ok_or(PktmonCapturedTrialValidationError::FixedPortsRequired)?;
    if plan.ports != expected {
        return Err(PktmonCapturedTrialValidationError::CapturePortMismatch {
            expected,
            actual: plan.ports,
        });
    }
    if analysis.ports != expected {
        return Err(PktmonCapturedTrialValidationError::AnalyzerPortMismatch {
            expected,
            actual: analysis.ports,
        });
    }
    if plan.packet_size != 0 {
        return Err(
            PktmonCapturedTrialValidationError::FullPacketCaptureRequired {
                packet_size: plan.packet_size,
            },
        );
    }
    if plan.executable.trim().is_empty() {
        return Err(PktmonCapturedTrialValidationError::EmptyExecutable);
    }
    if plan.etl_path.as_os_str().is_empty() || plan.pcapng_path.as_os_str().is_empty() {
        return Err(PktmonCapturedTrialValidationError::EmptyCapturePath);
    }
    Ok(expected)
}

/// Outcome of the mandatory stop/conversion attempt after a failed TCP trial.
#[derive(Debug)]
pub enum CaptureCleanupOutcome {
    Completed { commands: Vec<CaptureCommandResult> },
    Failed { error: CaptureCommandError },
}

impl fmt::Display for CaptureCleanupOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Completed { commands } => {
                write!(formatter, "completed ({} commands)", commands.len())
            }
            Self::Failed { error } => write!(formatter, "failed ({error})"),
        }
    }
}

/// Successful fixed-port TCP trial with its independently captured evidence.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PktmonCapturedTcpTrialResult {
    pub prepare_start_commands: Vec<CaptureCommandResult>,
    pub stop_convert_commands: Vec<CaptureCommandResult>,
    pub trial: TcpTrialResult,
    pub analysis: PcapAnalysis,
    pub attachment: PcapAttachmentReport,
}

#[derive(Debug, Error)]
pub enum PktmonCapturedTrialError {
    #[error(transparent)]
    Validation(#[from] PktmonCapturedTrialValidationError),
    #[error("PktMon prepare/start failed: {0}")]
    PrepareStart(CaptureCommandError),
    #[error("TCP trial failed: {trial}; capture cleanup {cleanup}")]
    Trial {
        trial: TcpHarnessError,
        cleanup: CaptureCleanupOutcome,
    },
    #[error("PktMon stop/conversion failed after a successful TCP trial: {0}")]
    StopConvert(CaptureCommandError),
    #[error("offline capture analysis failed after PktMon was stopped: {0}")]
    Analysis(PcapAnalysisError),
}

/// A live-capture guard. Explicit completion retains command results; dropping
/// an armed guard after cancellation or unwinding makes a final best-effort
/// stop/conversion attempt so PktMon is not intentionally left running.
struct ActivePktmonCapture {
    plan: PktmonCapturePlan,
    finished: bool,
}

impl ActivePktmonCapture {
    fn new(plan: PktmonCapturePlan) -> Self {
        Self {
            plan,
            finished: false,
        }
    }

    fn finish(&mut self) -> Result<Vec<CaptureCommandResult>, CaptureCommandError> {
        let result = self.plan.stop_and_convert();
        if result.is_ok() {
            self.finished = true;
        }
        result
    }
}

impl Drop for ActivePktmonCapture {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.plan.stop_and_convert();
        }
    }
}

/// Start PktMon, run one fixed-port TCP trial, always attempt stop/conversion,
/// analyze the PCAPNG file, and attach endpoint-to-proxy TCP evidence.
///
/// PktMon commands are intentionally synchronous: this explicit evaluation
/// operation normally requires an elevated Windows process, and retaining the
/// cleanup guard in the calling task makes cancellation behavior predictable.
pub async fn run_pktmon_captured_tcp_trial(
    config: SessionConfig,
    mitm_config: BidirectionalMitmConfig,
    inputs: Vec<EpochInput>,
    options: TcpTrialOptions,
    capture_plan: PktmonCapturePlan,
    analysis_config: PcapAnalysisConfig,
) -> Result<PktmonCapturedTcpTrialResult, PktmonCapturedTrialError> {
    let keys = KeyMaterial::deterministic(config.deterministic_seed);
    run_pktmon_captured_tcp_trial_with_keys(
        config,
        keys,
        mitm_config,
        inputs,
        options,
        capture_plan,
        analysis_config,
    )
    .await
}

/// Captured-trial variant with explicitly provisioned key material.
pub async fn run_pktmon_captured_tcp_trial_with_keys(
    config: SessionConfig,
    keys: KeyMaterial,
    mitm_config: BidirectionalMitmConfig,
    inputs: Vec<EpochInput>,
    options: TcpTrialOptions,
    capture_plan: PktmonCapturePlan,
    analysis_config: PcapAnalysisConfig,
) -> Result<PktmonCapturedTcpTrialResult, PktmonCapturedTrialError> {
    validate_pktmon_captured_tcp_trial(&options, &capture_plan, &analysis_config)?;
    let prepare_start_commands = capture_plan
        .prepare_and_start()
        .map_err(PktmonCapturedTrialError::PrepareStart)?;
    let pcapng_path = capture_plan.pcapng_path.clone();
    let mut active_capture = ActivePktmonCapture::new(capture_plan);

    let trial =
        run_tcp_trial_with_keys_and_options(config, keys, mitm_config, inputs, options).await;
    let stop_convert = active_capture.finish();
    let mut trial = match trial {
        Ok(trial) => trial,
        Err(trial) => {
            let cleanup = match stop_convert {
                Ok(commands) => CaptureCleanupOutcome::Completed { commands },
                Err(error) => CaptureCleanupOutcome::Failed { error },
            };
            return Err(PktmonCapturedTrialError::Trial { trial, cleanup });
        }
    };
    let stop_convert_commands = stop_convert.map_err(PktmonCapturedTrialError::StopConvert)?;
    let analysis = analyze_capture(&pcapng_path, &analysis_config)
        .map_err(PktmonCapturedTrialError::Analysis)?;
    let attachment = attach_pcap_to_trial(&mut trial, &analysis);
    Ok(PktmonCapturedTcpTrialResult {
        prepare_start_commands,
        stop_convert_commands,
        trial,
        analysis,
        attachment,
    })
}

/// Offline PCAP/PCAPNG analysis configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PcapAnalysisConfig {
    pub ports: TcpDataPorts,
    /// Remove PktMon multi-component snapshots that share a flow/sequence/
    /// flags/payload fingerprint inside `dedup_window_ns`.
    pub deduplicate: bool,
    pub dedup_window_ns: u64,
}

impl PcapAnalysisConfig {
    pub fn for_topology(topology: &TcpTopology) -> Self {
        Self {
            ports: topology.capture_ports(),
            deduplicate: true,
            dedup_window_ns: 1_000_000,
        }
    }
}

/// Capture container type.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureFormat {
    LegacyPcap,
    PcapNg,
}

/// Per-interface capture metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureInterface {
    pub section: usize,
    pub interface_id: u32,
    pub link_type: i32,
    pub snaplen: u32,
    pub timestamp_resolution_per_second: u64,
    pub timestamp_offset_seconds: i64,
    pub name: Option<String>,
    pub description: Option<String>,
}

/// Parsed TCP segment with proxy-hop and duplicate provenance.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedTcpSegment {
    pub segment: TcpSegmentTrace,
    pub source_port: u16,
    pub destination_port: u16,
    pub hop: TcpIoHop,
    pub side: TcpEndpointSide,
    pub link_type: i32,
    pub captured_frame_bytes: usize,
    pub original_frame_bytes: usize,
    /// Capture index of the retained near-time duplicate, if any.
    pub duplicate_of: Option<u64>,
}

/// Machine-readable PCAP accounting result.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PcapAnalysis {
    pub format: CaptureFormat,
    pub selected_ports: BTreeSet<u16>,
    pub interfaces: Vec<CaptureInterface>,
    /// All selected parsed TCP records, including duplicates.
    pub raw_segments: Vec<CapturedTcpSegment>,
    /// Records used for quantitative accounting after the configured rule.
    pub retained_segments: Vec<CapturedTcpSegment>,
    pub duplicate_segments_removed: usize,
    pub unparsed_frames: usize,
    pub capture_truncated_frames: usize,
    pub tcp_fin_segments: usize,
    pub tcp_rst_segments: usize,
    pub total_retained_tcp_payload_bytes: usize,
    pub warnings: Vec<String>,
    pub deduplication_rule: String,
}

/// Analyze a PCAP or PCAPNG file without requiring a capture driver.
pub fn analyze_capture(
    path: impl AsRef<Path>,
    config: &PcapAnalysisConfig,
) -> Result<PcapAnalysis, PcapAnalysisError> {
    let bytes = fs::read(path).map_err(PcapAnalysisError::Io)?;
    analyze_capture_bytes(&bytes, config)
}

/// Byte-slice variant used by deterministic parser tests and embedded tools.
pub fn analyze_capture_bytes(
    bytes: &[u8],
    config: &PcapAnalysisConfig,
) -> Result<PcapAnalysis, PcapAnalysisError> {
    config.ports.validate()?;
    if config.deduplicate && config.dedup_window_ns == 0 {
        return Err(PcapAnalysisError::InvalidDedupWindow);
    }

    let selected_ports = config.ports.as_set();
    let mut builder = AnalysisBuilder::new(config.clone());
    if let Ok(slice) = PcapNGSlice::from_slice(bytes) {
        builder.format = Some(CaptureFormat::PcapNg);
        parse_pcapng_slice(slice, &mut builder)?;
    } else if let Ok(slice) = LegacyPcapSlice::from_slice(bytes) {
        builder.format = Some(CaptureFormat::LegacyPcap);
        parse_legacy_slice(slice, &mut builder)?;
    } else {
        return Err(PcapAnalysisError::UnrecognizedCapture);
    }
    builder.finish(selected_ports)
}

struct AnalysisBuilder {
    config: PcapAnalysisConfig,
    format: Option<CaptureFormat>,
    interfaces: Vec<CaptureInterface>,
    raw_segments: Vec<CapturedTcpSegment>,
    unparsed_frames: usize,
    capture_truncated_frames: usize,
    warnings: Vec<String>,
    capture_index: u64,
}

impl AnalysisBuilder {
    fn new(config: PcapAnalysisConfig) -> Self {
        Self {
            config,
            format: None,
            interfaces: Vec::new(),
            raw_segments: Vec::new(),
            unparsed_frames: 0,
            capture_truncated_frames: 0,
            warnings: Vec::new(),
            capture_index: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn packet(
        &mut self,
        timestamp_ns: u64,
        link_type: Linktype,
        data: &[u8],
        captured_frame_bytes: usize,
        original_frame_bytes: usize,
        container_truncated: bool,
    ) {
        self.capture_index = self.capture_index.saturating_add(1);
        if container_truncated {
            self.capture_truncated_frames += 1;
        }
        match parse_tcp_frame(
            data,
            link_type,
            timestamp_ns,
            self.capture_index,
            captured_frame_bytes,
            original_frame_bytes,
            container_truncated,
            self.config.ports,
        ) {
            Ok(Some(segment)) => self.raw_segments.push(segment),
            Ok(None) => {}
            Err(detail) => {
                self.unparsed_frames += 1;
                self.warnings.push(format!(
                    "capture record {} could not be decoded: {detail}",
                    self.capture_index
                ));
            }
        }
    }

    fn finish(self, selected_ports: BTreeSet<u16>) -> Result<PcapAnalysis, PcapAnalysisError> {
        let mut raw_segments = self.raw_segments;
        let mut last_by_fingerprint: HashMap<SegmentFingerprint, (u64, u64)> = HashMap::new();
        let mut retained_segments = Vec::new();
        let mut duplicates = 0;
        for record in &mut raw_segments {
            let fingerprint = SegmentFingerprint::from_record(record);
            let timestamp = record.segment.capture_timestamp_ns;
            let duplicate_of = if self.config.deduplicate {
                last_by_fingerprint
                    .get(&fingerprint)
                    .filter(|(_, prior_time)| {
                        timestamp.saturating_sub(*prior_time) <= self.config.dedup_window_ns
                    })
                    .map(|(capture_index, _)| *capture_index)
            } else {
                None
            };
            if let Some(prior) = duplicate_of {
                record.duplicate_of = Some(prior);
                duplicates += 1;
            } else {
                last_by_fingerprint.insert(fingerprint, (record.segment.capture_index, timestamp));
                retained_segments.push(record.clone());
            }
        }
        let fin = retained_segments
            .iter()
            .filter(|record| record.segment.flags.fin)
            .count();
        let rst = retained_segments
            .iter()
            .filter(|record| record.segment.flags.rst)
            .count();
        let payload = retained_segments
            .iter()
            .map(|record| record.segment.tcp_segment_payload_bytes)
            .sum();
        Ok(PcapAnalysis {
            format: self.format.ok_or(PcapAnalysisError::UnrecognizedCapture)?,
            selected_ports,
            interfaces: self.interfaces,
            raw_segments,
            retained_segments,
            duplicate_segments_removed: duplicates,
            unparsed_frames: self.unparsed_frames,
            capture_truncated_frames: self.capture_truncated_frames,
            tcp_fin_segments: fin,
            tcp_rst_segments: rst,
            total_retained_tcp_payload_bytes: payload,
            warnings: self.warnings,
            deduplication_rule: if self.config.deduplicate {
                format!(
                    "Same hop, 4-tuple, TCP sequence/ack/flags, and captured payload within {} ns; \
                     keep the earliest snapshot. This targets PktMon multi-component duplicates.",
                    self.config.dedup_window_ns
                )
            } else {
                "No duplicate removal.".to_owned()
            },
        })
    }
}

fn parse_legacy_slice(
    mut slice: LegacyPcapSlice<'_>,
    builder: &mut AnalysisBuilder,
) -> Result<(), PcapAnalysisError> {
    let header = slice.header.clone();
    let fractional_multiplier = if header.is_nanosecond_precision() {
        1_u64
    } else {
        1_000_u64
    };
    builder.interfaces.push(CaptureInterface {
        section: 0,
        interface_id: 0,
        link_type: header.network.0,
        snaplen: header.snaplen,
        timestamp_resolution_per_second: if header.is_nanosecond_precision() {
            1_000_000_000
        } else {
            1_000_000
        },
        timestamp_offset_seconds: i64::from(header.thiszone),
        name: None,
        description: None,
    });
    for block in &mut slice {
        match block {
            Ok(PcapBlockOwned::Legacy(packet)) => {
                let timestamp_ns = u64::from(packet.ts_sec)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(
                        u64::from(packet.ts_usec).saturating_mul(fractional_multiplier),
                    );
                builder.packet(
                    timestamp_ns,
                    header.network,
                    packet.data,
                    packet.caplen as usize,
                    packet.origlen as usize,
                    packet.caplen < packet.origlen,
                );
            }
            Ok(_) => {}
            Err(error) => {
                return Err(PcapAnalysisError::Parse(format!("{error:?}")));
            }
        }
    }
    Ok(())
}

fn parse_pcapng_slice(
    mut slice: PcapNGSlice<'_>,
    builder: &mut AnalysisBuilder,
) -> Result<(), PcapAnalysisError> {
    let mut section = 0_usize;
    let mut interfaces: Vec<CaptureInterface> = Vec::new();
    for block in &mut slice {
        let block = block.map_err(|error| PcapAnalysisError::Parse(format!("{error:?}")))?;
        match block {
            PcapBlockOwned::NG(Block::SectionHeader(_)) => {
                if !interfaces.is_empty() {
                    section += 1;
                }
                interfaces.clear();
            }
            PcapBlockOwned::NG(Block::InterfaceDescription(interface)) => {
                let id = u32::try_from(interfaces.len()).unwrap_or(u32::MAX);
                let metadata = CaptureInterface {
                    section,
                    interface_id: id,
                    link_type: interface.linktype.0,
                    snaplen: interface.snaplen,
                    timestamp_resolution_per_second: interface.ts_resolution().unwrap_or(1_000_000),
                    timestamp_offset_seconds: interface.ts_offset(),
                    name: interface
                        .if_name()
                        .and_then(Result::ok)
                        .map(ToOwned::to_owned),
                    description: interface
                        .if_description()
                        .and_then(Result::ok)
                        .map(ToOwned::to_owned),
                };
                interfaces.push(metadata.clone());
                builder.interfaces.push(metadata);
            }
            PcapBlockOwned::NG(Block::EnhancedPacket(packet)) => {
                let Some(interface) = interfaces.get(packet.if_id as usize) else {
                    builder.unparsed_frames += 1;
                    builder.warnings.push(format!(
                        "enhanced packet references missing interface {} in section {section}",
                        packet.if_id
                    ));
                    continue;
                };
                let timestamp_ns = pcapng_timestamp_ns(
                    packet.ts_high,
                    packet.ts_low,
                    interface.timestamp_resolution_per_second,
                    interface.timestamp_offset_seconds,
                );
                builder.packet(
                    timestamp_ns,
                    Linktype(interface.link_type),
                    packet.packet_data(),
                    packet.caplen as usize,
                    packet.origlen as usize,
                    packet.truncated(),
                );
            }
            PcapBlockOwned::NG(Block::SimplePacket(packet)) => {
                let Some(interface) = interfaces.first() else {
                    builder.unparsed_frames += 1;
                    builder
                        .warnings
                        .push("simple packet appeared before interface description".to_owned());
                    continue;
                };
                builder.packet(
                    0,
                    Linktype(interface.link_type),
                    packet.packet_data(),
                    packet.packet_data().len(),
                    packet.origlen as usize,
                    packet.origlen as usize > packet.packet_data().len(),
                );
            }
            _ => {}
        }
    }
    Ok(())
}

fn pcapng_timestamp_ns(high: u32, low: u32, resolution: u64, offset_seconds: i64) -> u64 {
    if resolution == 0 {
        return 0;
    }
    let raw = (u64::from(high) << 32) | u64::from(low);
    let seconds = raw / resolution;
    let fractional = raw % resolution;
    let adjusted_seconds = if offset_seconds >= 0 {
        seconds.saturating_add(offset_seconds as u64)
    } else {
        seconds.saturating_sub(offset_seconds.unsigned_abs())
    };
    adjusted_seconds
        .saturating_mul(1_000_000_000)
        .saturating_add(
            fractional
                .saturating_mul(1_000_000_000)
                .checked_div(resolution)
                .unwrap_or(0),
        )
}

#[allow(clippy::too_many_arguments)]
fn parse_tcp_frame(
    data: &[u8],
    link_type: Linktype,
    timestamp_ns: u64,
    capture_index: u64,
    captured_frame_bytes: usize,
    original_frame_bytes: usize,
    container_truncated: bool,
    ports: TcpDataPorts,
) -> Result<Option<CapturedTcpSegment>, String> {
    let packet = match link_type {
        Linktype::ETHERNET => {
            SlicedPacket::from_ethernet(data).map_err(|error| error.to_string())?
        }
        Linktype::RAW | Linktype::IPV4 | Linktype::IPV6 => {
            SlicedPacket::from_ip(data).map_err(|error| error.to_string())?
        }
        Linktype::LINUX_SLL => {
            SlicedPacket::from_linux_sll(data).map_err(|error| error.to_string())?
        }
        Linktype::NULL | Linktype::LOOP if data.len() >= 4 => {
            SlicedPacket::from_ip(&data[4..]).map_err(|error| error.to_string())?
        }
        _ => return Err(format!("unsupported link type {}", link_type.0)),
    };
    let Some(TransportSlice::Tcp(tcp)) = packet.transport else {
        return Ok(None);
    };
    let source_port = tcp.source_port();
    let destination_port = tcp.destination_port();
    let Some((hop, side, direction)) = classify_proxy_hop(source_port, destination_port, ports)
    else {
        return Ok(None);
    };
    let (source_ip, destination_ip, declared_ip_payload) = match packet.net {
        Some(NetSlice::Ipv4(ip)) => {
            let header = ip.header();
            let source = IpAddr::V4(Ipv4Addr::from(header.source()));
            let destination = IpAddr::V4(Ipv4Addr::from(header.destination()));
            let declared = usize::from(header.total_len()).saturating_sub(header.slice().len());
            (source, destination, declared)
        }
        Some(NetSlice::Ipv6(ip)) => {
            let header = ip.header();
            (
                IpAddr::V6(Ipv6Addr::from(header.source())),
                IpAddr::V6(Ipv6Addr::from(header.destination())),
                usize::from(header.payload_length()),
            )
        }
        _ => return Ok(None),
    };
    let captured_payload = tcp.payload().to_vec();
    let declared_tcp_payload = declared_ip_payload.saturating_sub(tcp.header_len());
    let original_tcp_payload = captured_payload.len().max(declared_tcp_payload);
    let capture_was_truncated =
        container_truncated || captured_payload.len() < original_tcp_payload;
    Ok(Some(CapturedTcpSegment {
        segment: TcpSegmentTrace {
            direction,
            capture_index,
            capture_timestamp_ns: timestamp_ns,
            source: SocketAddr::new(source_ip, source_port).to_string(),
            destination: SocketAddr::new(destination_ip, destination_port).to_string(),
            tcp_sequence: tcp.sequence_number(),
            tcp_acknowledgment: tcp.acknowledgment_number(),
            flags: TcpFlagsTrace {
                syn: tcp.syn(),
                ack: tcp.ack(),
                fin: tcp.fin(),
                rst: tcp.rst(),
                psh: tcp.psh(),
            },
            tcp_segment_payload_bytes: original_tcp_payload,
            captured_tcp_payload: captured_payload,
            capture_was_truncated,
        },
        source_port,
        destination_port,
        hop,
        side,
        link_type: link_type.0,
        captured_frame_bytes,
        original_frame_bytes,
        duplicate_of: None,
    }))
}

fn classify_proxy_hop(
    source_port: u16,
    destination_port: u16,
    ports: TcpDataPorts,
) -> Option<(TcpIoHop, TcpEndpointSide, Direction)> {
    if destination_port == ports.proxy_a_port {
        Some((
            TcpIoHop::EndpointToProxy,
            TcpEndpointSide::A,
            Direction::AToB,
        ))
    } else if source_port == ports.proxy_a_port {
        Some((
            TcpIoHop::ProxyToEndpoint,
            TcpEndpointSide::A,
            Direction::BToA,
        ))
    } else if destination_port == ports.proxy_b_port {
        Some((
            TcpIoHop::EndpointToProxy,
            TcpEndpointSide::B,
            Direction::BToA,
        ))
    } else if source_port == ports.proxy_b_port {
        Some((
            TcpIoHop::ProxyToEndpoint,
            TcpEndpointSide::B,
            Direction::AToB,
        ))
    } else {
        None
    }
}

#[derive(Clone, Eq, PartialEq)]
struct SegmentFingerprint {
    direction: Direction,
    hop: TcpIoHop,
    side: TcpEndpointSide,
    source_port: u16,
    destination_port: u16,
    sequence: u32,
    acknowledgment: u32,
    flags: [bool; 5],
    payload: Vec<u8>,
}

impl Hash for SegmentFingerprint {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.direction.hash(state);
        self.hop.hash(state);
        self.side.hash(state);
        self.source_port.hash(state);
        self.destination_port.hash(state);
        self.sequence.hash(state);
        self.acknowledgment.hash(state);
        self.flags.hash(state);
        self.payload.hash(state);
    }
}

impl SegmentFingerprint {
    fn from_record(record: &CapturedTcpSegment) -> Self {
        let flags = record.segment.flags;
        Self {
            direction: record.segment.direction,
            hop: record.hop,
            side: record.side,
            source_port: record.source_port,
            destination_port: record.destination_port,
            sequence: record.segment.tcp_sequence,
            acknowledgment: record.segment.tcp_acknowledgment,
            flags: [flags.syn, flags.ack, flags.fin, flags.rst, flags.psh],
            payload: record.segment.captured_tcp_payload.clone(),
        }
    }
}

/// Attach endpoint-to-proxy PCAP observations to epoch traces by TCP sequence
/// ranges.  The chosen observation point avoids double-counting the two proxy
/// hops and makes API/socket/segment length comparisons well-defined.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PcapAttachmentReport {
    pub attached_segments: usize,
    pub unassigned_segments: usize,
    pub cross_epoch_segments: usize,
    pub observation_point: String,
}

pub fn attach_pcap_to_trial(
    trial: &mut TcpTrialResult,
    analysis: &PcapAnalysis,
) -> PcapAttachmentReport {
    for epoch in &mut trial.trace.epochs {
        epoch.a_to_b.tcp_segments.clear();
        epoch.b_to_a.tcp_segments.clear();
    }
    let mut report = PcapAttachmentReport {
        observation_point: "endpoint_to_proxy_only".to_owned(),
        ..Default::default()
    };
    for direction in [Direction::AToB, Direction::BToA] {
        let side = match direction {
            Direction::AToB => TcpEndpointSide::A,
            Direction::BToA => TcpEndpointSide::B,
        };
        let records: Vec<&CapturedTcpSegment> = analysis
            .retained_segments
            .iter()
            .filter(|record| {
                record.hop == TcpIoHop::EndpointToProxy
                    && record.side == side
                    && record.segment.direction == direction
                    && record.segment.tcp_segment_payload_bytes > 0
            })
            .collect();
        if records.is_empty() {
            continue;
        }
        let base_sequence = records[0].segment.tcp_sequence;
        let mut epoch_ranges = Vec::new();
        let mut cursor = 0_usize;
        for (epoch_index, epoch) in trial.trace.epochs.iter().enumerate() {
            let length = epoch.direction(direction).mitm.bd_fep_api_output.len();
            epoch_ranges.push((epoch_index, cursor, cursor.saturating_add(length)));
            cursor = cursor.saturating_add(length);
        }
        for record in records {
            let start = record.segment.tcp_sequence.wrapping_sub(base_sequence) as usize;
            let end = start.saturating_add(record.segment.tcp_segment_payload_bytes);
            let overlaps: Vec<usize> = epoch_ranges
                .iter()
                .filter(|(_, range_start, range_end)| start < *range_end && end > *range_start)
                .map(|(index, _, _)| *index)
                .collect();
            if overlaps.len() == 1 {
                let epoch = &mut trial.trace.epochs[overlaps[0]];
                match direction {
                    Direction::AToB => epoch.a_to_b.tcp_segments.push(record.segment.clone()),
                    Direction::BToA => epoch.b_to_a.tcp_segments.push(record.segment.clone()),
                }
                report.attached_segments += 1;
            } else if overlaps.len() > 1 {
                report.cross_epoch_segments += 1;
                report.unassigned_segments += 1;
            } else {
                report.unassigned_segments += 1;
            }
        }

        // FIN/RST carry no payload and therefore have no byte-range mapping.
        // Attach endpoint-to-proxy close flags to the first protocol-closed
        // sender epoch, or to the final epoch when they arose only from trial
        // teardown. `close_observations` preserves that trigger distinction.
        let close_records: Vec<&CapturedTcpSegment> = analysis
            .retained_segments
            .iter()
            .filter(|record| {
                record.hop == TcpIoHop::EndpointToProxy
                    && record.side == side
                    && record.segment.direction == direction
                    && record.segment.tcp_segment_payload_bytes == 0
                    && (record.segment.flags.fin || record.segment.flags.rst)
            })
            .collect();
        for record in close_records {
            let sender = direction.sender();
            let target = trial
                .trace
                .epochs
                .iter()
                .position(|epoch| epoch.endpoint(sender).state_after_close_update.closed)
                .or_else(|| trial.trace.epochs.len().checked_sub(1));
            if let Some(index) = target {
                let epoch = &mut trial.trace.epochs[index];
                match direction {
                    Direction::AToB => epoch.a_to_b.tcp_segments.push(record.segment.clone()),
                    Direction::BToA => epoch.b_to_a.tcp_segments.push(record.segment.clone()),
                }
                report.attached_segments += 1;
            } else {
                report.unassigned_segments += 1;
            }
        }
    }
    trial.trace.summary.insert(
        "pcap_status".to_owned(),
        json!({
            "attached": true,
            "observation_point": report.observation_point,
            "segments": report.attached_segments,
            "unassigned": report.unassigned_segments,
            "cross_epoch": report.cross_epoch_segments,
            "deduplication_rule": analysis.deduplication_rule,
        }),
    );
    report
}

#[derive(Debug, Error)]
pub enum PcapAnalysisError {
    #[error("capture I/O failed: {0}")]
    Io(io::Error),
    #[error("capture format was not recognized as PCAP or PCAPNG")]
    UnrecognizedCapture,
    #[error("capture parse failed: {0}")]
    Parse(String),
    #[error("invalid TCP data-port map: {0}")]
    InvalidPortMap(String),
    #[error("deduplication window must be positive when deduplication is enabled")]
    InvalidDedupWindow,
}

#[derive(Debug, Error)]
pub enum TcpHarnessError {
    #[error("invalid session configuration: {0}")]
    InvalidConfiguration(String),
    #[error("invalid TCP network options: {0}")]
    InvalidNetworkOptions(String),
    #[error("invalid Section-9 TCP suite: {0}")]
    InvalidSection9Suite(String),
    #[error(
        "plain TCP baseline incomplete during {phase}: expected {expected} bytes, received {actual}"
    )]
    BaselineIncomplete {
        phase: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("requested {requested} epochs but maximum is {maximum}")]
    EpochLimit { requested: usize, maximum: u64 },
    #[error("TCP I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Endpoint(#[from] EndpointError),
    #[error(transparent)]
    Mitm(#[from] MitmError),
    #[error("control channel closed during {0}")]
    ControlClosed(&'static str),
    #[error("actor {actor} panicked: {detail}")]
    ActorPanicked { actor: &'static str, detail: String },
    #[error(
        "proxy collection for {direction:?} was incomplete: expected {expected}, actual {actual}, timeout={timed_out}, eof={eof}, error={io_error:?}"
    )]
    CollectionIncomplete {
        direction: Direction,
        expected: usize,
        actual: usize,
        timed_out: bool,
        eof: bool,
        io_error: Option<String>,
    },
    #[error(
        "proxy collection for {direction:?} differed from endpoint output: expected {expected} bytes, actual {actual}"
    )]
    CollectionMismatch {
        direction: Direction,
        expected: usize,
        actual: usize,
    },
    #[error("socket write for {direction:?} returned zero with {remaining} bytes remaining")]
    WriteZero {
        direction: Direction,
        remaining: usize,
    },
    #[error("socket write for {direction:?} timed out with {remaining} bytes remaining")]
    WriteTimeout {
        direction: Direction,
        remaining: usize,
    },
    #[error("invalid proxy state: {0}")]
    ProxyState(String),
    #[error("{0} counter overflow")]
    CounterOverflow(&'static str),
}

impl fmt::Display for TcpTopology {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "A {} <-> proxy {}; B {} <-> proxy {}",
            self.endpoint_a_local, self.proxy_a_local, self.endpoint_b_local, self.proxy_b_local
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ByteSchedule, ScheduleConfig};
    use crate::mitm::{DirectionMitmConfig, EpochMitmPlan, Mutation};
    use etherparse::PacketBuilder;

    fn small_config() -> SessionConfig {
        SessionConfig {
            schedule: ScheduleConfig {
                gamma_a: ByteSchedule::Constant { bytes: 256 },
                gamma_b: ByteSchedule::Constant { bytes: 224 },
                close_epochs: BTreeSet::new(),
                ..ScheduleConfig::default()
            },
            max_epochs: 4,
            tcp_receive_timeout_ms: 2_000,
            ..SessionConfig::default()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_loopback_preserves_logical_order_and_three_length_layers() {
        let result = run_tcp_trial(
            small_config(),
            BidirectionalMitmConfig::default(),
            vec![EpochInput::new(
                ApplicationInput::Data(b"request".to_vec()),
                ApplicationInput::Data(b"response".to_vec()),
            )],
        )
        .await
        .unwrap();

        assert_eq!(result.trace.epochs.len(), 1);
        assert_ne!(result.topology.proxy_a_port, result.topology.proxy_b_port);
        let epoch = &result.trace.epochs[0];
        assert_eq!(
            epoch.endpoint_b.receive.application_data_chunks,
            vec![b"request".to_vec()]
        );
        assert_eq!(
            epoch.endpoint_a.receive.application_data_chunks,
            vec![b"response".to_vec()]
        );
        assert_eq!(epoch.a_to_b.bd_fep_api_output_bytes(), 256);
        assert_eq!(epoch.a_to_b.total_socket_write_bytes(), 256);
        assert!(epoch.a_to_b.tcp_segments.is_empty());
        assert!(result.network_epochs[0].denial_of_service.is_empty());
        assert!(epoch.validation_issues().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn length_deletion_is_bounded_and_classified_as_protocol_dos() {
        let mitm = BidirectionalMitmConfig {
            a_to_b: DirectionMitmConfig {
                default: EpochMitmPlan::default(),
                epochs: BTreeMap::from([(
                    1,
                    EpochMitmPlan {
                        mutations: vec![Mutation::Delete {
                            offset: 255,
                            length: 1,
                        }],
                        delivery: Default::default(),
                    },
                )]),
            },
            ..BidirectionalMitmConfig::default()
        };
        let result = run_tcp_trial(
            small_config(),
            mitm,
            vec![EpochInput::new(
                ApplicationInput::Data(b"request".to_vec()),
                ApplicationInput::NoData,
            )],
        )
        .await
        .unwrap();
        let classifications = &result.network_epochs[0].denial_of_service;
        assert!(classifications.iter().any(|classification| matches!(
            classification,
            TcpDosClassification::ProtocolBufferingStall {
                direction: Direction::AToB,
                ..
            }
        )));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn protocol_close_and_end_of_trial_teardown_are_distinct() {
        let mut config = small_config();
        config.schedule.close_epochs = BTreeSet::from([1]);
        let result = run_tcp_trial(
            config,
            BidirectionalMitmConfig::default(),
            vec![
                EpochInput::new(
                    ApplicationInput::CloseRequest,
                    ApplicationInput::CloseRequest,
                ),
                EpochInput::new(ApplicationInput::NoData, ApplicationInput::NoData),
            ],
        )
        .await
        .unwrap();

        assert!(
            result.trace.epochs[0]
                .endpoint_a
                .state_after_close_update
                .closed
        );
        assert!(
            result.trace.epochs[0]
                .endpoint_b
                .state_after_close_update
                .closed
        );
        assert!(
            result.trace.epochs[1]
                .endpoint_a
                .send
                .bd_fep_api_output
                .is_empty()
        );
        assert!(
            result.trace.epochs[1]
                .endpoint_b
                .send
                .bd_fep_api_output
                .is_empty()
        );
        assert!(result.close_observations.iter().any(|observation| matches!(
            observation,
            TcpCloseObservation::EndpointWriteShutdown {
                endpoint: EndpointId::A,
                after_visible_close: true,
                ..
            }
        )));
        assert!(result.close_observations.iter().any(|observation| matches!(
            observation,
            TcpCloseObservation::TrialTeardown {
                endpoint: EndpointId::A,
                protocol_was_visibly_closed: true,
                protocol_write_shutdown_already_done: true,
                teardown_write_shutdown_performed: false,
            }
        )));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plain_tcp_baseline_reports_latency_throughput_and_socket_bytes() {
        let result = run_plain_tcp_baseline(PlainTcpBaselineConfig {
            bytes_per_direction: 512,
            repetitions: 3,
            timeout_ms: 2_000,
            listener_port: None,
        })
        .await
        .unwrap();
        assert_eq!(result.samples.len(), 3);
        assert!(result.listener_port > 0);
        assert!(result.median_round_trip_ns > 0);
        assert!(
            result
                .samples
                .iter()
                .all(|sample| sample.total_socket_payload_bytes == 1_024)
        );
        assert!(
            result
                .samples
                .iter()
                .all(|sample| sample.throughput_bytes_per_second.is_finite())
        );
        assert!(result.teardown_is_not_protocol_close);
    }

    #[test]
    fn fixed_trial_ports_are_available_to_capture_planning() {
        let options = TcpTrialOptions::fixed(41_000, 41_001).unwrap();
        assert_eq!(
            options.planned_capture_ports(),
            Some(TcpDataPorts {
                proxy_a_port: 41_000,
                proxy_b_port: 41_001,
            })
        );
        assert!(TcpTrialOptions::fixed(41_000, 41_000).is_err());
    }

    #[test]
    fn pktmon_plan_filters_both_ports_and_requests_full_packets() {
        let ports = TcpDataPorts {
            proxy_a_port: 41_000,
            proxy_b_port: 41_001,
        };
        let plan = PktmonCapturePlan::new(ports, "trial.etl", "trial.pcapng", Some(7)).unwrap();
        assert_eq!(
            plan.prepare_commands,
            vec![
                vec!["filter", "remove"],
                vec!["filter", "add", "-t", "TCP", "-p", "41000"],
                vec!["filter", "add", "-t", "TCP", "-p", "41001"],
            ]
        );
        assert_eq!(
            plan.start_command,
            vec![
                "start",
                "--capture",
                "--pkt-size",
                "0",
                "--file-name",
                "trial.etl",
                "--comp",
                "7",
            ]
        );
        assert_eq!(plan.stop_command, vec!["stop"]);
        assert_eq!(
            plan.convert_command,
            vec!["etl2pcap", "trial.etl", "--out", "trial.pcapng"]
        );

        let options = TcpTrialOptions::fixed(ports.proxy_a_port, ports.proxy_b_port).unwrap();
        let analysis = PcapAnalysisConfig {
            ports,
            deduplicate: true,
            dedup_window_ns: 1_000_000,
        };
        assert_eq!(
            validate_pktmon_captured_tcp_trial(&options, &plan, &analysis),
            Ok(ports)
        );
    }

    #[test]
    fn captured_trial_validation_rejects_ephemeral_and_mismatched_ports() {
        let ports = TcpDataPorts {
            proxy_a_port: 41_000,
            proxy_b_port: 41_001,
        };
        let plan = PktmonCapturePlan::new(ports, "trial.etl", "trial.pcapng", None).unwrap();
        let analysis = PcapAnalysisConfig {
            ports,
            deduplicate: true,
            dedup_window_ns: 1_000_000,
        };
        assert_eq!(
            validate_pktmon_captured_tcp_trial(&TcpTrialOptions::default(), &plan, &analysis,),
            Err(PktmonCapturedTrialValidationError::FixedPortsRequired)
        );

        let wrong = TcpTrialOptions::fixed(42_000, 42_001).unwrap();
        assert!(matches!(
            validate_pktmon_captured_tcp_trial(&wrong, &plan, &analysis),
            Err(PktmonCapturedTrialValidationError::CapturePortMismatch { .. })
        ));
    }

    #[test]
    fn legacy_pcap_parser_selects_ports_and_deduplicates_pktmon_snapshots() {
        let proxy_a_port = 40_000;
        let proxy_b_port = 40_001;
        let packet = build_tcp_packet(50_000, proxy_a_port, b"ciphertext");
        let capture = legacy_pcap(&[(1, 10, packet.clone()), (1, 20, packet)]);
        let analysis = analyze_capture_bytes(
            &capture,
            &PcapAnalysisConfig {
                ports: TcpDataPorts {
                    proxy_a_port,
                    proxy_b_port,
                },
                deduplicate: true,
                dedup_window_ns: 20_000,
            },
        )
        .unwrap();
        assert_eq!(analysis.format, CaptureFormat::LegacyPcap);
        assert_eq!(analysis.raw_segments.len(), 2);
        assert_eq!(analysis.retained_segments.len(), 1);
        assert_eq!(analysis.duplicate_segments_removed, 1);
        let retained = &analysis.retained_segments[0];
        assert_eq!(retained.segment.direction, Direction::AToB);
        assert_eq!(retained.hop, TcpIoHop::EndpointToProxy);
        assert_eq!(retained.segment.captured_tcp_payload, b"ciphertext");
        assert_eq!(retained.segment.tcp_segment_payload_bytes, 10);
    }

    fn build_tcp_packet(source_port: u16, destination_port: u16, payload: &[u8]) -> Vec<u8> {
        let builder = PacketBuilder::ethernet2([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1])
            .ipv4([127, 0, 0, 1], [127, 0, 0, 1], 64)
            .tcp(source_port, destination_port, 100, 65_535)
            .ack(200);
        let mut packet = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut packet, payload).unwrap();
        packet
    }

    fn legacy_pcap(packets: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0xa1b2_c3d4_u32.to_le_bytes());
        bytes.extend_from_slice(&2_u16.to_le_bytes());
        bytes.extend_from_slice(&4_u16.to_le_bytes());
        bytes.extend_from_slice(&0_i32.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&65_535_u32.to_le_bytes());
        bytes.extend_from_slice(&1_i32.to_le_bytes());
        for (seconds, micros, packet) in packets {
            bytes.extend_from_slice(&seconds.to_le_bytes());
            bytes.extend_from_slice(&micros.to_le_bytes());
            bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
            bytes.extend_from_slice(packet);
        }
        bytes
    }
}
