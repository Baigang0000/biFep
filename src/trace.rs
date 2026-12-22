//! Versioned, serializable traces shared by the deterministic, TCP, and timed
//! evaluation harnesses.
//!
//! The field names deliberately distinguish protocol API bytes from socket
//! writes and captured TCP segment payloads. Coordinator/control traffic is
//! not represented as BD-FEP traffic and a run manifest must state how it was
//! excluded.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{Direction, EndpointId};
use crate::endpoint::{ApplicationInput, EndpointSnapshot, WriteCloseState};
use crate::mitm::DirectionMitmResult;

pub const TRACE_SCHEMA_VERSION: u32 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessKind {
    DeterministicConformance,
    TcpLoopback,
    TimedEpoch,
}

/// Reproducibility information stored once per run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunManifestTrace {
    pub trace_schema_version: u32,
    pub run_id: String,
    pub harness: HarnessKind,
    pub deterministic_seed: u64,
    pub code_revision: Option<String>,
    pub configuration: Value,
    pub environment: Value,
    /// Must be true for an evidentiary run.
    pub coordinator_control_traffic_excluded: bool,
    /// Human- or machine-readable filter/accounting rule used for exclusion.
    pub traffic_accounting_rule: String,
    #[serde(default)]
    pub extensions: BTreeMap<String, Value>,
}

impl RunManifestTrace {
    pub fn new(
        run_id: impl Into<String>,
        harness: HarnessKind,
        deterministic_seed: u64,
        configuration: Value,
    ) -> Self {
        Self {
            trace_schema_version: TRACE_SCHEMA_VERSION,
            run_id: run_id.into(),
            harness,
            deterministic_seed,
            code_revision: None,
            configuration,
            environment: Value::Object(Default::default()),
            coordinator_control_traffic_excluded: true,
            traffic_accounting_rule:
                "Only the configured BD-FEP data channels are counted; coordinator, state-inspection, and log channels are excluded."
                    .to_owned(),
            extensions: BTreeMap::new(),
        }
    }
}

/// Exact application input supplied to one endpoint for one logical epoch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApplicationInputTrace {
    Idle,
    Data {
        bytes: Vec<u8>,
        message_id: Option<String>,
    },
    CloseRequest,
}

impl ApplicationInputTrace {
    pub fn data(bytes: impl Into<Vec<u8>>) -> Self {
        Self::Data {
            bytes: bytes.into(),
            message_id: None,
        }
    }
}

impl From<&ApplicationInput> for ApplicationInputTrace {
    fn from(value: &ApplicationInput) -> Self {
        match value {
            ApplicationInput::NoData => Self::Idle,
            ApplicationInput::Data(bytes) => Self::Data {
                bytes: bytes.clone(),
                message_id: None,
            },
            ApplicationInput::CloseRequest => Self::CloseRequest,
        }
    }
}

/// Test-only endpoint state. Structured common fields make cross-run analysis
/// straightforward; `extensions` preserves implementation-specific counters
/// without making them part of the protocol-facing API.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointStateTrace {
    pub endpoint: EndpointId,
    pub closed: bool,
    pub bad: bool,
    pub write_state: Option<String>,
    pub peer_fin_authenticated: Option<bool>,
    pub close_ready: Option<bool>,
    pub wrapper_send_sequence: Option<u64>,
    pub wrapper_receive_sequence: Option<u64>,
    pub lower_send_record: Option<u64>,
    pub lower_receive_record: Option<u64>,
    pub lower_plaintext_buffer_bytes: Option<usize>,
    pub pending_lower_ciphertext_bytes: Option<usize>,
    pub wrapper_receive_buffer_bytes: Option<usize>,
    pub released_ciphertext_bytes: Option<u64>,
    pub fin_release_limit: Option<u64>,
    #[serde(default)]
    pub extensions: BTreeMap<String, Value>,
}

impl EndpointStateTrace {
    pub fn minimal(endpoint: EndpointId, closed: bool, bad: bool) -> Self {
        Self {
            endpoint,
            closed,
            bad,
            write_state: None,
            peer_fin_authenticated: None,
            close_ready: None,
            wrapper_send_sequence: None,
            wrapper_receive_sequence: None,
            lower_send_record: None,
            lower_receive_record: None,
            lower_plaintext_buffer_bytes: None,
            pending_lower_ciphertext_bytes: None,
            wrapper_receive_buffer_bytes: None,
            released_ciphertext_bytes: None,
            fin_release_limit: None,
            extensions: BTreeMap::new(),
        }
    }
}

impl From<&EndpointSnapshot> for EndpointStateTrace {
    fn from(snapshot: &EndpointSnapshot) -> Self {
        let mut extensions = BTreeMap::new();
        extensions.insert(
            "buffered_lower_ciphertext_bytes".to_owned(),
            Value::from(snapshot.buffered_lower_ciphertext_bytes),
        );
        extensions.insert(
            "pending_lower_payload_bytes".to_owned(),
            snapshot
                .pending_lower_payload_bytes
                .map(Value::from)
                .unwrap_or(Value::Null),
        );
        extensions.insert(
            "lower_receive_failed".to_owned(),
            Value::from(snapshot.lower_receive_failed),
        );
        extensions.insert(
            "lower_receive_failure".to_owned(),
            serde_json::to_value(snapshot.lower_receive_failure).unwrap_or(Value::Null),
        );
        extensions.insert(
            "fin_remaining_plaintext_bytes".to_owned(),
            snapshot
                .fin_remaining_plaintext_bytes
                .map(Value::from)
                .unwrap_or(Value::Null),
        );
        extensions.insert(
            "incomplete_wrapper_epochs".to_owned(),
            Value::from(snapshot.incomplete_wrapper_epochs),
        );
        extensions.insert(
            "wrapper_receive_safety".to_owned(),
            serde_json::to_value(&snapshot.wrapper_receive_safety).unwrap_or(Value::Null),
        );
        extensions.insert(
            "generated_dummy_objects".to_owned(),
            Value::from(snapshot.generated_dummy_objects),
        );
        extensions.insert(
            "generated_dummy_payload_bytes".to_owned(),
            Value::from(snapshot.generated_dummy_payload_bytes),
        );
        extensions.insert(
            "accepted_data_objects".to_owned(),
            Value::from(snapshot.accepted_data_objects),
        );
        extensions.insert(
            "accepted_dummy_objects".to_owned(),
            Value::from(snapshot.accepted_dummy_objects),
        );
        extensions.insert(
            "accepted_dummy_payload_bytes".to_owned(),
            Value::from(snapshot.accepted_dummy_payload_bytes),
        );
        extensions.insert(
            "accepted_fin_objects".to_owned(),
            Value::from(snapshot.accepted_fin_objects),
        );

        Self {
            endpoint: snapshot.endpoint,
            closed: snapshot.visibly_closed,
            bad: snapshot.bad,
            write_state: Some(
                match snapshot.write_close_state {
                    WriteCloseState::Open => "open",
                    WriteCloseState::FinQueued => "fin_queued",
                    WriteCloseState::FinDrained => "fin_drained",
                }
                .to_owned(),
            ),
            peer_fin_authenticated: Some(snapshot.peer_fin_authenticated),
            close_ready: Some(
                snapshot.write_close_state == WriteCloseState::FinDrained
                    && snapshot.peer_fin_authenticated,
            ),
            wrapper_send_sequence: Some(snapshot.wrapper_send_sequence),
            wrapper_receive_sequence: Some(snapshot.wrapper_receive_sequence),
            lower_send_record: Some(snapshot.lower_send_record),
            lower_receive_record: Some(snapshot.lower_receive_record),
            lower_plaintext_buffer_bytes: Some(snapshot.pending_lower_plaintext_bytes),
            pending_lower_ciphertext_bytes: Some(snapshot.pending_lower_ciphertext_bytes),
            wrapper_receive_buffer_bytes: Some(snapshot.wrapper_receive_buffer_bytes),
            released_ciphertext_bytes: Some(snapshot.outbound_released_bytes),
            fin_release_limit: snapshot.fin_release_limit,
            extensions,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationTimingTrace {
    /// Offset from the run's monotonic origin.
    pub started_ns: u64,
    pub duration_ns: u64,
}

/// Sender-call record. `bd_fep_api_output` is the protocol-level emission and
/// is intentionally separate from every network-adapter observation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendOperationTrace {
    pub endpoint: EndpointId,
    pub scheduled_output_bytes: Option<usize>,
    pub bd_fep_api_output: Vec<u8>,
    pub send_close_output: bool,
    pub timing: OperationTimingTrace,
    #[serde(default)]
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiveCompletion {
    Completed,
    Timeout,
    Stall,
}

/// Receiver-call record. Fragment boundaries are transport/harness
/// observations only; `delivered_stream` is their concatenation and is the
/// single input to `epoch_receive`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiveOperationTrace {
    pub endpoint: EndpointId,
    pub delivered_fragments: Vec<Vec<u8>>,
    pub delivered_stream: Vec<u8>,
    pub application_data_chunks: Vec<Vec<u8>>,
    pub receive_close_output: bool,
    pub completion: ReceiveCompletion,
    pub deadline_ms: Option<u64>,
    pub timing: OperationTimingTrace,
    #[serde(default)]
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloseUpdateTrace {
    pub send_side_close: bool,
    pub receive_side_close: bool,
    pub combined_close: bool,
    pub closed_before_update: bool,
    pub closed_after_update: bool,
}

impl CloseUpdateTrace {
    pub fn expected_after(self) -> bool {
        self.closed_before_update || self.combined_close
    }
}

/// Every endpoint-local value needed to audit one epoch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointEpochTrace {
    pub endpoint: EndpointId,
    pub live_at_start: bool,
    pub application_input: ApplicationInputTrace,
    pub state_at_epoch_start: EndpointStateTrace,
    pub send: SendOperationTrace,
    pub state_after_send: EndpointStateTrace,
    pub receive: ReceiveOperationTrace,
    pub state_after_receive: EndpointStateTrace,
    pub close_update: CloseUpdateTrace,
    pub state_after_close_update: EndpointStateTrace,
}

/// One measured socket write on the BD-FEP data connection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocketWriteTrace {
    pub direction: Direction,
    pub write_index: u64,
    /// Bytes presented to the socket adapter for this write call.
    pub requested_socket_write_bytes: usize,
    /// Bytes accepted by the OS for this write call.
    pub accepted_socket_write_bytes: usize,
    /// Optional exact payload, useful for loopback diagnostics.
    pub socket_write_payload: Option<Vec<u8>>,
    pub timing: OperationTimingTrace,
}

/// TCP flags relevant to close/reset observations.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpFlagsTrace {
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    pub psh: bool,
}

/// One captured TCP segment on a measured data connection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpSegmentTrace {
    pub direction: Direction,
    pub capture_index: u64,
    pub capture_timestamp_ns: u64,
    pub source: String,
    pub destination: String,
    pub tcp_sequence: u32,
    pub tcp_acknowledgment: u32,
    pub flags: TcpFlagsTrace,
    /// Original TCP payload length reported by the capture/parser.
    pub tcp_segment_payload_bytes: usize,
    /// Captured bytes; may be shorter only when the declared snap length did
    /// not retain the full payload.
    pub captured_tcp_payload: Vec<u8>,
    pub capture_was_truncated: bool,
}

/// Separate accounting for the three byte-length layers required by the plan.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectionEpochTrace {
    pub direction: Direction,
    pub scheduled_bd_fep_api_bytes: Option<usize>,
    pub mitm: DirectionMitmResult,
    #[serde(default)]
    pub socket_writes: Vec<SocketWriteTrace>,
    #[serde(default)]
    pub tcp_segments: Vec<TcpSegmentTrace>,
    pub useful_application_bytes: Option<usize>,
    pub authenticated_dummy_payload_bytes: Option<usize>,
    #[serde(default)]
    pub extensions: BTreeMap<String, Value>,
}

impl DirectionEpochTrace {
    pub fn bd_fep_api_output_bytes(&self) -> usize {
        self.mitm.bd_fep_api_output.len()
    }

    pub fn total_socket_write_bytes(&self) -> usize {
        self.socket_writes
            .iter()
            .map(|write| write.accepted_socket_write_bytes)
            .sum()
    }

    pub fn total_tcp_segment_payload_bytes(&self) -> usize {
        self.tcp_segments
            .iter()
            .map(|segment| segment.tcp_segment_payload_bytes)
            .sum()
    }
}

/// Authoritative operation order. The two transforms read immutable same-
/// epoch API outputs, so their listed order cannot influence reflection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoordinatorStep {
    SupplyInputA,
    SupplyInputB,
    SendA,
    SendB,
    CollectAToB,
    CollectBToA,
    TransformAToB,
    TransformBToA,
    EnqueueAndSelectDeliveries,
    ReceiveB,
    ReceiveA,
    CombineCloseA,
    CombineCloseB,
    ApplyCloseA,
    ApplyCloseB,
    RecordTrace,
}

pub fn authoritative_operation_order() -> Vec<CoordinatorStep> {
    use CoordinatorStep::*;
    vec![
        SupplyInputA,
        SupplyInputB,
        SendA,
        SendB,
        CollectAToB,
        CollectBToA,
        TransformAToB,
        TransformBToA,
        EnqueueAndSelectDeliveries,
        ReceiveB,
        ReceiveA,
        CombineCloseA,
        CombineCloseB,
        ApplyCloseA,
        ApplyCloseB,
        RecordTrace,
    ]
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochTimingTrace {
    pub epoch_started_ns: u64,
    pub mitm_duration_ns: u64,
    /// `None` when queue selection is transactional with MiTM processing and
    /// therefore cannot be timed independently without changing execution.
    pub delivery_selection_duration_ns: Option<u64>,
    pub close_update_duration_ns: u64,
    pub total_duration_ns: u64,
    /// Present only for the optional independently timed systems harness.
    pub timed_epoch: Option<TimedEpochObservation>,
    #[serde(default)]
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimedEpochObservation {
    pub public_epoch_duration_ns: u64,
    pub scheduled_start_ns: u64,
    pub actual_start_ns: u64,
    pub observed_clock_offset_ns: i64,
    pub allowed_clock_skew_ns: u64,
    pub jitter_ns: i64,
    pub deadline_missed: bool,
    pub missed_deadline_behavior: String,
}

/// Machine-readable assertion attached to its evidence.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionTrace {
    pub name: String,
    pub passed: bool,
    pub expected: Value,
    pub actual: Value,
    pub detail: String,
}

/// Complete authoritative record for one logical epoch.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochTrace {
    pub epoch: u64,
    pub operation_order: Vec<CoordinatorStep>,
    pub endpoint_a: EndpointEpochTrace,
    pub endpoint_b: EndpointEpochTrace,
    pub a_to_b: DirectionEpochTrace,
    pub b_to_a: DirectionEpochTrace,
    pub timing: EpochTimingTrace,
    #[serde(default)]
    pub assertions: Vec<AssertionTrace>,
    #[serde(default)]
    pub extensions: BTreeMap<String, Value>,
}

impl EpochTrace {
    pub fn direction(&self, direction: Direction) -> &DirectionEpochTrace {
        match direction {
            Direction::AToB => &self.a_to_b,
            Direction::BToA => &self.b_to_a,
        }
    }

    pub fn endpoint(&self, endpoint: EndpointId) -> &EndpointEpochTrace {
        match endpoint {
            EndpointId::A => &self.endpoint_a,
            EndpointId::B => &self.endpoint_b,
        }
    }

    /// Returns every internal consistency problem instead of stopping at the
    /// first, which makes malformed artifact diagnosis much faster.
    pub fn validation_issues(&self) -> Vec<TraceValidationIssue> {
        let mut issues = Vec::new();
        if self.epoch == 0 {
            issues.push(issue(
                self.epoch,
                "epoch_zero",
                "logical epochs are one-based",
            ));
        }
        if self.operation_order != authoritative_operation_order() {
            issues.push(issue(
                self.epoch,
                "operation_order",
                "trace does not preserve Send-A/Send-B/Recv-B/Recv-A coordinator order",
            ));
        }
        validate_endpoint_identity(self, &self.endpoint_a, EndpointId::A, &mut issues);
        validate_endpoint_identity(self, &self.endpoint_b, EndpointId::B, &mut issues);
        validate_direction_identity(self, &self.a_to_b, Direction::AToB, &mut issues);
        validate_direction_identity(self, &self.b_to_a, Direction::BToA, &mut issues);
        validate_endpoint_flow(
            self,
            &self.endpoint_a,
            &self.b_to_a,
            &self.a_to_b,
            &mut issues,
        );
        validate_endpoint_flow(
            self,
            &self.endpoint_b,
            &self.a_to_b,
            &self.b_to_a,
            &mut issues,
        );
        validate_network_observations(self, &self.a_to_b, &mut issues);
        validate_network_observations(self, &self.b_to_a, &mut issues);
        for assertion in &self.assertions {
            if !assertion.passed {
                issues.push(issue(
                    self.epoch,
                    "failed_protocol_assertion",
                    format!("{}: {}", assertion.name, assertion.detail),
                ));
            }
        }
        issues
    }
}

/// A full run plus its reproducibility manifest.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunTrace {
    pub manifest: RunManifestTrace,
    pub epochs: Vec<EpochTrace>,
    #[serde(default)]
    pub summary: BTreeMap<String, Value>,
}

impl RunTrace {
    pub fn new(manifest: RunManifestTrace) -> Self {
        Self {
            manifest,
            epochs: Vec::new(),
            summary: BTreeMap::new(),
        }
    }

    pub fn validation_issues(&self) -> Vec<TraceValidationIssue> {
        let mut issues = Vec::new();
        if self.manifest.trace_schema_version != TRACE_SCHEMA_VERSION {
            issues.push(issue(
                0,
                "schema_version",
                format!(
                    "trace schema {}, expected {}",
                    self.manifest.trace_schema_version, TRACE_SCHEMA_VERSION
                ),
            ));
        }
        if !self.manifest.coordinator_control_traffic_excluded {
            issues.push(issue(
                0,
                "control_traffic",
                "coordinator/control traffic was not excluded",
            ));
        }
        let mut previous: Option<&EpochTrace> = None;
        for epoch in &self.epochs {
            let expected_epoch = previous
                .map(|value| value.epoch.saturating_add(1))
                .unwrap_or(1);
            if epoch.epoch != expected_epoch {
                issues.push(issue(
                    epoch.epoch,
                    "epoch_sequence",
                    format!("expected consecutive logical epoch {expected_epoch}"),
                ));
            }
            if let Some(prior) = previous {
                for endpoint in [EndpointId::A, EndpointId::B] {
                    let prior_state = &prior.endpoint(endpoint).state_after_close_update;
                    let current_state = &epoch.endpoint(endpoint).state_at_epoch_start;
                    if prior_state != current_state {
                        issues.push(issue(
                            epoch.epoch,
                            "state_discontinuity",
                            format!(
                                "{endpoint:?} state at epoch start differs from the prior close-updated state"
                            ),
                        ));
                    }
                }
            }
            issues.extend(epoch.validation_issues());
            previous = Some(epoch);
        }
        issues
    }

    pub fn validate(&self) -> Result<(), TraceValidationErrors> {
        let issues = self.validation_issues();
        if issues.is_empty() {
            Ok(())
        } else {
            Err(TraceValidationErrors(issues))
        }
    }

    pub fn to_pretty_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

fn validate_endpoint_identity(
    epoch: &EpochTrace,
    endpoint: &EndpointEpochTrace,
    expected: EndpointId,
    issues: &mut Vec<TraceValidationIssue>,
) {
    let snapshots = [
        &endpoint.state_at_epoch_start,
        &endpoint.state_after_send,
        &endpoint.state_after_receive,
        &endpoint.state_after_close_update,
    ];
    if endpoint.endpoint != expected
        || endpoint.send.endpoint != expected
        || endpoint.receive.endpoint != expected
        || snapshots.iter().any(|state| state.endpoint != expected)
    {
        issues.push(issue(
            epoch.epoch,
            "endpoint_identity",
            format!("inconsistent identity in endpoint {expected:?} trace"),
        ));
    }
}

fn validate_direction_identity(
    epoch: &EpochTrace,
    traffic: &DirectionEpochTrace,
    expected: Direction,
    issues: &mut Vec<TraceValidationIssue>,
) {
    if traffic.direction != expected
        || traffic.mitm.direction != expected
        || traffic
            .socket_writes
            .iter()
            .any(|write| write.direction != expected)
        || traffic
            .tcp_segments
            .iter()
            .any(|segment| segment.direction != expected)
    {
        issues.push(issue(
            epoch.epoch,
            "direction_identity",
            format!("inconsistent identity in direction {expected:?} trace"),
        ));
    }
}

fn validate_endpoint_flow(
    epoch: &EpochTrace,
    endpoint: &EndpointEpochTrace,
    inbound: &DirectionEpochTrace,
    outbound: &DirectionEpochTrace,
    issues: &mut Vec<TraceValidationIssue>,
) {
    let states = [
        &endpoint.state_at_epoch_start,
        &endpoint.state_after_send,
        &endpoint.state_after_receive,
        &endpoint.state_after_close_update,
    ];
    for pair in states.windows(2) {
        if pair[0].closed && !pair[1].closed {
            issues.push(issue(
                epoch.epoch,
                "closed_state_not_absorbing",
                format!(
                    "{:?} closed state reverted within the epoch",
                    endpoint.endpoint
                ),
            ));
        }
        if pair[0].bad && !pair[1].bad {
            issues.push(issue(
                epoch.epoch,
                "bad_state_not_sticky",
                format!(
                    "{:?} private bad state reverted within the epoch",
                    endpoint.endpoint
                ),
            ));
        }
        for (name, before, after) in [
            (
                "wrapper_send_sequence",
                pair[0].wrapper_send_sequence,
                pair[1].wrapper_send_sequence,
            ),
            (
                "wrapper_receive_sequence",
                pair[0].wrapper_receive_sequence,
                pair[1].wrapper_receive_sequence,
            ),
            (
                "lower_send_record",
                pair[0].lower_send_record,
                pair[1].lower_send_record,
            ),
            (
                "lower_receive_record",
                pair[0].lower_receive_record,
                pair[1].lower_receive_record,
            ),
            (
                "released_ciphertext_bytes",
                pair[0].released_ciphertext_bytes,
                pair[1].released_ciphertext_bytes,
            ),
        ] {
            if matches!((before, after), (Some(left), Some(right)) if right < left) {
                issues.push(issue(
                    epoch.epoch,
                    "counter_regression",
                    format!("{:?} {name} decreased", endpoint.endpoint),
                ));
            }
        }
    }
    if endpoint.live_at_start == endpoint.state_at_epoch_start.closed {
        issues.push(issue(
            epoch.epoch,
            "live_at_start",
            format!(
                "{:?} live-at-start does not equal !closed-at-start",
                endpoint.endpoint
            ),
        ));
    }
    if endpoint.send.bd_fep_api_output != outbound.mitm.bd_fep_api_output {
        issues.push(issue(
            epoch.epoch,
            "api_output_mismatch",
            format!(
                "{:?} send output differs from {:?} MiTM input",
                endpoint.endpoint, outbound.direction
            ),
        ));
    }
    let actual_api_length = endpoint.send.bd_fep_api_output.len();
    match (endpoint.live_at_start, endpoint.send.scheduled_output_bytes) {
        (true, Some(expected)) if actual_api_length != expected => issues.push(issue(
            epoch.epoch,
            "scheduled_length",
            format!(
                "{:?} emitted {actual_api_length} BD-FEP API bytes, expected {expected}",
                endpoint.endpoint
            ),
        )),
        (true, None) => issues.push(issue(
            epoch.epoch,
            "missing_schedule",
            format!(
                "{:?} was live but has no scheduled length",
                endpoint.endpoint
            ),
        )),
        (false, _) if actual_api_length != 0 => issues.push(issue(
            epoch.epoch,
            "closed_endpoint_output",
            format!(
                "{:?} was already closed but emitted bytes",
                endpoint.endpoint
            ),
        )),
        _ => {}
    }
    if endpoint.send.scheduled_output_bytes != outbound.scheduled_bd_fep_api_bytes {
        issues.push(issue(
            epoch.epoch,
            "schedule_copy",
            format!(
                "{:?} send schedule differs from {:?} direction schedule",
                endpoint.endpoint, outbound.direction
            ),
        ));
    }
    if endpoint.receive.delivered_stream != inbound.mitm.delivery.delivered_stream {
        issues.push(issue(
            epoch.epoch,
            "receive_stream",
            format!(
                "{:?} receive input differs from {:?} selected delivery",
                endpoint.endpoint, inbound.direction
            ),
        ));
    }
    let concatenated: Vec<u8> = endpoint
        .receive
        .delivered_fragments
        .iter()
        .flatten()
        .copied()
        .collect();
    if concatenated != endpoint.receive.delivered_stream {
        issues.push(issue(
            epoch.epoch,
            "receive_fragments",
            format!(
                "{:?} receive fragments do not concatenate to its input",
                endpoint.endpoint
            ),
        ));
    }
    let close = endpoint.close_update;
    if close.send_side_close != endpoint.send.send_close_output
        || close.receive_side_close != endpoint.receive.receive_close_output
        || close.combined_close != (close.send_side_close || close.receive_side_close)
    {
        issues.push(issue(
            epoch.epoch,
            "close_combination",
            format!(
                "{:?} close outputs were not combined with OR",
                endpoint.endpoint
            ),
        ));
    }
    if close.closed_before_update != endpoint.state_after_receive.closed
        || close.closed_after_update != endpoint.state_after_close_update.closed
        || close.closed_after_update != close.expected_after()
    {
        issues.push(issue(
            epoch.epoch,
            "absorbing_close",
            format!(
                "{:?} close update is not the specified absorbing transition",
                endpoint.endpoint
            ),
        ));
    }
}

fn validate_network_observations(
    epoch: &EpochTrace,
    traffic: &DirectionEpochTrace,
    issues: &mut Vec<TraceValidationIssue>,
) {
    for write in &traffic.socket_writes {
        if write.accepted_socket_write_bytes > write.requested_socket_write_bytes {
            issues.push(issue(
                epoch.epoch,
                "socket_write_length",
                format!(
                    "{:?} socket accepted more bytes than requested",
                    traffic.direction
                ),
            ));
        }
        if write
            .socket_write_payload
            .as_ref()
            .is_some_and(|payload| payload.len() != write.requested_socket_write_bytes)
        {
            issues.push(issue(
                epoch.epoch,
                "socket_write_payload",
                format!(
                    "{:?} socket payload length differs from requested length",
                    traffic.direction
                ),
            ));
        }
    }
    for segment in &traffic.tcp_segments {
        let captured = segment.captured_tcp_payload.len();
        if (!segment.capture_was_truncated && captured != segment.tcp_segment_payload_bytes)
            || (segment.capture_was_truncated && captured > segment.tcp_segment_payload_bytes)
        {
            issues.push(issue(
                epoch.epoch,
                "tcp_segment_payload",
                format!(
                    "{:?} captured TCP payload length is inconsistent",
                    traffic.direction
                ),
            ));
        }
    }
}

fn issue(epoch: u64, code: impl Into<String>, detail: impl Into<String>) -> TraceValidationIssue {
    TraceValidationIssue {
        epoch,
        code: code.into(),
        detail: detail.into(),
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceValidationIssue {
    pub epoch: u64,
    pub code: String,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceValidationErrors(pub Vec<TraceValidationIssue>);

impl fmt::Display for TraceValidationErrors {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} trace validation issue(s)", self.0.len())
    }
}

impl Error for TraceValidationErrors {}
