//! Authoritative deterministic logical-epoch coordinator.
//!
//! This module is the protocol oracle. It deliberately does not use socket
//! timing: both sends complete first, the MiTM transforms both immutable
//! outputs, B receives, A receives, close outputs are ORed, and only then are
//! absorbing close states applied.

use std::collections::BTreeMap;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::config::{Direction, EndpointId, SessionConfig};
use crate::crypto::KeyMaterial;
use crate::endpoint::{
    ApplicationInput, Endpoint, EndpointError, EndpointSnapshot, InputDisposition, WriteCloseState,
};
use crate::mitm::{BidirectionalMitmConfig, DeterministicMitm, DirectionMitmResult, MitmError};
use crate::trace::{
    ApplicationInputTrace, AssertionTrace, CloseUpdateTrace, DirectionEpochTrace,
    EndpointEpochTrace, EndpointStateTrace, EpochTimingTrace, EpochTrace, OperationTimingTrace,
    ReceiveCompletion, ReceiveOperationTrace, SendOperationTrace, authoritative_operation_order,
};

/// The two abstract application inputs supplied before either send operation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochInput {
    pub a: ApplicationInput,
    pub b: ApplicationInput,
}

impl EpochInput {
    pub fn idle() -> Self {
        Self {
            a: ApplicationInput::NoData,
            b: ApplicationInput::NoData,
        }
    }

    pub fn new(a: ApplicationInput, b: ApplicationInput) -> Self {
        Self { a, b }
    }
}

/// Owns the two real endpoint state machines and deterministic directional
/// byte queues.
pub struct EpochCoordinator {
    config: SessionConfig,
    endpoint_a: Endpoint,
    endpoint_b: Endpoint,
    mitm: DeterministicMitm,
    next_epoch: u64,
    terminal_failure: Option<String>,
    monotonic_origin: Instant,
}

impl EpochCoordinator {
    /// Initialize a reproducible conformance session.
    pub fn new(
        config: SessionConfig,
        mitm_config: BidirectionalMitmConfig,
    ) -> Result<Self, CoordinatorError> {
        let keys = KeyMaterial::deterministic(config.deterministic_seed);
        Self::with_keys(config, keys, mitm_config)
    }

    /// Initialize with explicitly provisioned key material. Keys are never
    /// copied into traces or manifests.
    pub fn with_keys(
        config: SessionConfig,
        keys: KeyMaterial,
        mitm_config: BidirectionalMitmConfig,
    ) -> Result<Self, CoordinatorError> {
        config
            .validate()
            .map_err(|error| CoordinatorError::InvalidConfiguration(error.to_string()))?;
        let seed_a = labeled_seed(config.deterministic_seed, b"dummy/A");
        let seed_b = labeled_seed(config.deterministic_seed, b"dummy/B");
        let endpoint_a = Endpoint::initialize(EndpointId::A, &config, &keys, seed_a)?;
        let endpoint_b = Endpoint::initialize(EndpointId::B, &config, &keys, seed_b)?;
        let mitm = DeterministicMitm::new(mitm_config)?;
        Ok(Self {
            config,
            endpoint_a,
            endpoint_b,
            mitm,
            next_epoch: 1,
            terminal_failure: None,
            monotonic_origin: Instant::now(),
        })
    }

    pub const fn next_epoch(&self) -> u64 {
        self.next_epoch
    }

    pub fn terminal_failure(&self) -> Option<&str> {
        self.terminal_failure.as_deref()
    }

    pub fn config(&self) -> &SessionConfig {
        &self.config
    }

    pub fn queued_delivery_bytes(&self, direction: Direction) -> usize {
        self.mitm.queued_bytes(direction)
    }

    pub fn endpoint_snapshot(&self, endpoint: EndpointId) -> EndpointSnapshot {
        match endpoint {
            EndpointId::A => self.endpoint_a.instrumentation_snapshot(),
            EndpointId::B => self.endpoint_b.instrumentation_snapshot(),
        }
    }

    /// Execute exactly one logical epoch.
    pub fn run_epoch(&mut self, input: EpochInput) -> Result<EpochTrace, CoordinatorError> {
        if let Some(reason) = &self.terminal_failure {
            return Err(CoordinatorError::TerminalFailure(reason.clone()));
        }
        let epoch = self.next_epoch;
        if epoch > self.config.max_epochs {
            return Err(CoordinatorError::EpochLimit {
                epoch,
                maximum: self.config.max_epochs,
            });
        }
        let epoch_started = Instant::now();
        let epoch_started_ns = since_ns(self.monotonic_origin, epoch_started);

        // Step 1: stage both inputs and inspect start state before either send.
        let a_start_snapshot = self.endpoint_a.instrumentation_snapshot();
        let b_start_snapshot = self.endpoint_b.instrumentation_snapshot();
        let a_live = !a_start_snapshot.visibly_closed;
        let b_live = !b_start_snapshot.visibly_closed;
        // Preflight both schedules before mutating either endpoint. Validated
        // SessionConfig instances define every epoch through max_epochs, but
        // retaining this check makes the failure boundary explicit.
        let scheduled_a = if a_live {
            Some(self.config.schedule.gamma(EndpointId::A, epoch).ok_or(
                EndpointError::MissingSchedule {
                    endpoint: EndpointId::A,
                    epoch,
                },
            )?)
        } else {
            None
        };
        let scheduled_b = if b_live {
            Some(self.config.schedule.gamma(EndpointId::B, epoch).ok_or(
                EndpointError::MissingSchedule {
                    endpoint: EndpointId::B,
                    epoch,
                },
            )?)
        } else {
            None
        };
        let input_a_trace = application_input_trace(&input.a, EndpointId::A, epoch);
        let input_b_trace = application_input_trace(&input.b, EndpointId::B, epoch);

        // Steps 2–3: Send A, then Send B. These calls return the authoritative
        // pre-MiTM API output bytes.
        let send_a_started = Instant::now();
        let send_a = match self.endpoint_a.epoch_send(epoch, input.a) {
            Ok(output) => output,
            Err(error) => return self.fail_terminal("send_a", error.into()),
        };
        let send_a_finished = Instant::now();
        let a_after_send_snapshot = self.endpoint_a.instrumentation_snapshot();

        let send_b_started = Instant::now();
        let send_b = match self.endpoint_b.epoch_send(epoch, input.b) {
            Ok(output) => output,
            Err(error) => return self.fail_terminal("send_b", error.into()),
        };
        let send_b_finished = Instant::now();
        let b_after_send_snapshot = self.endpoint_b.instrumentation_snapshot();

        // Steps 4–5: transform immutable same-epoch strings, enqueue them, and
        // select exactly one byte string per receive direction.
        let mitm_started = Instant::now();
        let mitm_result = match self.mitm.process_epoch(epoch, &send_a.bytes, &send_b.bytes) {
            Ok(result) => result,
            Err(error) => return self.fail_terminal("mitm", error.into()),
        };
        let mitm_finished = Instant::now();

        // Step 6: Receive B, then Receive A.
        let receive_b_started = Instant::now();
        let receive_b = match self
            .endpoint_b
            .epoch_receive(epoch, &mitm_result.a_to_b.delivery.delivered_stream)
        {
            Ok(output) => output,
            Err(error) => return self.fail_terminal("receive_b", error.into()),
        };
        let receive_b_finished = Instant::now();
        let b_after_receive_snapshot = self.endpoint_b.instrumentation_snapshot();

        let receive_a_started = Instant::now();
        let receive_a = match self
            .endpoint_a
            .epoch_receive(epoch, &mitm_result.b_to_a.delivery.delivered_stream)
        {
            Ok(output) => output,
            Err(error) => return self.fail_terminal("receive_a", error.into()),
        };
        let receive_a_finished = Instant::now();
        let a_after_receive_snapshot = self.endpoint_a.instrumentation_snapshot();

        // Steps 7–8: combine both outputs before mutating either absorbing
        // close state. A close first reported in this epoch cannot shorten its
        // already-collected scheduled output.
        let close_update_started = Instant::now();
        let close_a = send_a.close || receive_a.close;
        let close_b = send_b.close || receive_b.close;
        self.endpoint_a.apply_close_state_update(close_a);
        self.endpoint_b.apply_close_state_update(close_b);
        let close_update_finished = Instant::now();
        let a_after_close_snapshot = self.endpoint_a.instrumentation_snapshot();
        let b_after_close_snapshot = self.endpoint_b.instrumentation_snapshot();

        let a_trace = EndpointEpochTrace {
            endpoint: EndpointId::A,
            live_at_start: a_live,
            application_input: input_a_trace,
            state_at_epoch_start: snapshot_trace(&a_start_snapshot),
            send: SendOperationTrace {
                endpoint: EndpointId::A,
                scheduled_output_bytes: scheduled_a,
                bd_fep_api_output: send_a.bytes.clone(),
                send_close_output: send_a.close,
                timing: operation_timing(self.monotonic_origin, send_a_started, send_a_finished),
                extensions: disposition_extension(send_a.input_disposition),
            },
            state_after_send: snapshot_trace(&a_after_send_snapshot),
            receive: ReceiveOperationTrace {
                endpoint: EndpointId::A,
                delivered_fragments: mitm_result
                    .b_to_a
                    .delivery
                    .fragments
                    .iter()
                    .map(|fragment| fragment.bytes.clone())
                    .collect(),
                delivered_stream: mitm_result.b_to_a.delivery.delivered_stream.clone(),
                application_data_chunks: receive_a.application_data.clone(),
                receive_close_output: receive_a.close,
                completion: ReceiveCompletion::Completed,
                deadline_ms: None,
                timing: operation_timing(
                    self.monotonic_origin,
                    receive_a_started,
                    receive_a_finished,
                ),
                extensions: BTreeMap::new(),
            },
            state_after_receive: snapshot_trace(&a_after_receive_snapshot),
            close_update: CloseUpdateTrace {
                send_side_close: send_a.close,
                receive_side_close: receive_a.close,
                combined_close: close_a,
                closed_before_update: a_after_receive_snapshot.visibly_closed,
                closed_after_update: a_after_close_snapshot.visibly_closed,
            },
            state_after_close_update: snapshot_trace(&a_after_close_snapshot),
        };
        let b_trace = EndpointEpochTrace {
            endpoint: EndpointId::B,
            live_at_start: b_live,
            application_input: input_b_trace,
            state_at_epoch_start: snapshot_trace(&b_start_snapshot),
            send: SendOperationTrace {
                endpoint: EndpointId::B,
                scheduled_output_bytes: scheduled_b,
                bd_fep_api_output: send_b.bytes.clone(),
                send_close_output: send_b.close,
                timing: operation_timing(self.monotonic_origin, send_b_started, send_b_finished),
                extensions: disposition_extension(send_b.input_disposition),
            },
            state_after_send: snapshot_trace(&b_after_send_snapshot),
            receive: ReceiveOperationTrace {
                endpoint: EndpointId::B,
                delivered_fragments: mitm_result
                    .a_to_b
                    .delivery
                    .fragments
                    .iter()
                    .map(|fragment| fragment.bytes.clone())
                    .collect(),
                delivered_stream: mitm_result.a_to_b.delivery.delivered_stream.clone(),
                application_data_chunks: receive_b.application_data.clone(),
                receive_close_output: receive_b.close,
                completion: ReceiveCompletion::Completed,
                deadline_ms: None,
                timing: operation_timing(
                    self.monotonic_origin,
                    receive_b_started,
                    receive_b_finished,
                ),
                extensions: BTreeMap::new(),
            },
            state_after_receive: snapshot_trace(&b_after_receive_snapshot),
            close_update: CloseUpdateTrace {
                send_side_close: send_b.close,
                receive_side_close: receive_b.close,
                combined_close: close_b,
                closed_before_update: b_after_receive_snapshot.visibly_closed,
                closed_after_update: b_after_close_snapshot.visibly_closed,
            },
            state_after_close_update: snapshot_trace(&b_after_close_snapshot),
        };

        let a_to_b = direction_trace(
            Direction::AToB,
            scheduled_a,
            mitm_result.a_to_b,
            useful_input_bytes(&a_trace.application_input),
            send_a.input_disposition,
            a_after_send_snapshot
                .generated_dummy_payload_bytes
                .saturating_sub(a_start_snapshot.generated_dummy_payload_bytes),
            b_after_receive_snapshot
                .accepted_dummy_payload_bytes
                .saturating_sub(b_start_snapshot.accepted_dummy_payload_bytes),
        );
        let b_to_a = direction_trace(
            Direction::BToA,
            scheduled_b,
            mitm_result.b_to_a,
            useful_input_bytes(&b_trace.application_input),
            send_b.input_disposition,
            b_after_send_snapshot
                .generated_dummy_payload_bytes
                .saturating_sub(b_start_snapshot.generated_dummy_payload_bytes),
            a_after_receive_snapshot
                .accepted_dummy_payload_bytes
                .saturating_sub(a_start_snapshot.accepted_dummy_payload_bytes),
        );

        let epoch_finished = Instant::now();
        let mut trace = EpochTrace {
            epoch,
            operation_order: authoritative_operation_order(),
            endpoint_a: a_trace,
            endpoint_b: b_trace,
            a_to_b,
            b_to_a,
            timing: EpochTimingTrace {
                epoch_started_ns,
                mitm_duration_ns: duration_ns(mitm_started, mitm_finished),
                // Queue selection occurs transactionally inside process_epoch
                // and is included in mitm_duration_ns.
                delivery_selection_duration_ns: None,
                close_update_duration_ns: duration_ns(close_update_started, close_update_finished),
                total_duration_ns: duration_ns(epoch_started, epoch_finished),
                timed_epoch: None,
                extensions: BTreeMap::new(),
            },
            assertions: Vec::new(),
            extensions: BTreeMap::new(),
        };
        append_core_assertions(&mut trace);
        self.next_epoch = match self.next_epoch.checked_add(1) {
            Some(next) => next,
            None => {
                return self.fail_terminal("epoch_advance", CoordinatorError::EpochCounterOverflow);
            }
        };
        Ok(trace)
    }

    fn fail_terminal<T>(
        &mut self,
        stage: &'static str,
        error: CoordinatorError,
    ) -> Result<T, CoordinatorError> {
        self.terminal_failure = Some(format!(
            "epoch {} failed after execution began at {stage}: {error}",
            self.next_epoch
        ));
        Err(error)
    }
}

fn direction_trace(
    direction: Direction,
    schedule: Option<usize>,
    mitm: DirectionMitmResult,
    offered_bytes: usize,
    input_disposition: InputDisposition,
    generated_dummy_payload_bytes: u64,
    authenticated_dummy_payload_bytes: u64,
) -> DirectionEpochTrace {
    let admitted_bytes = if input_disposition == InputDisposition::DataAccepted {
        offered_bytes
    } else {
        0
    };
    DirectionEpochTrace {
        direction,
        scheduled_bd_fep_api_bytes: schedule,
        mitm,
        socket_writes: Vec::new(),
        tcp_segments: Vec::new(),
        useful_application_bytes: Some(admitted_bytes),
        authenticated_dummy_payload_bytes: Some(
            usize::try_from(authenticated_dummy_payload_bytes).unwrap_or(usize::MAX),
        ),
        extensions: BTreeMap::from([
            ("offered_application_bytes".to_owned(), json!(offered_bytes)),
            (
                "admitted_application_bytes".to_owned(),
                json!(admitted_bytes),
            ),
            (
                "generated_dummy_payload_bytes".to_owned(),
                json!(generated_dummy_payload_bytes),
            ),
        ]),
    }
}

fn useful_input_bytes(input: &ApplicationInputTrace) -> usize {
    match input {
        ApplicationInputTrace::Data { bytes, .. } => bytes.len(),
        ApplicationInputTrace::Idle | ApplicationInputTrace::CloseRequest => 0,
    }
}

fn application_input_trace(
    input: &ApplicationInput,
    endpoint: EndpointId,
    epoch: u64,
) -> ApplicationInputTrace {
    match input {
        ApplicationInput::NoData => ApplicationInputTrace::Idle,
        ApplicationInput::Data(bytes) => ApplicationInputTrace::Data {
            bytes: bytes.clone(),
            message_id: Some(format!("{endpoint:?}-{epoch}")),
        },
        ApplicationInput::CloseRequest => ApplicationInputTrace::CloseRequest,
    }
}

fn snapshot_trace(snapshot: &EndpointSnapshot) -> EndpointStateTrace {
    let close_ready = snapshot.write_close_state == WriteCloseState::FinDrained
        && snapshot.peer_fin_authenticated;
    let mut extensions = BTreeMap::new();
    extensions.insert(
        "lower_receive_failed".to_owned(),
        json!(snapshot.lower_receive_failed),
    );
    extensions.insert(
        "lower_receive_failure".to_owned(),
        json!(snapshot.lower_receive_failure),
    );
    extensions.insert(
        "buffered_lower_ciphertext_bytes".to_owned(),
        json!(snapshot.buffered_lower_ciphertext_bytes),
    );
    extensions.insert(
        "pending_lower_payload_bytes".to_owned(),
        json!(snapshot.pending_lower_payload_bytes),
    );
    extensions.insert(
        "fin_remaining_plaintext_bytes".to_owned(),
        json!(snapshot.fin_remaining_plaintext_bytes),
    );
    extensions.insert(
        "incomplete_wrapper_epochs".to_owned(),
        json!(snapshot.incomplete_wrapper_epochs),
    );
    extensions.insert(
        "wrapper_receive_safety".to_owned(),
        json!(snapshot.wrapper_receive_safety),
    );
    extensions.insert(
        "generated_dummy_objects".to_owned(),
        json!(snapshot.generated_dummy_objects),
    );
    extensions.insert(
        "generated_dummy_payload_bytes".to_owned(),
        json!(snapshot.generated_dummy_payload_bytes),
    );
    extensions.insert(
        "accepted_data_objects".to_owned(),
        json!(snapshot.accepted_data_objects),
    );
    extensions.insert(
        "accepted_dummy_objects".to_owned(),
        json!(snapshot.accepted_dummy_objects),
    );
    extensions.insert(
        "accepted_dummy_payload_bytes".to_owned(),
        json!(snapshot.accepted_dummy_payload_bytes),
    );
    extensions.insert(
        "accepted_fin_objects".to_owned(),
        json!(snapshot.accepted_fin_objects),
    );
    EndpointStateTrace {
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
        close_ready: Some(close_ready),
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

fn disposition_extension(disposition: InputDisposition) -> BTreeMap<String, Value> {
    BTreeMap::from([("input_disposition".to_owned(), json!(disposition))])
}

fn append_core_assertions(trace: &mut EpochTrace) {
    for endpoint in [&trace.endpoint_a, &trace.endpoint_b] {
        let expected_len = if endpoint.live_at_start {
            endpoint.send.scheduled_output_bytes.unwrap_or(0)
        } else {
            0
        };
        trace.assertions.push(AssertionTrace {
            name: format!("exact_schedule_{:?}", endpoint.endpoint).to_lowercase(),
            passed: endpoint.send.bd_fep_api_output.len() == expected_len,
            expected: json!(expected_len),
            actual: json!(endpoint.send.bd_fep_api_output.len()),
            detail: "Pre-MiTM BD-FEP API output equals the public live schedule; closed-at-start output is empty."
                .to_owned(),
        });
        trace.assertions.push(AssertionTrace {
            name: format!("close_or_{:?}", endpoint.endpoint).to_lowercase(),
            passed: endpoint.close_update.combined_close
                == (endpoint.close_update.send_side_close
                    || endpoint.close_update.receive_side_close),
            expected: json!(
                endpoint.close_update.send_side_close || endpoint.close_update.receive_side_close
            ),
            actual: json!(endpoint.close_update.combined_close),
            detail: "Send- and receive-side close outputs are combined with OR.".to_owned(),
        });
        trace.assertions.push(AssertionTrace {
            name: format!("absorbing_close_{:?}", endpoint.endpoint).to_lowercase(),
            passed: endpoint.close_update.closed_after_update
                == endpoint.close_update.expected_after(),
            expected: json!(endpoint.close_update.expected_after()),
            actual: json!(endpoint.close_update.closed_after_update),
            detail: "Absorbing close is applied only after both receive procedures.".to_owned(),
        });
    }
}

fn labeled_seed(seed: u64, label: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"BD-FEP deterministic harness seed");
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

#[derive(Debug, Error)]
pub enum CoordinatorError {
    #[error("invalid session configuration: {0}")]
    InvalidConfiguration(String),
    #[error("logical epoch {epoch} exceeds configured maximum {maximum}")]
    EpochLimit { epoch: u64, maximum: u64 },
    #[error("logical epoch counter overflow")]
    EpochCounterOverflow,
    #[error("coordinator is terminal after a partial epoch failure: {0}")]
    TerminalFailure(String),
    #[error(transparent)]
    Endpoint(#[from] EndpointError),
    #[error(transparent)]
    Mitm(#[from] MitmError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_epoch_has_exact_asymmetric_lengths_and_valid_trace() {
        let config = SessionConfig::default();
        let mut coordinator =
            EpochCoordinator::new(config.clone(), BidirectionalMitmConfig::default()).unwrap();
        let trace = coordinator
            .run_epoch(EpochInput::new(
                ApplicationInput::Data(b"request".to_vec()),
                ApplicationInput::Data(b"response".to_vec()),
            ))
            .unwrap();

        assert_eq!(
            trace.endpoint_a.send.bd_fep_api_output.len(),
            config.schedule.gamma(EndpointId::A, 1).unwrap()
        );
        assert_eq!(
            trace.endpoint_b.send.bd_fep_api_output.len(),
            config.schedule.gamma(EndpointId::B, 1).unwrap()
        );
        assert_eq!(
            trace.endpoint_b.receive.application_data_chunks,
            vec![b"request".to_vec()]
        );
        assert_eq!(
            trace.endpoint_a.receive.application_data_chunks,
            vec![b"response".to_vec()]
        );
        assert!(trace.validation_issues().is_empty());
        assert_eq!(coordinator.next_epoch(), 2);
    }

    #[test]
    fn close_update_occurs_after_full_closing_epoch_output() {
        let mut config = SessionConfig::default();
        config.schedule.close_epochs = [2].into_iter().collect();
        config.max_epochs = 3;
        let mut coordinator =
            EpochCoordinator::new(config.clone(), BidirectionalMitmConfig::default()).unwrap();
        coordinator
            .run_epoch(EpochInput::new(
                ApplicationInput::CloseRequest,
                ApplicationInput::CloseRequest,
            ))
            .unwrap();
        let closing = coordinator.run_epoch(EpochInput::idle()).unwrap();
        assert!(closing.endpoint_a.close_update.closed_after_update);
        assert!(closing.endpoint_b.close_update.closed_after_update);
        assert_eq!(
            closing.endpoint_a.send.bd_fep_api_output.len(),
            config.schedule.gamma(EndpointId::A, 2).unwrap()
        );
        assert_eq!(
            closing.endpoint_b.send.bd_fep_api_output.len(),
            config.schedule.gamma(EndpointId::B, 2).unwrap()
        );

        let after = coordinator.run_epoch(EpochInput::idle()).unwrap();
        assert!(!after.endpoint_a.live_at_start);
        assert!(!after.endpoint_b.live_at_start);
        assert!(after.endpoint_a.send.bd_fep_api_output.is_empty());
        assert!(after.endpoint_b.send.bd_fep_api_output.is_empty());
        assert!(after.validation_issues().is_empty());
    }

    #[test]
    fn partial_epoch_failure_is_terminal_and_cannot_reuse_advanced_state() {
        let config = SessionConfig::default();
        let mut mitm = BidirectionalMitmConfig::default();
        mitm.a_to_b.epochs.insert(
            1,
            crate::mitm::EpochMitmPlan {
                mutations: vec![crate::mitm::Mutation::Xor {
                    offset: usize::MAX,
                    mask: vec![1],
                }],
                delivery: Default::default(),
            },
        );
        let mut coordinator = EpochCoordinator::new(config, mitm).unwrap();

        assert!(matches!(
            coordinator.run_epoch(EpochInput::idle()),
            Err(CoordinatorError::Mitm(_))
        ));
        assert_eq!(coordinator.next_epoch(), 1);
        assert!(coordinator.terminal_failure().is_some());
        assert!(matches!(
            coordinator.run_epoch(EpochInput::idle()),
            Err(CoordinatorError::TerminalFailure(_))
        ));
    }
}
