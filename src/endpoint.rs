//! Literal close-aware BD-FEP endpoint state machine.
//!
//! This module deliberately exposes send, receive, and absorbing-close update
//! as separate operations.  A coordinator must invoke both endpoint sends,
//! then both endpoint receives, combine each endpoint's two close outputs, and
//! only then call [`Endpoint::apply_close_state_update`].

use std::collections::VecDeque;

use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{Direction, EndpointId, ProtocolParams, ScheduleConfig, SessionConfig};
use crate::crypto::{CryptoError, KeyBytes, KeyMaterial, aead_decrypt, aead_encrypt};
use crate::lower::{LowerError, LowerFailure, LowerReceiver, encrypt_record};

/// The single application-side input accepted by an endpoint in one epoch.
///
/// Empty `Data` is encoded as one authenticated, zero-payload DATA object.  It
/// is therefore distinct from `NoData`, which generates no DATA object.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "bytes", rename_all = "snake_case")]
pub enum ApplicationInput {
    NoData,
    Data(Vec<u8>),
    CloseRequest,
}

/// Local write-half state from the close-aware construction.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteCloseState {
    Open,
    FinQueued,
    FinDrained,
}

/// Local disposition of the epoch's application input.
///
/// This is coordinator/application metadata and is never encoded into the
/// measured BD-FEP byte stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputDisposition {
    NoInput,
    DataAccepted,
    DataBackpressured,
    DataRejectedAfterFin,
    CloseQueued,
    CloseBackpressured,
    DuplicateCloseIgnored,
    EndpointAlreadyClosed,
}

/// Output of the send operation for one logical epoch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SendOutput {
    /// BD-FEP API bytes.  This is exactly `Gamma_X(t)` while the endpoint was
    /// live at the beginning of the epoch and empty only in later closed
    /// epochs.
    pub bytes: Vec<u8>,
    /// Send-side visible full-close output.  The coordinator must combine this
    /// with the receive-side output before updating the absorbing state.
    pub close: bool,
    pub input_disposition: InputDisposition,
}

/// Output of the receive operation for one logical epoch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReceiveOutput {
    /// Ordered DATA chunks accepted in this call.  Concatenation, rather than
    /// preservation of the original application-call boundaries, is the
    /// construction's application semantics.
    pub application_data: Vec<Vec<u8>>,
    /// Receive-side visible full-close output.
    pub close: bool,
}

/// A private, permanent non-delivering state used only for implementation
/// safety when an incomplete wrapper declaration cannot be retained safely.
///
/// The construction does not define this resource edge.  Entering this state
/// never skips bytes, resets a sequence, or scans for a new boundary; doing any
/// of those would invent resynchronization.  The lower receiver continues to
/// consume calls, but any resulting plaintext is discarded.  This state is
/// observable only through the instrumentation snapshot.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum WrapperReceiveSafetyState {
    CiphertextInputLimitExceeded {
        attempted: usize,
        maximum: usize,
    },
    DeclaredLengthTooLarge {
        declared: usize,
        maximum: usize,
    },
    BufferLimitExceeded {
        attempted: usize,
        maximum: usize,
    },
    IncompleteObjectEpochLimit {
        declared: Option<usize>,
        buffered: usize,
        epochs: u64,
    },
}

/// Test/evaluation-only inspection of private endpoint state.
///
/// It contains counters and buffer lengths, never secret keys, plaintext
/// contents, dummy-generator state, or ciphertext contents.  In particular,
/// `peer_fin_authenticated` is instrumentation, not an application EOF event.
/// The construction specifies no standalone application-visible EOF output
/// for authenticated peer FIN; adapters must not infer one from
/// [`ReceiveOutput`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EndpointSnapshot {
    pub endpoint: EndpointId,
    pub write_close_state: WriteCloseState,
    pub peer_fin_authenticated: bool,
    pub visibly_closed: bool,
    pub bad: bool,
    pub wrapper_send_sequence: u64,
    pub wrapper_receive_sequence: u64,
    pub lower_send_record: u64,
    pub lower_receive_record: u64,
    pub pending_lower_plaintext_bytes: usize,
    pub pending_lower_ciphertext_bytes: usize,
    pub buffered_lower_ciphertext_bytes: usize,
    pub pending_lower_payload_bytes: Option<usize>,
    pub wrapper_receive_buffer_bytes: usize,
    pub lower_receive_failed: bool,
    pub lower_receive_failure: Option<LowerFailure>,
    pub outbound_released_bytes: u64,
    pub fin_remaining_plaintext_bytes: Option<usize>,
    pub fin_release_limit: Option<u64>,
    pub incomplete_wrapper_epochs: u64,
    pub wrapper_receive_safety: Option<WrapperReceiveSafetyState>,
    pub generated_dummy_objects: u64,
    pub generated_dummy_payload_bytes: u64,
    pub accepted_data_objects: u64,
    pub accepted_dummy_objects: u64,
    pub accepted_dummy_payload_bytes: u64,
    pub accepted_fin_objects: u64,
}

/// One endpoint of a bidirectional session.
///
/// Secret state intentionally has no `Debug`, `Serialize`, or `Clone`
/// implementation.  Evaluation code should use
/// [`Endpoint::instrumentation_snapshot`] instead.
pub struct Endpoint {
    id: EndpointId,
    params: ProtocolParams,
    schedule: ScheduleConfig,

    outgoing_lower_key: KeyBytes,
    outgoing_wrapper_key: KeyBytes,
    incoming_wrapper_key: KeyBytes,

    lower_receiver: LowerReceiver,
    lower_send_record: u64,
    wrapper_send_sequence: u64,
    wrapper_receive_sequence: u64,
    next_send_epoch: u64,
    next_receive_epoch: u64,

    lower_plaintext_buffer: VecDeque<u8>,
    lower_ciphertext_buffer: VecDeque<u8>,
    wrapper_receive_buffer: Vec<u8>,

    bad: bool,
    write_close_state: WriteCloseState,
    peer_fin_authenticated: bool,
    visibly_closed: bool,

    outbound_released_bytes: u64,
    fin_remaining_plaintext_bytes: Option<usize>,
    fin_release_limit: Option<u64>,

    incomplete_wrapper_epochs: u64,
    wrapper_receive_safety: Option<WrapperReceiveSafetyState>,

    generated_dummy_objects: u64,
    generated_dummy_payload_bytes: u64,
    accepted_data_objects: u64,
    accepted_dummy_objects: u64,
    accepted_dummy_payload_bytes: u64,
    accepted_fin_objects: u64,

    dummy_rng: ChaCha20Rng,
}

impl Endpoint {
    /// Initialize one endpoint from the session-wide, direction-separated key
    /// material.  `dummy_seed` is local harness/provisioning input and never
    /// appears on the wire.
    pub fn initialize(
        id: EndpointId,
        config: &SessionConfig,
        keys: &KeyMaterial,
        dummy_seed: [u8; 32],
    ) -> Result<Self, EndpointError> {
        config
            .validate()
            .map_err(|error| EndpointError::InvalidConfiguration(error.to_string()))?;

        let outgoing = Direction::for_sender(id);
        let incoming = Direction::for_sender(id.peer());
        let outgoing_keys = keys.for_direction(outgoing);
        let incoming_keys = keys.for_direction(incoming);
        let params = config.protocol.clone();

        Ok(Self {
            id,
            params: params.clone(),
            schedule: config.schedule.clone(),
            outgoing_lower_key: outgoing_keys.lower,
            outgoing_wrapper_key: outgoing_keys.wrapper,
            incoming_wrapper_key: incoming_keys.wrapper,
            lower_receiver: LowerReceiver::new(incoming_keys.lower, params)?,
            lower_send_record: 0,
            wrapper_send_sequence: 0,
            wrapper_receive_sequence: 0,
            next_send_epoch: 1,
            next_receive_epoch: 1,
            lower_plaintext_buffer: VecDeque::new(),
            lower_ciphertext_buffer: VecDeque::new(),
            wrapper_receive_buffer: Vec::new(),
            bad: false,
            write_close_state: WriteCloseState::Open,
            peer_fin_authenticated: false,
            visibly_closed: false,
            outbound_released_bytes: 0,
            fin_remaining_plaintext_bytes: None,
            fin_release_limit: None,
            incomplete_wrapper_epochs: 0,
            wrapper_receive_safety: None,
            generated_dummy_objects: 0,
            generated_dummy_payload_bytes: 0,
            accepted_data_objects: 0,
            accepted_dummy_objects: 0,
            accepted_dummy_payload_bytes: 0,
            accepted_fin_objects: 0,
            dummy_rng: ChaCha20Rng::from_seed(dummy_seed),
        })
    }

    pub const fn id(&self) -> EndpointId {
        self.id
    }

    /// Execute the close-aware send procedure for one epoch.
    ///
    /// This method does not apply the absorbing close-state transition.
    pub fn epoch_send(
        &mut self,
        epoch: u64,
        input: ApplicationInput,
    ) -> Result<SendOutput, EndpointError> {
        if epoch != self.next_send_epoch {
            return Err(EndpointError::InvalidEpochCall {
                operation: "send",
                expected: self.next_send_epoch,
                actual: epoch,
            });
        }
        self.next_send_epoch = self
            .next_send_epoch
            .checked_add(1)
            .ok_or(EndpointError::CounterOverflow("send epoch"))?;
        if self.visibly_closed {
            return Ok(SendOutput {
                bytes: Vec::new(),
                close: true,
                input_disposition: InputDisposition::EndpointAlreadyClosed,
            });
        }

        let input_disposition = match input {
            ApplicationInput::NoData => InputDisposition::NoInput,
            ApplicationInput::Data(data) => {
                if self.write_close_state != WriteCloseState::Open {
                    self.bad = true;
                    InputDisposition::DataRejectedAfterFin
                } else {
                    match self.enqueue_application_data(&data) {
                        Ok(()) => InputDisposition::DataAccepted,
                        Err(EndpointError::SenderBackpressure { .. }) => {
                            InputDisposition::DataBackpressured
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            ApplicationInput::CloseRequest => {
                if self.write_close_state == WriteCloseState::Open {
                    match self.enqueue_fin() {
                        Ok(()) => InputDisposition::CloseQueued,
                        Err(EndpointError::SenderBackpressure { .. }) => {
                            InputDisposition::CloseBackpressured
                        }
                        Err(error) => return Err(error),
                    }
                } else {
                    // The construction makes duplicate close requests no-ops.
                    InputDisposition::DuplicateCloseIgnored
                }
            }
        };

        let scheduled_bytes =
            self.schedule
                .gamma(self.id, epoch)
                .ok_or(EndpointError::MissingSchedule {
                    endpoint: self.id,
                    epoch,
                })?;

        while self.lower_ciphertext_buffer.len() < scheduled_bytes {
            if self.lower_plaintext_buffer.is_empty() {
                let deficit = scheduled_bytes - self.lower_ciphertext_buffer.len();
                self.enqueue_sized_dummy(deficit)?;
            }
            self.generate_one_lower_record()?;
        }

        let output: Vec<u8> = self
            .lower_ciphertext_buffer
            .iter()
            .take(scheduled_bytes)
            .copied()
            .collect();
        debug_assert_eq!(output.len(), scheduled_bytes);

        let released = u64::try_from(scheduled_bytes)
            .map_err(|_| EndpointError::CounterOverflow("scheduled output"))?;
        self.outbound_released_bytes = self
            .outbound_released_bytes
            .checked_add(released)
            .ok_or(EndpointError::CounterOverflow("outbound released bytes"))?;

        if self
            .fin_release_limit
            .is_some_and(|limit| self.outbound_released_bytes >= limit)
        {
            self.fin_release_limit = None;
            self.write_close_state = WriteCloseState::FinDrained;
        }

        self.lower_ciphertext_buffer.drain(..scheduled_bytes);

        Ok(SendOutput {
            bytes: output,
            close: self.close_output(epoch),
            input_disposition,
        })
    }

    /// Execute the close-aware receive procedure for one epoch.
    ///
    /// An authenticated peer FIN updates private protocol state but is not
    /// returned as application EOF.  The only close value here is the formal
    /// visible full-close bit.
    pub fn epoch_receive(
        &mut self,
        epoch: u64,
        input: &[u8],
    ) -> Result<ReceiveOutput, EndpointError> {
        if epoch != self.next_receive_epoch {
            return Err(EndpointError::InvalidEpochCall {
                operation: "receive",
                expected: self.next_receive_epoch,
                actual: epoch,
            });
        }
        self.next_receive_epoch = self
            .next_receive_epoch
            .checked_add(1)
            .ok_or(EndpointError::CounterOverflow("receive epoch"))?;
        if self.visibly_closed {
            return Ok(ReceiveOutput {
                application_data: Vec::new(),
                close: true,
            });
        }

        // Bound one logical delivery before LowerReceiver copies it.  This is
        // an implementation-safety policy; exceeding it permanently
        // quarantines the direction without scanning or advancing either
        // receive sequence.
        if input.len() > self.params.max_receive_ciphertext_per_call {
            self.bad = true;
            if self.wrapper_receive_safety.is_none() {
                self.wrapper_receive_safety =
                    Some(WrapperReceiveSafetyState::CiphertextInputLimitExceeded {
                        attempted: input.len(),
                        maximum: self.params.max_receive_ciphertext_per_call,
                    });
            }
            self.wrapper_receive_buffer.clear();
            self.incomplete_wrapper_epochs = 0;
            return Ok(ReceiveOutput {
                application_data: Vec::new(),
                close: self.close_output(epoch),
            });
        }

        let lower_output = self.lower_receiver.receive(input);
        if lower_output.failed {
            self.bad = true;
        }

        // A resource-safety quarantine is deliberately non-resynchronizing.
        // Keep consuming the lower stream so its behavior remains observable,
        // but permanently discard lower plaintext in this receive direction.
        if self.wrapper_receive_safety.is_some() {
            return Ok(ReceiveOutput {
                application_data: Vec::new(),
                close: self.close_output(epoch),
            });
        }

        if !lower_output.plaintext.is_empty() {
            self.wrapper_receive_buffer
                .len()
                .checked_add(lower_output.plaintext.len())
                .ok_or(EndpointError::CounterOverflow("wrapper receive buffer"))?;
            self.wrapper_receive_buffer
                .extend_from_slice(&lower_output.plaintext);
        }

        let mut application_data = Vec::new();
        let mut stopped_on_incomplete: Option<Option<usize>> = None;
        let mut stopped_on_failure = false;

        while self.wrapper_receive_buffer.len() >= self.params.l_in {
            // ProtocolParams validation fixes L_in to four-byte big endian.
            let declared = u32::from_be_bytes(
                self.wrapper_receive_buffer[..4]
                    .try_into()
                    .expect("validated four-byte inner length"),
            ) as usize;

            if declared > self.params.max_inner_ciphertext() {
                self.bad = true;
                self.wrapper_receive_safety =
                    Some(WrapperReceiveSafetyState::DeclaredLengthTooLarge {
                        declared,
                        maximum: self.params.max_inner_ciphertext(),
                    });
                break;
            }

            let object_len = self
                .params
                .l_in
                .checked_add(declared)
                .ok_or(EndpointError::CounterOverflow("protected object length"))?;
            if self.wrapper_receive_buffer.len() < object_len {
                stopped_on_incomplete = Some(Some(declared));
                break;
            }

            // Construction.tex removes the complete object before attempting
            // wrapper authentication.  On any failure it leaves the expected
            // sequence unchanged and stops only this receive call.
            //
            // A declared length below the minimum AEAD ciphertext size is not
            // a resource hazard. Consume that complete malformed object and
            // use the literal wrapper-failure progression rather than the
            // permanent safety quarantine reserved for oversized/incomplete
            // declarations.
            if declared < self.params.min_inner_ciphertext() {
                self.wrapper_receive_buffer.drain(..object_len);
                self.bad = true;
                stopped_on_failure = true;
                break;
            }
            if self.wrapper_receive_sequence >= self.params.session_record_limit {
                return Err(EndpointError::SessionLimit {
                    counter: "wrapper receive sequence",
                    limit: self.params.session_record_limit,
                });
            }
            let protected: Vec<u8> = self.wrapper_receive_buffer.drain(..object_len).collect();
            let ciphertext = &protected[self.params.l_in..];
            let frame = match aead_decrypt(
                &self.incoming_wrapper_key,
                self.wrapper_receive_sequence,
                ciphertext,
            ) {
                Ok(frame) => frame,
                Err(CryptoError::AuthenticationFailed) => {
                    self.bad = true;
                    stopped_on_failure = true;
                    break;
                }
                Err(error) => return Err(error.into()),
            };

            if frame.len() < self.params.l_tag {
                self.bad = true;
                stopped_on_failure = true;
                break;
            }

            let tag = frame[0];
            let payload = &frame[self.params.l_tag..];
            if payload.len() > self.params.l_max {
                self.bad = true;
                stopped_on_failure = true;
                break;
            }
            let accepted = if tag == self.params.data_tag {
                if self.peer_fin_authenticated {
                    self.bad = true;
                    false
                } else {
                    application_data.push(payload.to_vec());
                    self.accepted_data_objects = self
                        .accepted_data_objects
                        .checked_add(1)
                        .ok_or(EndpointError::CounterOverflow("accepted DATA objects"))?;
                    true
                }
            } else if tag == self.params.dummy_tag {
                self.accepted_dummy_objects = self
                    .accepted_dummy_objects
                    .checked_add(1)
                    .ok_or(EndpointError::CounterOverflow("accepted DUMMY objects"))?;
                self.accepted_dummy_payload_bytes = self
                    .accepted_dummy_payload_bytes
                    .checked_add(
                        u64::try_from(payload.len())
                            .map_err(|_| EndpointError::CounterOverflow("DUMMY payload bytes"))?,
                    )
                    .ok_or(EndpointError::CounterOverflow(
                        "accepted DUMMY payload bytes",
                    ))?;
                true
            } else if tag == self.params.fin_tag {
                if !payload.is_empty() || self.peer_fin_authenticated {
                    self.bad = true;
                    false
                } else {
                    self.peer_fin_authenticated = true;
                    self.accepted_fin_objects = self
                        .accepted_fin_objects
                        .checked_add(1)
                        .ok_or(EndpointError::CounterOverflow("accepted FIN objects"))?;
                    true
                }
            } else {
                self.bad = true;
                false
            };

            if !accepted {
                stopped_on_failure = true;
                break;
            }

            self.wrapper_receive_sequence = self
                .wrapper_receive_sequence
                .checked_add(1)
                .ok_or(EndpointError::CounterOverflow("wrapper receive sequence"))?;
            if self.wrapper_receive_sequence > self.params.session_record_limit {
                return Err(EndpointError::SessionLimit {
                    counter: "wrapper receive sequence",
                    limit: self.params.session_record_limit,
                });
            }
        }

        if self.wrapper_receive_safety.is_some() {
            // Quarantine is permanent, so retaining attacker-controlled
            // plaintext serves no protocol purpose.
            self.wrapper_receive_buffer.clear();
            self.incomplete_wrapper_epochs = 0;
        } else if self.wrapper_receive_buffer.len() > self.params.max_wrapper_buffer {
            let attempted = self.wrapper_receive_buffer.len();
            self.bad = true;
            self.wrapper_receive_safety = Some(WrapperReceiveSafetyState::BufferLimitExceeded {
                attempted,
                maximum: self.params.max_wrapper_buffer,
            });
            self.wrapper_receive_buffer.clear();
            self.incomplete_wrapper_epochs = 0;
        } else {
            if !stopped_on_failure
                && stopped_on_incomplete.is_none()
                && !self.wrapper_receive_buffer.is_empty()
                && self.wrapper_receive_buffer.len() < self.params.l_in
            {
                stopped_on_incomplete = Some(None);
            }

            if let Some(declared) = stopped_on_incomplete {
                self.incomplete_wrapper_epochs = self
                    .incomplete_wrapper_epochs
                    .checked_add(1)
                    .ok_or(EndpointError::CounterOverflow("incomplete wrapper epochs"))?;
                if self.incomplete_wrapper_epochs >= self.params.max_incomplete_epochs {
                    self.bad = true;
                    let buffered = self.wrapper_receive_buffer.len();
                    let epochs = self.incomplete_wrapper_epochs;
                    self.wrapper_receive_safety =
                        Some(WrapperReceiveSafetyState::IncompleteObjectEpochLimit {
                            declared,
                            buffered,
                            epochs,
                        });
                    // The metadata above preserves what triggered the
                    // quarantine; the attacker-controlled plaintext itself
                    // has no future protocol role once this direction is
                    // permanently non-delivering.
                    self.wrapper_receive_buffer.clear();
                    self.incomplete_wrapper_epochs = 0;
                }
            } else {
                // A complete failed object has been consumed.  The following
                // bytes, if any, remain queued for the next call exactly as in
                // the literal pseudocode.
                let _ = stopped_on_failure;
                self.incomplete_wrapper_epochs = 0;
            }
        }

        Ok(ReceiveOutput {
            application_data,
            close: self.close_output(epoch),
        })
    }

    /// Apply the coordinator's OR of this epoch's send- and receive-side close
    /// outputs.  `true` is absorbing; `false` never reopens an endpoint.
    pub fn apply_close_state_update(&mut self, combined_close: bool) {
        self.visibly_closed |= combined_close;
    }

    /// Private state inspection for conformance/evaluation instrumentation.
    ///
    /// Coordinator control traffic carrying this data is outside the measured
    /// BD-FEP traffic by construction.
    #[doc(hidden)]
    #[cfg(feature = "test-instrumentation")]
    pub fn instrumentation_snapshot(&self) -> EndpointSnapshot {
        self.snapshot_for_harness()
    }

    #[doc(hidden)]
    #[cfg(not(feature = "test-instrumentation"))]
    pub(crate) fn instrumentation_snapshot(&self) -> EndpointSnapshot {
        self.snapshot_for_harness()
    }

    fn snapshot_for_harness(&self) -> EndpointSnapshot {
        EndpointSnapshot {
            endpoint: self.id,
            write_close_state: self.write_close_state,
            peer_fin_authenticated: self.peer_fin_authenticated,
            visibly_closed: self.visibly_closed,
            bad: self.bad,
            wrapper_send_sequence: self.wrapper_send_sequence,
            wrapper_receive_sequence: self.wrapper_receive_sequence,
            lower_send_record: self.lower_send_record,
            lower_receive_record: self.lower_receiver.next_record(),
            pending_lower_plaintext_bytes: self.lower_plaintext_buffer.len(),
            pending_lower_ciphertext_bytes: self.lower_ciphertext_buffer.len(),
            buffered_lower_ciphertext_bytes: self.lower_receiver.buffered_ciphertext_len(),
            pending_lower_payload_bytes: self.lower_receiver.pending_payload_len(),
            wrapper_receive_buffer_bytes: self.wrapper_receive_buffer.len(),
            lower_receive_failed: self.lower_receiver.failed(),
            lower_receive_failure: self.lower_receiver.failure(),
            outbound_released_bytes: self.outbound_released_bytes,
            fin_remaining_plaintext_bytes: self.fin_remaining_plaintext_bytes,
            fin_release_limit: self.fin_release_limit,
            incomplete_wrapper_epochs: self.incomplete_wrapper_epochs,
            wrapper_receive_safety: self.wrapper_receive_safety.clone(),
            generated_dummy_objects: self.generated_dummy_objects,
            generated_dummy_payload_bytes: self.generated_dummy_payload_bytes,
            accepted_data_objects: self.accepted_data_objects,
            accepted_dummy_objects: self.accepted_dummy_objects,
            accepted_dummy_payload_bytes: self.accepted_dummy_payload_bytes,
            accepted_fin_objects: self.accepted_fin_objects,
        }
    }

    fn enqueue_application_data(&mut self, data: &[u8]) -> Result<(), EndpointError> {
        let object_count_usize = if data.is_empty() {
            1
        } else {
            data.len().div_ceil(self.params.l_max)
        };
        let object_count = u64::try_from(object_count_usize)
            .map_err(|_| EndpointError::CounterOverflow("DATA chunk count"))?;
        self.ensure_wrapper_send_capacity(object_count)?;
        let fixed_object_bytes = self.fixed_protected_object_bytes()?;
        let additional = object_count_usize
            .checked_mul(fixed_object_bytes)
            .and_then(|overhead| overhead.checked_add(data.len()))
            .ok_or(EndpointError::CounterOverflow("queued DATA bytes"))?;
        self.ensure_sender_buffer_capacity(additional)?;

        if data.is_empty() {
            let protected = self.protect_frame(self.params.data_tag, &[])?;
            self.lower_plaintext_buffer.extend(protected);
            return Ok(());
        }

        // Deterministic fixed-prefix chunking: every chunk except the last has
        // exactly L_max bytes.
        for chunk in data.chunks(self.params.l_max) {
            let protected = self.protect_frame(self.params.data_tag, chunk)?;
            self.lower_plaintext_buffer.extend(protected);
        }
        Ok(())
    }

    fn enqueue_fin(&mut self) -> Result<(), EndpointError> {
        self.ensure_wrapper_send_capacity(1)?;
        self.ensure_sender_buffer_capacity(self.fixed_protected_object_bytes()?)?;
        let protected = self.protect_frame(self.params.fin_tag, &[])?;
        self.fin_remaining_plaintext_bytes = Some(
            self.lower_plaintext_buffer
                .len()
                .checked_add(protected.len())
                .ok_or(EndpointError::CounterOverflow("FIN remaining bytes"))?,
        );
        self.fin_release_limit = None;
        self.lower_plaintext_buffer.extend(protected);
        self.write_close_state = WriteCloseState::FinQueued;
        Ok(())
    }

    fn enqueue_sized_dummy(&mut self, ciphertext_deficit: usize) -> Result<(), EndpointError> {
        self.ensure_wrapper_send_capacity(1)?;

        let fixed_protected = self
            .params
            .l_in
            .checked_add(self.params.l_tag)
            .and_then(|value| value.checked_add(self.params.c_aead))
            .ok_or(EndpointError::CounterOverflow("fixed dummy size"))?;
        let maximum_by_record =
            self.params
                .b_rec
                .checked_sub(fixed_protected)
                .ok_or(EndpointError::Invariant(
                    "validated dummy-fit constraint no longer holds",
                ))?;
        let maximum_dummy = self.params.l_max.min(maximum_by_record);
        let desired = ciphertext_deficit
            .saturating_sub(self.params.c_enc)
            .saturating_sub(fixed_protected);
        let dummy_len = maximum_dummy.min(desired);
        self.ensure_sender_buffer_capacity(
            fixed_protected
                .checked_add(dummy_len)
                .ok_or(EndpointError::CounterOverflow("queued DUMMY bytes"))?,
        )?;

        let mut dummy = vec![0_u8; dummy_len];
        self.dummy_rng.fill(&mut dummy[..]);
        let protected = self.protect_frame(self.params.dummy_tag, &dummy)?;
        self.lower_plaintext_buffer.extend(protected);
        self.generated_dummy_objects = self
            .generated_dummy_objects
            .checked_add(1)
            .ok_or(EndpointError::CounterOverflow("generated DUMMY objects"))?;
        self.generated_dummy_payload_bytes = self
            .generated_dummy_payload_bytes
            .checked_add(
                u64::try_from(dummy_len)
                    .map_err(|_| EndpointError::CounterOverflow("DUMMY payload bytes"))?,
            )
            .ok_or(EndpointError::CounterOverflow(
                "generated DUMMY payload bytes",
            ))?;
        Ok(())
    }

    fn protect_frame(&mut self, tag: u8, payload: &[u8]) -> Result<Vec<u8>, EndpointError> {
        if self.wrapper_send_sequence >= self.params.session_record_limit {
            return Err(EndpointError::SessionLimit {
                counter: "wrapper send sequence",
                limit: self.params.session_record_limit,
            });
        }
        if payload.len() > self.params.l_max {
            return Err(EndpointError::Invariant(
                "wrapper payload exceeds configured L_max",
            ));
        }

        let mut frame = Vec::with_capacity(self.params.l_tag + payload.len());
        frame.push(tag);
        frame.extend_from_slice(payload);
        let ciphertext = aead_encrypt(
            &self.outgoing_wrapper_key,
            self.wrapper_send_sequence,
            &frame,
        )?;

        let expected = frame
            .len()
            .checked_add(self.params.c_aead)
            .ok_or(EndpointError::CounterOverflow("wrapper ciphertext length"))?;
        if ciphertext.len() != expected {
            return Err(EndpointError::LengthInvariant {
                layer: "wrapper AEAD",
                expected,
                actual: ciphertext.len(),
            });
        }

        let encoded_len = u32::try_from(ciphertext.len())
            .map_err(|_| EndpointError::CounterOverflow("inner ciphertext length"))?;
        let mut protected = Vec::with_capacity(self.params.l_in + ciphertext.len());
        protected.extend_from_slice(&encoded_len.to_be_bytes());
        protected.extend_from_slice(&ciphertext);

        self.wrapper_send_sequence = self
            .wrapper_send_sequence
            .checked_add(1)
            .ok_or(EndpointError::CounterOverflow("wrapper send sequence"))?;
        Ok(protected)
    }

    fn generate_one_lower_record(&mut self) -> Result<(), EndpointError> {
        if self.lower_send_record >= self.params.session_record_limit {
            return Err(EndpointError::SessionLimit {
                counter: "lower send record",
                limit: self.params.session_record_limit,
            });
        }
        if self.lower_plaintext_buffer.is_empty() {
            return Err(EndpointError::Invariant(
                "attempted to encrypt an empty lower input buffer",
            ));
        }

        let plaintext_len = self.params.b_rec.min(self.lower_plaintext_buffer.len());
        let plaintext: Vec<u8> = self.lower_plaintext_buffer.drain(..plaintext_len).collect();
        let record = encrypt_record(
            &self.outgoing_lower_key,
            self.lower_send_record,
            &plaintext,
            &self.params,
        )?;
        let expected = plaintext_len
            .checked_add(self.params.c_enc)
            .ok_or(EndpointError::CounterOverflow("lower ciphertext length"))?;
        if record.len() != expected {
            return Err(EndpointError::LengthInvariant {
                layer: "lower record",
                expected,
                actual: record.len(),
            });
        }

        if let Some(remaining) = self.fin_remaining_plaintext_bytes {
            if plaintext_len >= remaining {
                self.fin_remaining_plaintext_bytes = None;
                let buffered = u64::try_from(self.lower_ciphertext_buffer.len())
                    .map_err(|_| EndpointError::CounterOverflow("lower ciphertext buffer"))?;
                let record_len = u64::try_from(record.len())
                    .map_err(|_| EndpointError::CounterOverflow("lower record length"))?;
                self.fin_release_limit = Some(
                    self.outbound_released_bytes
                        .checked_add(buffered)
                        .and_then(|value| value.checked_add(record_len))
                        .ok_or(EndpointError::CounterOverflow("FIN release limit"))?,
                );
            } else {
                self.fin_remaining_plaintext_bytes = Some(remaining - plaintext_len);
            }
        }

        self.lower_send_record = self
            .lower_send_record
            .checked_add(1)
            .ok_or(EndpointError::CounterOverflow("lower send record"))?;
        self.lower_ciphertext_buffer.extend(record);
        Ok(())
    }

    fn ensure_wrapper_send_capacity(&self, count: u64) -> Result<(), EndpointError> {
        let after = self
            .wrapper_send_sequence
            .checked_add(count)
            .ok_or(EndpointError::CounterOverflow("wrapper send sequence"))?;
        if after > self.params.session_record_limit {
            return Err(EndpointError::SessionLimit {
                counter: "wrapper send sequence",
                limit: self.params.session_record_limit,
            });
        }
        Ok(())
    }

    fn fixed_protected_object_bytes(&self) -> Result<usize, EndpointError> {
        self.params
            .l_in
            .checked_add(self.params.l_tag)
            .and_then(|value| value.checked_add(self.params.c_aead))
            .ok_or(EndpointError::CounterOverflow(
                "fixed protected object bytes",
            ))
    }

    fn ensure_sender_buffer_capacity(&self, additional: usize) -> Result<(), EndpointError> {
        let attempted = self
            .lower_plaintext_buffer
            .len()
            .checked_add(additional)
            .ok_or(EndpointError::CounterOverflow("sender plaintext buffer"))?;
        if attempted > self.params.max_sender_plaintext_buffer {
            return Err(EndpointError::SenderBackpressure {
                attempted,
                maximum: self.params.max_sender_plaintext_buffer,
            });
        }
        Ok(())
    }

    fn close_output(&self, epoch: u64) -> bool {
        self.visibly_closed
            || (self.write_close_state == WriteCloseState::FinDrained
                && self.peer_fin_authenticated
                && self.schedule.close_allowed(epoch))
    }
}

#[derive(Debug, Error)]
pub enum EndpointError {
    #[error("invalid session configuration: {0}")]
    InvalidConfiguration(String),
    #[error("no public schedule value for endpoint {endpoint:?} at epoch {epoch}")]
    MissingSchedule { endpoint: EndpointId, epoch: u64 },
    #[error("{operation} called for epoch {actual}, expected exactly epoch {expected}")]
    InvalidEpochCall {
        operation: &'static str,
        expected: u64,
        actual: u64,
    },
    #[error("{counter} reached the configured per-direction session limit {limit}")]
    SessionLimit { counter: &'static str, limit: u64 },
    #[error("counter overflow while computing {0}")]
    CounterOverflow(&'static str),
    #[error("sender plaintext queue would reach {attempted} bytes, above configured cap {maximum}")]
    SenderBackpressure { attempted: usize, maximum: usize },
    #[error("{layer} violated additive length: expected {expected}, got {actual}")]
    LengthInvariant {
        layer: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("endpoint invariant violation: {0}")]
    Invariant(&'static str),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Lower(#[from] LowerError),
}
