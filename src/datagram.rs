//! Bidirectional datagram FEP construction and endpoint state machine.
//!
//! The atomic channel follows the datagram construction of Fenske and
//! Johnson: every ciphertext carries a fresh 96-bit nonce, a one-byte
//! null/data discriminator and (for data) a two-byte message length.  A
//! caller-selected output length is met exactly.  Chaff shorter than an
//! authenticated null ciphertext is uniformly random and is always treated
//! as null by the receiver.
//!
//! The bidirectional wrapper adds an encrypted sequence number and FIN/ACK
//! flags.  FIN and ACK are retransmitted in subsequent scheduled datagrams,
//! so loss and reordering delay close without exposing a new wire format.
//! A ready endpoint additionally lingers through a public number of
//! permitted close epochs (`datagram_linger_close_epochs`), still emitting
//! its scheduled FIN/ACK datagrams, so a lost final ACK cannot strand the
//! peer unless every linger-window datagram is suppressed.

use std::collections::HashSet;
use std::fmt;

use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{
    AES_256_GCM_NONCE_BYTES, AES_256_GCM_TAG_BYTES, Direction, EndpointId, SessionConfig,
};
use crate::crypto::{CryptoError, KeyBytes, aead_decrypt_with_nonce, aead_encrypt_with_nonce};

/// Maximum UDP payload for IPv4 when the IP header has no options.
///
/// This is a channel payload bound, not a promise that every path MTU will
/// carry a payload of this size without IP fragmentation.
pub const MAX_UDP_PAYLOAD_BYTES: usize = 65_507;
pub const DATAGRAM_AEAD_OVERHEAD_BYTES: usize = AES_256_GCM_NONCE_BYTES + AES_256_GCM_TAG_BYTES;
pub const DATAGRAM_DATA_PREFIX_BYTES: usize = 3;
pub const DATAGRAM_NULL_PLAINTEXT_BYTES: usize = 1;
pub const MIN_AUTHENTICATED_NULL_BYTES: usize =
    DATAGRAM_AEAD_OVERHEAD_BYTES + DATAGRAM_NULL_PLAINTEXT_BYTES;
pub const DATAGRAM_WRAPPER_HEADER_BYTES: usize = 1 + 8;
pub const MIN_AUTHENTICATED_WRAPPER_BYTES: usize =
    DATAGRAM_AEAD_OVERHEAD_BYTES + DATAGRAM_DATA_PREFIX_BYTES + DATAGRAM_WRAPPER_HEADER_BYTES;

const CHANNEL_NULL: u8 = 0;
const CHANNEL_DATA: u8 = 1;
const FLAG_DATA: u8 = 0x01;
const FLAG_FIN: u8 = 0x02;
const FLAG_ACK: u8 = 0x04;
const ALLOWED_FLAGS: u8 = FLAG_DATA | FLAG_FIN | FLAG_ACK;

/// Independent keys for the datagram construction.
///
/// These keys must not be reused by the datastream construction: datagrams
/// transmit random nonces, while the stream construction derives implicit
/// nonces from record counters.
#[derive(Clone, PartialEq, Eq)]
pub struct DatagramKeyMaterial {
    pub a_to_b: KeyBytes,
    pub b_to_a: KeyBytes,
}

impl fmt::Debug for DatagramKeyMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DatagramKeyMaterial")
            .field("a_to_b", &"[REDACTED]")
            .field("b_to_a", &"[REDACTED]")
            .finish()
    }
}

impl DatagramKeyMaterial {
    pub fn random() -> Self {
        Self::generate_with(&mut rand::rng())
    }

    /// Reproducible harness-only key generation.
    pub fn deterministic(seed: u64) -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        Self::generate_with(&mut rng)
    }

    pub const fn for_direction(&self, direction: Direction) -> &KeyBytes {
        match direction {
            Direction::AToB => &self.a_to_b,
            Direction::BToA => &self.b_to_a,
        }
    }

    fn generate_with<R: rand::Rng + ?Sized>(rng: &mut R) -> Self {
        fn key<R: rand::Rng + ?Sized>(rng: &mut R) -> KeyBytes {
            let mut key = [0_u8; 32];
            rng.fill(&mut key[..]);
            key
        }
        Self {
            a_to_b: key(rng),
            b_to_a: key(rng),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AtomicDatagram {
    Chaff,
    Data(Vec<u8>),
    Invalid,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AtomicReceive {
    pub message: AtomicDatagram,
    pub nonce: Option<[u8; AES_256_GCM_NONCE_BYTES]>,
}

/// Stateless atomic datagram FEP under one directional key.
pub struct AtomicDatagramChannel {
    key: KeyBytes,
}

impl AtomicDatagramChannel {
    pub const fn new(key: KeyBytes) -> Self {
        Self { key }
    }

    pub fn send_chaff<R: rand::Rng + ?Sized>(
        &self,
        requested_len: usize,
        rng: &mut R,
    ) -> Result<Vec<u8>, DatagramError> {
        validate_output_length(requested_len)?;
        if requested_len < MIN_AUTHENTICATED_NULL_BYTES {
            let mut output = vec![0_u8; requested_len];
            rng.fill(&mut output[..]);
            return Ok(output);
        }

        let plaintext_len = requested_len - DATAGRAM_AEAD_OVERHEAD_BYTES;
        let mut plaintext = vec![0_u8; plaintext_len];
        plaintext[0] = CHANNEL_NULL;
        self.encrypt(&plaintext, rng)
    }

    pub fn send_data<R: rand::Rng + ?Sized>(
        &self,
        message: &[u8],
        requested_len: usize,
        rng: &mut R,
    ) -> Result<Vec<u8>, DatagramError> {
        validate_output_length(requested_len)?;
        if message.len() > u16::MAX as usize {
            return Err(DatagramError::MessageTooLarge {
                actual: message.len(),
                maximum: u16::MAX as usize,
            });
        }
        let minimum = DATAGRAM_AEAD_OVERHEAD_BYTES
            .checked_add(DATAGRAM_DATA_PREFIX_BYTES)
            .and_then(|value| value.checked_add(message.len()))
            .ok_or(DatagramError::LengthArithmeticOverflow)?;
        if requested_len < minimum {
            return Err(DatagramError::RequestedLengthTooSmall {
                requested: requested_len,
                minimum,
            });
        }

        let plaintext_len = requested_len - DATAGRAM_AEAD_OVERHEAD_BYTES;
        let padding_len = plaintext_len - DATAGRAM_DATA_PREFIX_BYTES - message.len();
        let mut plaintext = Vec::with_capacity(plaintext_len);
        plaintext.push(CHANNEL_DATA);
        plaintext.extend_from_slice(&(message.len() as u16).to_be_bytes());
        plaintext.resize(DATAGRAM_DATA_PREFIX_BYTES + padding_len, 0);
        plaintext.extend_from_slice(message);
        debug_assert_eq!(plaintext.len(), plaintext_len);
        self.encrypt(&plaintext, rng)
    }

    pub fn receive(&self, ciphertext: &[u8]) -> AtomicReceive {
        if ciphertext.len() < MIN_AUTHENTICATED_NULL_BYTES {
            return AtomicReceive {
                message: AtomicDatagram::Chaff,
                nonce: None,
            };
        }
        if ciphertext.len() > MAX_UDP_PAYLOAD_BYTES {
            return AtomicReceive {
                message: AtomicDatagram::Invalid,
                nonce: None,
            };
        }

        let nonce: [u8; AES_256_GCM_NONCE_BYTES] = ciphertext[..AES_256_GCM_NONCE_BYTES]
            .try_into()
            .expect("length checked above");
        let plaintext = match aead_decrypt_with_nonce(
            &self.key,
            &nonce,
            &ciphertext[AES_256_GCM_NONCE_BYTES..],
        ) {
            Ok(plaintext) => plaintext,
            Err(CryptoError::AuthenticationFailed) | Err(CryptoError::Encryption) => {
                return AtomicReceive {
                    message: AtomicDatagram::Invalid,
                    nonce: Some(nonce),
                };
            }
        };

        if plaintext.is_empty() {
            return AtomicReceive {
                message: AtomicDatagram::Invalid,
                nonce: Some(nonce),
            };
        }
        if plaintext[0] == CHANNEL_NULL {
            return AtomicReceive {
                message: AtomicDatagram::Chaff,
                nonce: Some(nonce),
            };
        }
        if plaintext[0] != CHANNEL_DATA || plaintext.len() < DATAGRAM_DATA_PREFIX_BYTES {
            return AtomicReceive {
                message: AtomicDatagram::Invalid,
                nonce: Some(nonce),
            };
        }

        let message_len = u16::from_be_bytes([plaintext[1], plaintext[2]]) as usize;
        if message_len > plaintext.len() - DATAGRAM_DATA_PREFIX_BYTES {
            return AtomicReceive {
                message: AtomicDatagram::Invalid,
                nonce: Some(nonce),
            };
        }
        let start = plaintext.len() - message_len;
        AtomicReceive {
            message: AtomicDatagram::Data(plaintext[start..].to_vec()),
            nonce: Some(nonce),
        }
    }

    fn encrypt<R: rand::Rng + ?Sized>(
        &self,
        plaintext: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, DatagramError> {
        let mut nonce = [0_u8; AES_256_GCM_NONCE_BYTES];
        rng.fill(&mut nonce[..]);
        let encrypted = aead_encrypt_with_nonce(&self.key, &nonce, plaintext)?;
        let mut output = Vec::with_capacity(AES_256_GCM_NONCE_BYTES + encrypted.len());
        output.extend_from_slice(&nonce);
        output.extend_from_slice(&encrypted);
        Ok(output)
    }
}

fn validate_output_length(requested_len: usize) -> Result<(), DatagramError> {
    if requested_len > MAX_UDP_PAYLOAD_BYTES {
        return Err(DatagramError::OutputTooLarge {
            requested: requested_len,
            maximum: MAX_UDP_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatagramInputDisposition {
    NoInput,
    DataAccepted,
    DataBackpressured,
    DataRejectedAfterFin,
    CloseQueued,
    CloseBackpressured,
    DuplicateCloseIgnored,
    EndpointAlreadyClosed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatagramReceiveClassification {
    Chaff,
    Data,
    Control,
    AuthenticationFailure,
    Replay,
    InvalidSemantic,
    EndpointAlreadyClosed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DatagramSendOutput {
    pub bytes: Vec<u8>,
    pub close: bool,
    pub input_disposition: DatagramInputDisposition,
    pub semantic_frame: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DatagramReceiveOutput {
    pub application_data: Option<Vec<u8>>,
    pub close: bool,
    pub classification: DatagramReceiveClassification,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DatagramEndpointSnapshot {
    pub endpoint: EndpointId,
    pub close_requested: bool,
    pub peer_fin_authenticated: bool,
    pub own_fin_ack_authenticated: bool,
    pub peer_fin_ack_sent: bool,
    /// Epoch in which four-way close readiness was first attained, if ever.
    #[serde(default)]
    pub ready_epoch: Option<u64>,
    pub visibly_closed: bool,
    pub bad: bool,
    pub send_sequence: u64,
    pub received_sequences: usize,
    pub received_nonces: usize,
}

/// One endpoint of the bidirectional datagram construction.
pub struct DatagramEndpoint {
    id: EndpointId,
    config: SessionConfig,
    outgoing: AtomicDatagramChannel,
    incoming: AtomicDatagramChannel,
    rng: ChaCha20Rng,
    next_send_epoch: u64,
    next_receive_epoch: u64,
    send_sequence: u64,
    received_sequences: HashSet<u64>,
    received_nonces: HashSet<[u8; AES_256_GCM_NONCE_BYTES]>,
    close_requested: bool,
    peer_fin_authenticated: bool,
    own_fin_ack_authenticated: bool,
    peer_fin_ack_sent: bool,
    ready_epoch: Option<u64>,
    visibly_closed: bool,
    bad: bool,
}

impl DatagramEndpoint {
    pub fn initialize(
        id: EndpointId,
        config: &SessionConfig,
        keys: &DatagramKeyMaterial,
        rng_seed: [u8; 32],
    ) -> Result<Self, DatagramError> {
        config
            .validate()
            .map_err(|error| DatagramError::InvalidConfiguration(error.to_string()))?;
        for epoch in 1..=config.max_epochs {
            let scheduled =
                config
                    .schedule
                    .gamma(id, epoch)
                    .ok_or(DatagramError::MissingSchedule {
                        endpoint: id,
                        epoch,
                    })?;
            validate_output_length(scheduled)?;
        }

        let outgoing_direction = Direction::for_sender(id);
        let incoming_direction = Direction::for_sender(id.peer());
        Ok(Self {
            id,
            config: config.clone(),
            outgoing: AtomicDatagramChannel::new(*keys.for_direction(outgoing_direction)),
            incoming: AtomicDatagramChannel::new(*keys.for_direction(incoming_direction)),
            rng: ChaCha20Rng::from_seed(rng_seed),
            next_send_epoch: 1,
            next_receive_epoch: 1,
            send_sequence: 0,
            received_sequences: HashSet::new(),
            received_nonces: HashSet::new(),
            close_requested: false,
            peer_fin_authenticated: false,
            own_fin_ack_authenticated: false,
            peer_fin_ack_sent: false,
            ready_epoch: None,
            visibly_closed: false,
            bad: false,
        })
    }

    pub fn epoch_send(
        &mut self,
        epoch: u64,
        input: crate::endpoint::ApplicationInput,
    ) -> Result<DatagramSendOutput, DatagramError> {
        if epoch != self.next_send_epoch {
            return Err(DatagramError::InvalidEpochCall {
                operation: "send",
                expected: self.next_send_epoch,
                actual: epoch,
            });
        }
        self.next_send_epoch = self
            .next_send_epoch
            .checked_add(1)
            .ok_or(DatagramError::CounterOverflow("send epoch"))?;
        if self.visibly_closed {
            return Ok(DatagramSendOutput {
                bytes: Vec::new(),
                close: true,
                input_disposition: DatagramInputDisposition::EndpointAlreadyClosed,
                semantic_frame: false,
            });
        }

        let requested_len =
            self.config
                .schedule
                .gamma(self.id, epoch)
                .ok_or(DatagramError::MissingSchedule {
                    endpoint: self.id,
                    epoch,
                })?;
        validate_output_length(requested_len)?;

        let mut accepted_data = None;
        let disposition = match input {
            crate::endpoint::ApplicationInput::NoData => DatagramInputDisposition::NoInput,
            crate::endpoint::ApplicationInput::Data(data) => {
                if self.close_requested {
                    self.bad = true;
                    DatagramInputDisposition::DataRejectedAfterFin
                } else if data.len() > maximum_application_payload(requested_len).unwrap_or(0)
                    || requested_len < MIN_AUTHENTICATED_WRAPPER_BYTES
                {
                    DatagramInputDisposition::DataBackpressured
                } else {
                    accepted_data = Some(data);
                    DatagramInputDisposition::DataAccepted
                }
            }
            crate::endpoint::ApplicationInput::CloseRequest => {
                if self.close_requested {
                    DatagramInputDisposition::DuplicateCloseIgnored
                } else if requested_len < MIN_AUTHENTICATED_WRAPPER_BYTES {
                    DatagramInputDisposition::CloseBackpressured
                } else {
                    self.close_requested = true;
                    DatagramInputDisposition::CloseQueued
                }
            }
        };

        let needs_semantic_frame =
            accepted_data.is_some() || self.close_requested || self.peer_fin_authenticated;
        let can_send_semantic_frame = requested_len >= MIN_AUTHENTICATED_WRAPPER_BYTES;

        let (bytes, semantic_frame) = if needs_semantic_frame && can_send_semantic_frame {
            if self.send_sequence >= self.config.protocol.session_record_limit {
                return Err(DatagramError::SessionLimit {
                    counter: "datagram send sequence",
                    limit: self.config.protocol.session_record_limit,
                });
            }
            let mut flags = 0_u8;
            if accepted_data.is_some() {
                flags |= FLAG_DATA;
            }
            if self.close_requested {
                flags |= FLAG_FIN;
            }
            if self.peer_fin_authenticated {
                flags |= FLAG_ACK;
            }

            let payload_len = accepted_data.as_ref().map_or(0, Vec::len);
            let mut frame = Vec::with_capacity(DATAGRAM_WRAPPER_HEADER_BYTES + payload_len);
            frame.push(flags);
            frame.extend_from_slice(&self.send_sequence.to_be_bytes());
            if let Some(data) = accepted_data {
                frame.extend_from_slice(&data);
            }
            let bytes = self
                .outgoing
                .send_data(&frame, requested_len, &mut self.rng)?;
            self.send_sequence = self
                .send_sequence
                .checked_add(1)
                .ok_or(DatagramError::CounterOverflow("datagram send sequence"))?;
            if flags & FLAG_ACK != 0 {
                self.peer_fin_ack_sent = true;
            }
            (bytes, true)
        } else {
            (
                self.outgoing.send_chaff(requested_len, &mut self.rng)?,
                false,
            )
        };

        debug_assert_eq!(bytes.len(), requested_len);
        self.note_readiness(epoch);
        Ok(DatagramSendOutput {
            bytes,
            close: self.close_output(epoch),
            input_disposition: disposition,
            semantic_frame,
        })
    }

    pub fn epoch_receive(
        &mut self,
        epoch: u64,
        input: &[u8],
    ) -> Result<DatagramReceiveOutput, DatagramError> {
        if epoch != self.next_receive_epoch {
            return Err(DatagramError::InvalidEpochCall {
                operation: "receive",
                expected: self.next_receive_epoch,
                actual: epoch,
            });
        }
        self.next_receive_epoch = self
            .next_receive_epoch
            .checked_add(1)
            .ok_or(DatagramError::CounterOverflow("receive epoch"))?;
        if self.visibly_closed {
            return Ok(DatagramReceiveOutput {
                application_data: None,
                close: true,
                classification: DatagramReceiveClassification::EndpointAlreadyClosed,
            });
        }

        let decoded = self.incoming.receive(input);
        let (message, nonce) = (decoded.message, decoded.nonce);
        let mut output = DatagramReceiveOutput {
            application_data: None,
            close: false,
            classification: DatagramReceiveClassification::Chaff,
        };

        match message {
            AtomicDatagram::Chaff => {}
            AtomicDatagram::Invalid => {
                self.bad = true;
                output.classification = DatagramReceiveClassification::AuthenticationFailure;
            }
            AtomicDatagram::Data(frame) => {
                let nonce = nonce.expect("authenticated data always carries a nonce");
                if self.received_nonces.contains(&nonce) {
                    output.classification = DatagramReceiveClassification::Replay;
                    self.note_readiness(epoch);
                    output.close = self.close_output(epoch);
                    return Ok(output);
                }
                self.ensure_receive_capacity()?;
                self.received_nonces.insert(nonce);

                if frame.len() < DATAGRAM_WRAPPER_HEADER_BYTES {
                    self.bad = true;
                    output.classification = DatagramReceiveClassification::InvalidSemantic;
                } else {
                    let flags = frame[0];
                    let sequence = u64::from_be_bytes(
                        frame[1..DATAGRAM_WRAPPER_HEADER_BYTES]
                            .try_into()
                            .expect("wrapper header length checked"),
                    );
                    if sequence >= self.config.protocol.session_record_limit {
                        return Err(DatagramError::SessionLimit {
                            counter: "datagram receive sequence",
                            limit: self.config.protocol.session_record_limit,
                        });
                    }
                    if !self.received_sequences.insert(sequence) {
                        output.classification = DatagramReceiveClassification::Replay;
                    } else if flags == 0
                        || flags & !ALLOWED_FLAGS != 0
                        || (flags & FLAG_DATA != 0 && flags & FLAG_FIN != 0)
                        || (flags & FLAG_ACK != 0 && !self.close_requested)
                        || (flags & FLAG_DATA != 0 && self.peer_fin_authenticated)
                    {
                        self.bad = true;
                        output.classification = DatagramReceiveClassification::InvalidSemantic;
                    } else {
                        if flags & FLAG_FIN != 0 {
                            self.peer_fin_authenticated = true;
                        }
                        if flags & FLAG_ACK != 0 {
                            self.own_fin_ack_authenticated = true;
                        }
                        if flags & FLAG_DATA != 0 {
                            output.application_data =
                                Some(frame[DATAGRAM_WRAPPER_HEADER_BYTES..].to_vec());
                            output.classification = DatagramReceiveClassification::Data;
                        } else {
                            output.classification = DatagramReceiveClassification::Control;
                        }
                    }
                }
            }
        }

        self.note_readiness(epoch);
        output.close = self.close_output(epoch);
        Ok(output)
    }

    pub fn apply_close_state_update(&mut self, combined_close: bool) {
        self.visibly_closed |= combined_close;
    }

    pub fn snapshot(&self) -> DatagramEndpointSnapshot {
        DatagramEndpointSnapshot {
            endpoint: self.id,
            close_requested: self.close_requested,
            peer_fin_authenticated: self.peer_fin_authenticated,
            own_fin_ack_authenticated: self.own_fin_ack_authenticated,
            peer_fin_ack_sent: self.peer_fin_ack_sent,
            ready_epoch: self.ready_epoch,
            visibly_closed: self.visibly_closed,
            bad: self.bad,
            send_sequence: self.send_sequence,
            received_sequences: self.received_sequences.len(),
            received_nonces: self.received_nonces.len(),
        }
    }

    fn ensure_receive_capacity(&self) -> Result<(), DatagramError> {
        let limit =
            usize::try_from(self.config.protocol.session_record_limit).unwrap_or(usize::MAX);
        if self.received_nonces.len() >= limit || self.received_sequences.len() >= limit {
            return Err(DatagramError::SessionLimit {
                counter: "datagram replay state",
                limit: self.config.protocol.session_record_limit,
            });
        }
        Ok(())
    }

    fn close_ready(&self) -> bool {
        self.close_requested
            && self.peer_fin_authenticated
            && self.own_fin_ack_authenticated
            && self.peer_fin_ack_sent
    }

    /// Record the epoch in which four-way readiness is first attained; the
    /// linger window is measured from this epoch.
    fn note_readiness(&mut self, epoch: u64) {
        if self.ready_epoch.is_none() && self.close_ready() {
            self.ready_epoch = Some(epoch);
        }
    }

    fn close_output(&self, epoch: u64) -> bool {
        if self.visibly_closed {
            return true;
        }
        if !(self.close_ready() && self.config.schedule.close_allowed(epoch)) {
            return false;
        }
        // Linger: remain live (still emitting scheduled FIN/ACK datagrams)
        // through `datagram_linger_close_epochs` permitted close epochs after
        // readiness, and close at the next one. Zero recovers close at the
        // first permitted epoch at or after readiness.
        let ready_epoch = self.ready_epoch.unwrap_or(epoch);
        self.config.schedule.close_epochs_between(ready_epoch, epoch)
            >= self.config.schedule.datagram_linger_close_epochs
    }
}

pub fn maximum_application_payload(requested_len: usize) -> Option<usize> {
    requested_len.checked_sub(MIN_AUTHENTICATED_WRAPPER_BYTES)
}

#[derive(Debug, Error)]
pub enum DatagramError {
    #[error("invalid session configuration: {0}")]
    InvalidConfiguration(String),
    #[error("requested UDP payload {requested} exceeds maximum {maximum}")]
    OutputTooLarge { requested: usize, maximum: usize },
    #[error("requested output {requested} is too small; minimum is {minimum}")]
    RequestedLengthTooSmall { requested: usize, minimum: usize },
    #[error("datagram message has {actual} bytes; maximum is {maximum}")]
    MessageTooLarge { actual: usize, maximum: usize },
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
    #[error("length arithmetic overflow")]
    LengthArithmeticOverflow,
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::ApplicationInput;

    fn endpoints() -> (DatagramEndpoint, DatagramEndpoint) {
        let config = SessionConfig::default();
        let keys = DatagramKeyMaterial::deterministic(7);
        (
            DatagramEndpoint::initialize(EndpointId::A, &config, &keys, [0xA1; 32]).unwrap(),
            DatagramEndpoint::initialize(EndpointId::B, &config, &keys, [0xB2; 32]).unwrap(),
        )
    }

    #[test]
    fn atomic_channel_shapes_every_chaff_length() {
        let channel = AtomicDatagramChannel::new([0x42; 32]);
        let mut rng = ChaCha20Rng::seed_from_u64(9);
        for length in [0, 1, 16, 28, 29, 30, 40, 1200, MAX_UDP_PAYLOAD_BYTES] {
            let ciphertext = channel.send_chaff(length, &mut rng).unwrap();
            assert_eq!(ciphertext.len(), length);
            assert_eq!(channel.receive(&ciphertext).message, AtomicDatagram::Chaff);
        }
    }

    #[test]
    fn atomic_channel_round_trips_and_rejects_modification() {
        let channel = AtomicDatagramChannel::new([0x24; 32]);
        let mut rng = ChaCha20Rng::seed_from_u64(10);
        let mut ciphertext = channel.send_data(b"message", 128, &mut rng).unwrap();
        assert_eq!(
            channel.receive(&ciphertext).message,
            AtomicDatagram::Data(b"message".to_vec())
        );
        ciphertext[64] ^= 1;
        assert_eq!(
            channel.receive(&ciphertext).message,
            AtomicDatagram::Invalid
        );
    }

    #[test]
    fn bidirectional_data_is_exact_and_direction_separated() {
        let (mut a, mut b) = endpoints();
        let a_send = a
            .epoch_send(1, ApplicationInput::Data(b"from a".to_vec()))
            .unwrap();
        let b_send = b
            .epoch_send(1, ApplicationInput::Data(b"from b".to_vec()))
            .unwrap();
        assert_eq!(a_send.bytes.len(), 1200);
        assert_eq!(b_send.bytes.len(), 1000);
        assert_ne!(&a_send.bytes[..32], &b_send.bytes[..32]);

        let at_a = a.epoch_receive(1, &b_send.bytes).unwrap();
        let at_b = b.epoch_receive(1, &a_send.bytes).unwrap();
        assert_eq!(at_a.application_data, Some(b"from b".to_vec()));
        assert_eq!(at_b.application_data, Some(b"from a".to_vec()));
    }

    #[test]
    fn authentication_failure_does_not_poison_later_datagrams() {
        let (mut a, mut b) = endpoints();
        let first = a
            .epoch_send(1, ApplicationInput::Data(b"lost".to_vec()))
            .unwrap();
        let _ = b.epoch_send(1, ApplicationInput::NoData).unwrap();
        let mut modified = first.bytes;
        modified[50] ^= 1;
        assert_eq!(
            b.epoch_receive(1, &modified).unwrap().classification,
            DatagramReceiveClassification::AuthenticationFailure
        );
        let _ = a.epoch_receive(1, &[]).unwrap();

        let second = a
            .epoch_send(2, ApplicationInput::Data(b"delivered".to_vec()))
            .unwrap();
        let _ = b.epoch_send(2, ApplicationInput::NoData).unwrap();
        assert_eq!(
            b.epoch_receive(2, &second.bytes).unwrap().application_data,
            Some(b"delivered".to_vec())
        );
    }

    #[test]
    fn replay_is_silently_rejected() {
        let (mut a, mut b) = endpoints();
        let original = a
            .epoch_send(1, ApplicationInput::Data(b"once".to_vec()))
            .unwrap();
        let _ = b.epoch_send(1, ApplicationInput::NoData).unwrap();
        assert_eq!(
            b.epoch_receive(1, &original.bytes)
                .unwrap()
                .application_data,
            Some(b"once".to_vec())
        );
        let _ = a.epoch_receive(1, &[]).unwrap();

        let _ = a.epoch_send(2, ApplicationInput::NoData).unwrap();
        let _ = b.epoch_send(2, ApplicationInput::NoData).unwrap();
        assert_eq!(
            b.epoch_receive(2, &original.bytes).unwrap().classification,
            DatagramReceiveClassification::Replay
        );
    }

    #[test]
    fn simultaneous_close_requires_hidden_fin_ack_round_trip() {
        let (mut a, mut b) = endpoints();
        for epoch in 1..=4 {
            let input = if epoch == 3 {
                ApplicationInput::CloseRequest
            } else {
                ApplicationInput::NoData
            };
            let a_send = a.epoch_send(epoch, input.clone()).unwrap();
            let b_send = b.epoch_send(epoch, input).unwrap();
            let b_receive = b.epoch_receive(epoch, &a_send.bytes).unwrap();
            let a_receive = a.epoch_receive(epoch, &b_send.bytes).unwrap();
            let close_a = a_send.close || a_receive.close;
            let close_b = b_send.close || b_receive.close;
            a.apply_close_state_update(close_a);
            b.apply_close_state_update(close_b);
        }
        assert!(a.snapshot().visibly_closed);
        assert!(b.snapshot().visibly_closed);
        assert!(a.snapshot().peer_fin_ack_sent);
        assert!(b.snapshot().peer_fin_ack_sent);
    }

    #[test]
    fn lost_first_fin_delays_but_does_not_prevent_close() {
        let (mut a, mut b) = endpoints();
        for epoch in 1..=8 {
            let input = if epoch == 2 {
                ApplicationInput::CloseRequest
            } else {
                ApplicationInput::NoData
            };
            let a_send = a.epoch_send(epoch, input.clone()).unwrap();
            let b_send = b.epoch_send(epoch, input).unwrap();
            let deliver_a = if epoch == 2 { &[][..] } else { &a_send.bytes };
            let deliver_b = if epoch == 2 { &[][..] } else { &b_send.bytes };
            let b_receive = b.epoch_receive(epoch, deliver_a).unwrap();
            let a_receive = a.epoch_receive(epoch, deliver_b).unwrap();
            let close_a = a_send.close || a_receive.close;
            let close_b = b_send.close || b_receive.close;
            a.apply_close_state_update(close_a);
            b.apply_close_state_update(close_b);
        }
        assert!(a.snapshot().visibly_closed);
        assert!(b.snapshot().visibly_closed);
    }

    fn linger_endpoints(linger: u64) -> (DatagramEndpoint, DatagramEndpoint) {
        let mut config = SessionConfig::default();
        config.schedule.datagram_linger_close_epochs = linger;
        let keys = DatagramKeyMaterial::deterministic(7);
        (
            DatagramEndpoint::initialize(EndpointId::A, &config, &keys, [0xA1; 32]).unwrap(),
            DatagramEndpoint::initialize(EndpointId::B, &config, &keys, [0xB2; 32]).unwrap(),
        )
    }

    /// Run a close-at-epoch-2 session, dropping B-to-A datagrams in the
    /// listed epochs, and return each endpoint's first visible close epoch.
    fn close_epochs_under_b_to_a_loss(
        a: &mut DatagramEndpoint,
        b: &mut DatagramEndpoint,
        dropped_b_to_a: &[u64],
        max_epoch: u64,
    ) -> (Option<u64>, Option<u64>) {
        let mut first_a = None;
        let mut first_b = None;
        for epoch in 1..=max_epoch {
            let input = if epoch == 2 {
                ApplicationInput::CloseRequest
            } else {
                ApplicationInput::NoData
            };
            let a_send = a.epoch_send(epoch, input.clone()).unwrap();
            let b_send = b.epoch_send(epoch, input).unwrap();
            let b_to_a: &[u8] = if dropped_b_to_a.contains(&epoch) {
                &[]
            } else {
                &b_send.bytes
            };
            let b_receive = b.epoch_receive(epoch, &a_send.bytes).unwrap();
            let a_receive = a.epoch_receive(epoch, b_to_a).unwrap();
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
        (first_a, first_b)
    }

    #[test]
    fn linger_defers_visible_close_by_one_public_bucket() {
        let (mut a, mut b) = linger_endpoints(1);
        let mut lingering_epochs = 0;
        let mut first_a = None;
        let mut first_b = None;
        for epoch in 1..=8 {
            let input = if epoch == 2 {
                ApplicationInput::CloseRequest
            } else {
                ApplicationInput::NoData
            };
            let a_send = a.epoch_send(epoch, input.clone()).unwrap();
            let b_send = b.epoch_send(epoch, input).unwrap();
            if epoch >= 4 {
                // Readiness is attained in epoch 3; the linger phase keeps
                // both schedules fully populated with FIN/ACK frames.
                assert_eq!(a_send.bytes.len(), 1200);
                assert_eq!(b_send.bytes.len(), 1000);
                assert!(a_send.semantic_frame && b_send.semantic_frame);
                lingering_epochs += 1;
            }
            let b_receive = b.epoch_receive(epoch, &a_send.bytes).unwrap();
            let a_receive = a.epoch_receive(epoch, &b_send.bytes).unwrap();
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
        // Without linger both endpoints would close in the first permitted
        // bucket (epoch 4); one linger bucket defers visible close to epoch 8.
        assert_eq!(first_a, Some(8));
        assert_eq!(first_b, Some(8));
        assert_eq!(lingering_epochs, 5);
        assert_eq!(a.snapshot().ready_epoch, Some(3));
        assert_eq!(b.snapshot().ready_epoch, Some(3));
    }

    #[test]
    fn linger_repairs_one_sided_ack_loss() {
        // Drop every B-to-A datagram in epochs 3..=5, the pattern that under
        // the immediate-close discipline strands A forever: B closes in the
        // first bucket and its ACK evidence becomes unobtainable.
        let dropped = [3, 4, 5];

        let (mut a, mut b) = linger_endpoints(0);
        let (first_a, first_b) = close_epochs_under_b_to_a_loss(&mut a, &mut b, &dropped, 12);
        assert_eq!(first_a, None);
        assert_eq!(first_b, Some(4));

        // With one linger bucket, B stays on schedule through epoch 8, its
        // epoch-6 FIN/ACK datagram survives the drop window, and A completes.
        let (mut a, mut b) = linger_endpoints(1);
        let (first_a, first_b) = close_epochs_under_b_to_a_loss(&mut a, &mut b, &dropped, 12);
        assert_eq!(first_a, Some(12));
        assert_eq!(first_b, Some(8));
        assert!(a.snapshot().visibly_closed);
        assert!(b.snapshot().visibly_closed);
        assert_eq!(a.snapshot().ready_epoch, Some(6));
        assert_eq!(b.snapshot().ready_epoch, Some(3));
    }

    #[test]
    fn datagram_keys_are_reproducible_separated_and_redacted() {
        let first = DatagramKeyMaterial::deterministic(19);
        let second = DatagramKeyMaterial::deterministic(19);
        assert_eq!(first, second);
        assert_ne!(first.a_to_b, first.b_to_a);
        assert!(format!("{first:?}").contains("REDACTED"));
        assert!(!format!("{first:?}").contains(&hex::encode(first.a_to_b)));
    }
}
