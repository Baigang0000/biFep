use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const AES_256_GCM_KEY_BYTES: usize = 32;
pub const AES_256_GCM_NONCE_BYTES: usize = 12;
pub const AES_256_GCM_TAG_BYTES: usize = 16;
pub const LOWER_LENGTH_PLAINTEXT_BYTES: usize = 2;
pub const LOWER_PADDING_LENGTH_BYTES: usize = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointId {
    A,
    B,
}

impl EndpointId {
    pub const fn peer(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    AToB,
    BToA,
}

impl Direction {
    pub const fn sender(self) -> EndpointId {
        match self {
            Self::AToB => EndpointId::A,
            Self::BToA => EndpointId::B,
        }
    }

    pub const fn receiver(self) -> EndpointId {
        self.sender().peer()
    }

    pub const fn for_sender(sender: EndpointId) -> Self {
        match sender {
            EndpointId::A => Self::AToB,
            EndpointId::B => Self::BToA,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolParams {
    /// Fixed-width wrapper ciphertext length field, in bytes.
    pub l_in: usize,
    /// Fixed-width wrapper type tag, in bytes.
    pub l_tag: usize,
    /// Maximum DATA or DUMMY wrapper payload.
    pub l_max: usize,
    /// Maximum wrapper-plaintext bytes placed in one lower record.
    pub b_rec: usize,
    /// Additive lower-record overhead.
    pub c_enc: usize,
    /// Additive wrapper-AEAD overhead.
    pub c_aead: usize,
    pub data_tag: u8,
    pub dummy_tag: u8,
    pub fin_tag: u8,
    /// Maximum records/objects per direction before refusing to reuse a nonce.
    pub session_record_limit: u64,
    /// Concrete implementation-safety cap, not part of the formal construction.
    ///
    /// This bounds retained, incomplete wrapper plaintext between calls. A
    /// call may transiently parse more complete plaintext under the separate
    /// ciphertext-input cap below.
    pub max_wrapper_buffer: usize,
    /// Maximum ciphertext bytes accepted by one receive operation. This is a
    /// resource-safety policy, not a formal construction parameter.
    pub max_receive_ciphertext_per_call: usize,
    /// Concrete backpressure cap for queued lower plaintext at one sender.
    /// This is an adapter/resource policy, not a formal construction bound.
    pub max_sender_plaintext_buffer: usize,
    /// Concrete implementation-safety wait bound for an incomplete wrapper object.
    pub max_incomplete_epochs: u64,
}

impl Default for ProtocolParams {
    fn default() -> Self {
        Self {
            l_in: 4,
            l_tag: 1,
            l_max: 1024,
            b_rec: 4096,
            c_enc: 4 + 2 * AES_256_GCM_TAG_BYTES,
            c_aead: AES_256_GCM_TAG_BYTES,
            data_tag: 0x01,
            dummy_tag: 0x02,
            fin_tag: 0x03,
            session_record_limit: 1_u64 << 32,
            max_wrapper_buffer: 1 << 20,
            max_receive_ciphertext_per_call: 8 << 20,
            max_sender_plaintext_buffer: 8 << 20,
            max_incomplete_epochs: 64,
        }
    }
}

impl ProtocolParams {
    pub fn lower_length_ciphertext_bytes(&self) -> usize {
        LOWER_LENGTH_PLAINTEXT_BYTES + AES_256_GCM_TAG_BYTES
    }

    pub fn lower_max_payload_ciphertext_bytes(&self) -> usize {
        u16::MAX as usize
    }

    pub fn lower_max_plaintext_bytes(&self) -> usize {
        (u16::MAX as usize) - LOWER_PADDING_LENGTH_BYTES - AES_256_GCM_TAG_BYTES
    }

    pub fn max_inner_ciphertext(&self) -> usize {
        self.l_tag
            .saturating_add(self.l_max)
            .saturating_add(self.c_aead)
    }

    pub fn min_inner_ciphertext(&self) -> usize {
        self.l_tag.saturating_add(self.c_aead)
    }

    pub fn min_protected_object(&self) -> usize {
        self.l_in.saturating_add(self.min_inner_ciphertext())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.l_in != 4 {
            return Err(ConfigError::UnsupportedLengthWidth(self.l_in));
        }
        if self.l_tag != 1 {
            return Err(ConfigError::UnsupportedTagWidth(self.l_tag));
        }
        if self.l_max == 0 {
            return Err(ConfigError::ZeroMaximumPayload);
        }
        if self.c_aead != AES_256_GCM_TAG_BYTES {
            return Err(ConfigError::AeadOverhead {
                configured: self.c_aead,
                expected: AES_256_GCM_TAG_BYTES,
            });
        }
        let expected_c_enc =
            2 * AES_256_GCM_TAG_BYTES + LOWER_LENGTH_PLAINTEXT_BYTES + LOWER_PADDING_LENGTH_BYTES;
        if self.c_enc != expected_c_enc {
            return Err(ConfigError::LowerOverhead {
                configured: self.c_enc,
                expected: expected_c_enc,
            });
        }
        let minimum_inner =
            self.l_tag
                .checked_add(self.c_aead)
                .ok_or(ConfigError::LengthArithmeticOverflow(
                    "minimum inner ciphertext",
                ))?;
        let maximum_inner = self
            .l_tag
            .checked_add(self.l_max)
            .and_then(|value| value.checked_add(self.c_aead))
            .ok_or(ConfigError::LengthArithmeticOverflow(
                "maximum inner ciphertext",
            ))?;
        let minimum_protected =
            self.l_in
                .checked_add(minimum_inner)
                .ok_or(ConfigError::LengthArithmeticOverflow(
                    "minimum protected object",
                ))?;
        let maximum_protected =
            self.l_in
                .checked_add(maximum_inner)
                .ok_or(ConfigError::LengthArithmeticOverflow(
                    "maximum protected object",
                ))?;
        if self.b_rec > self.lower_max_plaintext_bytes() {
            return Err(ConfigError::LowerRecordTooLarge {
                configured: self.b_rec,
                maximum: self.lower_max_plaintext_bytes(),
            });
        }
        if minimum_protected > self.b_rec {
            return Err(ConfigError::DummyDoesNotFit {
                minimum: minimum_protected,
                record: self.b_rec,
            });
        }
        if maximum_inner > u32::MAX as usize {
            return Err(ConfigError::InnerLengthUnrepresentable(maximum_inner));
        }
        if self.max_wrapper_buffer < maximum_protected {
            return Err(ConfigError::WrapperBufferTooSmall);
        }
        let maximum_lower_record = self
            .b_rec
            .checked_add(self.c_enc)
            .ok_or(ConfigError::ReceiveCiphertextLimitTooSmall)?;
        if self.max_receive_ciphertext_per_call < maximum_lower_record {
            return Err(ConfigError::ReceiveCiphertextLimitTooSmall);
        }
        if self.max_sender_plaintext_buffer < maximum_protected {
            return Err(ConfigError::SenderBufferTooSmall);
        }
        if self.max_incomplete_epochs == 0 {
            return Err(ConfigError::ZeroIncompleteEpochLimit);
        }
        if self.session_record_limit == 0 || self.session_record_limit > (u64::MAX - 1) / 2 {
            return Err(ConfigError::InvalidSessionRecordLimit(
                self.session_record_limit,
            ));
        }
        let mut tags = [self.data_tag, self.dummy_tag, self.fin_tag];
        tags.sort_unstable();
        if tags[0] == tags[1] || tags[1] == tags[2] {
            return Err(ConfigError::DuplicateTags);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ByteSchedule {
    Constant { bytes: usize },
    Sequence { bytes: Vec<usize>, repeat: bool },
}

impl ByteSchedule {
    pub fn at(&self, epoch: u64) -> Option<usize> {
        match self {
            Self::Constant { bytes } => Some(*bytes),
            Self::Sequence { bytes, repeat } => {
                if bytes.is_empty() {
                    return None;
                }
                let index = epoch.saturating_sub(1) as usize;
                if *repeat {
                    Some(bytes[index % bytes.len()])
                } else {
                    bytes.get(index).copied()
                }
            }
        }
    }

    fn maximum(&self) -> Option<usize> {
        match self {
            Self::Constant { bytes } => Some(*bytes),
            Self::Sequence { bytes, .. } => bytes.iter().copied().max(),
        }
    }

    fn covers_through(&self, maximum_epoch: u64) -> bool {
        match self {
            Self::Constant { .. } => true,
            Self::Sequence {
                bytes,
                repeat: true,
            } => !bytes.is_empty(),
            Self::Sequence {
                bytes,
                repeat: false,
            } => u64::try_from(bytes.len()).is_ok_and(|length| length >= maximum_epoch),
        }
    }

    fn validate(&self, name: &'static str) -> Result<(), ConfigError> {
        match self {
            Self::Constant { bytes } if *bytes == 0 => Err(ConfigError::ZeroSchedule(name)),
            Self::Sequence { bytes, .. } if bytes.is_empty() || bytes.contains(&0) => {
                Err(ConfigError::ZeroSchedule(name))
            }
            _ => Ok(()),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleConfig {
    pub gamma_a: ByteSchedule,
    pub gamma_b: ByteSchedule,
    pub close_epochs: BTreeSet<u64>,
    /// Public linger depth of the datagram construction: a ready datagram
    /// endpoint keeps its schedule (retransmitting FIN/ACK) through this many
    /// permitted close epochs before closing at the next one. The datastream
    /// construction never reads this field; 0 recovers close at the first
    /// permitted epoch at or after readiness.
    #[serde(default)]
    pub datagram_linger_close_epochs: u64,
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self {
            gamma_a: ByteSchedule::Constant { bytes: 1200 },
            gamma_b: ByteSchedule::Constant { bytes: 1000 },
            close_epochs: (4..=4096).step_by(4).collect(),
            datagram_linger_close_epochs: 0,
        }
    }
}

impl ScheduleConfig {
    pub fn gamma(&self, sender: EndpointId, epoch: u64) -> Option<usize> {
        match sender {
            EndpointId::A => self.gamma_a.at(epoch),
            EndpointId::B => self.gamma_b.at(epoch),
        }
    }

    pub fn close_allowed(&self, epoch: u64) -> bool {
        self.close_epochs.contains(&epoch)
    }

    /// Number of permitted close epochs in the half-open range `[from, to)`.
    pub fn close_epochs_between(&self, from: u64, to: u64) -> u64 {
        if from >= to {
            return 0;
        }
        self.close_epochs.range(from..to).count() as u64
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        self.gamma_a.validate("gamma_a")?;
        self.gamma_b.validate("gamma_b")?;
        if self.close_epochs.contains(&0) {
            return Err(ConfigError::ZeroCloseEpoch);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionConfig {
    pub protocol: ProtocolParams,
    pub schedule: ScheduleConfig,
    pub deterministic_seed: u64,
    pub max_epochs: u64,
    pub tcp_receive_timeout_ms: u64,
    pub timed_epoch_duration_ms: u64,
    pub timed_clock_skew_tolerance_ms: u64,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            protocol: ProtocolParams::default(),
            schedule: ScheduleConfig::default(),
            deterministic_seed: 0x4244_4645_5000_0001,
            max_epochs: 4096,
            tcp_receive_timeout_ms: 1000,
            timed_epoch_duration_ms: 20,
            timed_clock_skew_tolerance_ms: 2,
        }
    }
}

impl SessionConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.protocol.validate()?;
        self.schedule.validate()?;
        for (name, schedule) in [
            ("gamma_a", &self.schedule.gamma_a),
            ("gamma_b", &self.schedule.gamma_b),
        ] {
            if let Some(configured) = schedule.maximum()
                && configured > self.protocol.max_receive_ciphertext_per_call
            {
                return Err(ConfigError::ScheduleExceedsReceiveInputLimit {
                    name,
                    configured,
                    maximum: self.protocol.max_receive_ciphertext_per_call,
                });
            }
        }
        if self.max_epochs == 0 {
            return Err(ConfigError::ZeroMaximumEpochs);
        }
        for (name, schedule) in [
            ("gamma_a", &self.schedule.gamma_a),
            ("gamma_b", &self.schedule.gamma_b),
        ] {
            if !schedule.covers_through(self.max_epochs) {
                return Err(ConfigError::ScheduleTooShort {
                    name,
                    maximum_epoch: self.max_epochs,
                });
            }
        }
        if self.tcp_receive_timeout_ms == 0 || self.timed_epoch_duration_ms == 0 {
            return Err(ConfigError::ZeroTimeout);
        }
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("only a 4-byte big-endian inner length is implemented, got {0}")]
    UnsupportedLengthWidth(usize),
    #[error("only a 1-byte wrapper tag is implemented, got {0}")]
    UnsupportedTagWidth(usize),
    #[error("L_max must be positive")]
    ZeroMaximumPayload,
    #[error("wrapper AEAD overhead {configured} does not match {expected}")]
    AeadOverhead { configured: usize, expected: usize },
    #[error("lower overhead {configured} does not match {expected}")]
    LowerOverhead { configured: usize, expected: usize },
    #[error("B_rec {configured} exceeds the lower maximum {maximum}")]
    LowerRecordTooLarge { configured: usize, maximum: usize },
    #[error("minimum protected DUMMY size {minimum} exceeds B_rec {record}")]
    DummyDoesNotFit { minimum: usize, record: usize },
    #[error("inner ciphertext length {0} is not representable")]
    InnerLengthUnrepresentable(usize),
    #[error("length arithmetic overflow while deriving {0}")]
    LengthArithmeticOverflow(&'static str),
    #[error("wrapper safety buffer is smaller than one maximum protected object")]
    WrapperBufferTooSmall,
    #[error("receive ciphertext cap must fit at least one maximum configured lower record")]
    ReceiveCiphertextLimitTooSmall,
    #[error("sender plaintext-buffer cap is smaller than one maximum protected object")]
    SenderBufferTooSmall,
    #[error("maximum incomplete-object epochs must be positive")]
    ZeroIncompleteEpochLimit,
    #[error("invalid session record limit {0}")]
    InvalidSessionRecordLimit(u64),
    #[error("DATA, DUMMY, and FIN tags must be distinct")]
    DuplicateTags,
    #[error("{0} must contain strictly positive live lengths")]
    ZeroSchedule(&'static str),
    #[error(
        "{name} contains {configured} bytes, above the per-call receive ciphertext cap {maximum}"
    )]
    ScheduleExceedsReceiveInputLimit {
        name: &'static str,
        configured: usize,
        maximum: usize,
    },
    #[error("{name} does not define a positive length through maximum epoch {maximum_epoch}")]
    ScheduleTooShort {
        name: &'static str,
        maximum_epoch: u64,
    },
    #[error("close epoch 0 is invalid")]
    ZeroCloseEpoch,
    #[error("maximum epochs must be positive")]
    ZeroMaximumEpochs,
    #[error("timeouts and epoch duration must be positive")]
    ZeroTimeout,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_parameters_satisfy_all_constraints() {
        let params = ProtocolParams::default();
        params.validate().unwrap();
        assert_eq!(params.c_enc, 36);
        assert_eq!(params.min_protected_object(), 21);
        assert_eq!(params.max_inner_ciphertext(), 1041);
        assert!(params.b_rec <= params.lower_max_plaintext_bytes());
    }

    #[test]
    fn schedule_is_strictly_positive() {
        let config = ScheduleConfig {
            gamma_a: ByteSchedule::Constant { bytes: 0 },
            ..ScheduleConfig::default()
        };
        assert!(matches!(
            config.validate(),
            Err(ConfigError::ZeroSchedule("gamma_a"))
        ));
    }

    #[test]
    fn invalid_length_arithmetic_is_rejected_without_panicking() {
        let params = ProtocolParams {
            l_max: usize::MAX,
            ..ProtocolParams::default()
        };
        assert!(matches!(
            params.validate(),
            Err(ConfigError::LengthArithmeticOverflow(
                "maximum inner ciphertext"
            ))
        ));
    }

    #[test]
    fn honest_epoch_schedule_must_fit_the_receive_call_cap() {
        let mut config = SessionConfig::default();
        config.schedule.gamma_a = ByteSchedule::Constant {
            bytes: config.protocol.max_receive_ciphertext_per_call + 1,
        };
        assert!(matches!(
            config.validate(),
            Err(ConfigError::ScheduleExceedsReceiveInputLimit {
                name: "gamma_a",
                ..
            })
        ));
    }

    #[test]
    fn finite_schedule_must_cover_the_configured_run_bound() {
        let mut config = SessionConfig {
            max_epochs: 3,
            ..SessionConfig::default()
        };
        config.schedule.gamma_b = ByteSchedule::Sequence {
            bytes: vec![1000, 1000],
            repeat: false,
        };
        assert!(matches!(
            config.validate(),
            Err(ConfigError::ScheduleTooShort {
                name: "gamma_b",
                maximum_epoch: 3
            })
        ));
    }
}
