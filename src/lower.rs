//! Length-hiding lower datastream-FEP record layer.
//!
//! This is the zero-lower-padding specialization of Figure 2 in Fenske et al.,
//! *Schlep? Use a FEP*.  For abstract lower record number `r` it emits
//!
//! ```text
//! H_r = AEAD(k, 2r,   BE16(|C_r|))
//! C_r = AEAD(k, 2r+1, BE16(0) || u)
//! record = H_r || C_r
//! ```
//!
//! Nonces are implicit and therefore do not add wire bytes.  Wrapper-level
//! DATA/DUMMY objects provide the padding needed by BD-FEP; permitting the full
//! lower FEP's additional padding here would invalidate the construction's
//! fixed `c_enc` accounting.
//!
//! The paper's Figure 2 removal line uses an inclusive-index expression that
//! appears one byte too large.  This implementation follows the surrounding
//! prose, length equation, and correctness argument: it consumes exactly
//! `|H_r| + |C_r|` bytes.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    config::{
        AES_256_GCM_TAG_BYTES, ConfigError, LOWER_LENGTH_PLAINTEXT_BYTES,
        LOWER_PADDING_LENGTH_BYTES, ProtocolParams,
    },
    crypto::{CryptoError, KeyBytes, aead_decrypt, aead_encrypt},
};

/// Return the two AES-GCM sequence numbers used by lower record `r`.
pub fn record_nonce_sequences(
    record_number: u64,
    params: &ProtocolParams,
) -> Result<(u64, u64), LowerError> {
    if record_number >= params.session_record_limit {
        return Err(LowerError::RecordSequenceExhausted {
            record_number,
            limit: params.session_record_limit,
        });
    }
    let length_sequence =
        record_number
            .checked_mul(2)
            .ok_or(LowerError::RecordSequenceExhausted {
                record_number,
                limit: params.session_record_limit,
            })?;
    let payload_sequence =
        length_sequence
            .checked_add(1)
            .ok_or(LowerError::RecordSequenceExhausted {
                record_number,
                limit: params.session_record_limit,
            })?;
    Ok((length_sequence, payload_sequence))
}

/// Exact wire length of a selected lower record.
pub fn encrypted_record_len(
    plaintext_len: usize,
    params: &ProtocolParams,
) -> Result<usize, LowerError> {
    validate_plaintext_length(plaintext_len, params)?;
    plaintext_len
        .checked_add(params.c_enc)
        .ok_or(LowerError::LengthOverflow)
}

/// Encrypt exactly one lower record.
pub fn encrypt_record(
    key: &KeyBytes,
    record_number: u64,
    plaintext: &[u8],
    params: &ProtocolParams,
) -> Result<Vec<u8>, LowerError> {
    params.validate()?;
    validate_plaintext_length(plaintext.len(), params)?;
    let (length_sequence, payload_sequence) = record_nonce_sequences(record_number, params)?;

    let mut payload_plaintext = Vec::with_capacity(LOWER_PADDING_LENGTH_BYTES + plaintext.len());
    payload_plaintext.extend_from_slice(&0_u16.to_be_bytes());
    payload_plaintext.extend_from_slice(plaintext);
    let payload_ciphertext = aead_encrypt(key, payload_sequence, &payload_plaintext)?;
    let payload_ciphertext_len =
        u16::try_from(payload_ciphertext.len()).map_err(|_| LowerError::LengthOverflow)?;

    let encrypted_length =
        aead_encrypt(key, length_sequence, &payload_ciphertext_len.to_be_bytes())?;
    let expected_header_len = params.lower_length_ciphertext_bytes();
    if encrypted_length.len() != expected_header_len {
        return Err(LowerError::UnexpectedAeadLength {
            actual: encrypted_length.len(),
            expected: expected_header_len,
        });
    }

    let expected_len = encrypted_record_len(plaintext.len(), params)?;
    let mut record = Vec::with_capacity(expected_len);
    record.extend_from_slice(&encrypted_length);
    record.extend_from_slice(&payload_ciphertext);
    if record.len() != expected_len {
        return Err(LowerError::UnexpectedAeadLength {
            actual: record.len(),
            expected: expected_len,
        });
    }
    Ok(record)
}

fn validate_plaintext_length(
    plaintext_len: usize,
    params: &ProtocolParams,
) -> Result<(), LowerError> {
    let maximum = params.b_rec.min(params.lower_max_plaintext_bytes());
    if plaintext_len > maximum {
        return Err(LowerError::PlaintextTooLong {
            actual: plaintext_len,
            maximum,
        });
    }
    Ok(())
}

/// Persistent reason why a lower receive direction stopped delivering.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LowerFailure {
    LengthAuthentication,
    CiphertextLengthOutOfRange {
        encoded: usize,
        minimum: usize,
        maximum: usize,
    },
    PayloadAuthentication,
    PayloadEncoding,
    NonZeroPadding {
        encoded: usize,
    },
    PlaintextRecordTooLarge {
        actual: usize,
        maximum: usize,
    },
    SequenceExhausted,
}

/// Output of one incremental receive call.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LowerReceiveResult {
    /// Concatenation of all complete, valid records decoded in this call.
    ///
    /// This is deliberately empty if a later record in the *same call* fails
    /// authentication or parsing: earlier plaintext was consumed but is lost,
    /// matching the lower construction's fail-path return semantics.
    pub plaintext: Vec<u8>,
    /// Number of valid records consumed.  It can be nonzero when `plaintext` is
    /// empty because a later record in the same call failed.
    pub records_decoded: usize,
    pub failed: bool,
    /// Set only on the call which first transitions to sticky failure.
    pub new_failure: Option<LowerFailure>,
}

/// Incremental receiver for one lower-FEP traffic direction.
pub struct LowerReceiver {
    key: KeyBytes,
    params: ProtocolParams,
    next_record: u64,
    ciphertext_buffer: Vec<u8>,
    /// Once a header authenticates, consume it and remember the payload length
    /// while arbitrary fragments of the payload arrive.
    pending_payload_len: Option<usize>,
    failure: Option<LowerFailure>,
}

impl LowerReceiver {
    pub fn new(key: KeyBytes, params: ProtocolParams) -> Result<Self, LowerError> {
        params.validate()?;
        Ok(Self {
            key,
            params,
            next_record: 0,
            ciphertext_buffer: Vec::new(),
            pending_payload_len: None,
            failure: None,
        })
    }

    /// Consume an arbitrary fragment (or coalescing) of the ciphertext stream.
    ///
    /// There is no scan, skip, or reset operation.  The first authenticated
    /// framing/parsing failure is permanent for this receive direction, and
    /// all bytes supplied after that point are ignored.
    pub fn receive(&mut self, input: &[u8]) -> LowerReceiveResult {
        if self.failed() {
            return LowerReceiveResult {
                plaintext: Vec::new(),
                records_decoded: 0,
                failed: true,
                new_failure: None,
            };
        }

        self.ciphertext_buffer.extend_from_slice(input);
        let mut plaintext = Vec::new();
        let mut records_decoded = 0;

        loop {
            if self.next_record >= self.params.session_record_limit {
                if !self.ciphertext_buffer.is_empty() || self.pending_payload_len.is_some() {
                    return self.fail(LowerFailure::SequenceExhausted, records_decoded);
                }
                break;
            }
            let Ok((length_sequence, payload_sequence)) =
                record_nonce_sequences(self.next_record, &self.params)
            else {
                return self.fail(LowerFailure::SequenceExhausted, records_decoded);
            };

            let payload_len = match self.pending_payload_len {
                Some(length) => length,
                None => {
                    let header_len = self.params.lower_length_ciphertext_bytes();
                    if self.ciphertext_buffer.len() < header_len {
                        break;
                    }
                    let encrypted_header = &self.ciphertext_buffer[..header_len];
                    let length_plaintext =
                        match aead_decrypt(&self.key, length_sequence, encrypted_header) {
                            Ok(value) => value,
                            Err(_) => {
                                return self
                                    .fail(LowerFailure::LengthAuthentication, records_decoded);
                            }
                        };
                    if length_plaintext.len() != LOWER_LENGTH_PLAINTEXT_BYTES {
                        return self.fail(LowerFailure::PayloadEncoding, records_decoded);
                    }
                    let length =
                        u16::from_be_bytes([length_plaintext[0], length_plaintext[1]]) as usize;
                    let minimum = LOWER_PADDING_LENGTH_BYTES + AES_256_GCM_TAG_BYTES;
                    let maximum =
                        self.params.b_rec + LOWER_PADDING_LENGTH_BYTES + AES_256_GCM_TAG_BYTES;
                    if !(minimum..=maximum).contains(&length) {
                        return self.fail(
                            LowerFailure::CiphertextLengthOutOfRange {
                                encoded: length,
                                minimum,
                                maximum,
                            },
                            records_decoded,
                        );
                    }

                    // Consume exactly H_r. C_r is consumed only once complete.
                    self.ciphertext_buffer.drain(..header_len);
                    self.pending_payload_len = Some(length);
                    length
                }
            };

            if self.ciphertext_buffer.len() < payload_len {
                break;
            }
            let encrypted_payload: Vec<u8> = self.ciphertext_buffer.drain(..payload_len).collect();
            let payload_plaintext =
                match aead_decrypt(&self.key, payload_sequence, &encrypted_payload) {
                    Ok(value) => value,
                    Err(_) => {
                        return self.fail(LowerFailure::PayloadAuthentication, records_decoded);
                    }
                };
            if payload_plaintext.len() < LOWER_PADDING_LENGTH_BYTES {
                return self.fail(LowerFailure::PayloadEncoding, records_decoded);
            }
            let padding_len =
                u16::from_be_bytes([payload_plaintext[0], payload_plaintext[1]]) as usize;
            if padding_len != 0 {
                return self.fail(
                    LowerFailure::NonZeroPadding {
                        encoded: padding_len,
                    },
                    records_decoded,
                );
            }
            let record_plaintext = &payload_plaintext[LOWER_PADDING_LENGTH_BYTES..];
            if record_plaintext.len() > self.params.b_rec {
                return self.fail(
                    LowerFailure::PlaintextRecordTooLarge {
                        actual: record_plaintext.len(),
                        maximum: self.params.b_rec,
                    },
                    records_decoded,
                );
            }

            plaintext.extend_from_slice(record_plaintext);
            records_decoded += 1;
            self.next_record += 1;
            self.pending_payload_len = None;
        }

        LowerReceiveResult {
            plaintext,
            records_decoded,
            failed: false,
            new_failure: None,
        }
    }

    pub const fn failed(&self) -> bool {
        self.failure.is_some()
    }

    pub const fn failure(&self) -> Option<LowerFailure> {
        self.failure
    }

    pub const fn next_record(&self) -> u64 {
        self.next_record
    }

    pub fn buffered_ciphertext_len(&self) -> usize {
        self.ciphertext_buffer.len()
    }

    pub const fn pending_payload_len(&self) -> Option<usize> {
        self.pending_payload_len
    }

    fn fail(&mut self, failure: LowerFailure, records_decoded: usize) -> LowerReceiveResult {
        debug_assert!(self.failure.is_none());
        self.failure = Some(failure);
        self.ciphertext_buffer.clear();
        self.pending_payload_len = None;
        LowerReceiveResult {
            plaintext: Vec::new(),
            records_decoded,
            failed: true,
            new_failure: Some(failure),
        }
    }
}

#[derive(Debug, Error)]
pub enum LowerError {
    #[error(transparent)]
    InvalidParameters(#[from] ConfigError),
    #[error("lower plaintext length {actual} exceeds selected B_rec maximum {maximum}")]
    PlaintextTooLong { actual: usize, maximum: usize },
    #[error("lower record number {record_number} reached session limit {limit}")]
    RecordSequenceExhausted { record_number: u64, limit: u64 },
    #[error("lower record length arithmetic overflow")]
    LengthOverflow,
    #[error("AEAD produced {actual} bytes where {expected} were required")]
    UnexpectedAeadLength { actual: usize, expected: usize },
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> ProtocolParams {
        ProtocolParams::default()
    }

    #[test]
    fn record_length_is_exact_and_nonces_are_paired() {
        let params = params();
        let key = [0x11; 32];
        let record = encrypt_record(&key, 7, b"abc", &params).unwrap();
        assert_eq!(record.len(), 3 + params.c_enc);
        assert_eq!(record_nonce_sequences(7, &params).unwrap(), (14, 15));
    }

    #[test]
    fn round_trip_survives_every_fragment_boundary() {
        let params = params();
        let key = [0x22; 32];
        let record = encrypt_record(&key, 0, b"fragment me", &params).unwrap();

        for split in 0..=record.len() {
            let mut receiver = LowerReceiver::new(key, params.clone()).unwrap();
            let first = receiver.receive(&record[..split]);
            let second = receiver.receive(&record[split..]);
            let mut recovered = first.plaintext;
            recovered.extend_from_slice(&second.plaintext);
            assert_eq!(recovered, b"fragment me", "split {split}");
            assert!(!receiver.failed(), "split {split}");
            assert_eq!(receiver.next_record(), 1, "split {split}");
        }
    }

    #[test]
    fn coalesced_records_are_removed_exactly() {
        let params = params();
        let key = [0x33; 32];
        let mut stream = encrypt_record(&key, 0, b"one", &params).unwrap();
        stream.extend_from_slice(&encrypt_record(&key, 1, b"two", &params).unwrap());
        stream.extend_from_slice(&encrypt_record(&key, 2, b"", &params).unwrap());

        let mut receiver = LowerReceiver::new(key, params).unwrap();
        let result = receiver.receive(&stream);
        assert_eq!(result.plaintext, b"onetwo");
        assert_eq!(result.records_decoded, 3);
        assert_eq!(receiver.buffered_ciphertext_len(), 0);
        assert_eq!(receiver.next_record(), 3);
    }

    #[test]
    fn valid_plaintext_is_lost_when_later_record_fails_in_same_call() {
        let params = params();
        let key = [0x44; 32];
        let mut stream = encrypt_record(&key, 0, b"must not escape", &params).unwrap();
        let mut invalid = encrypt_record(&key, 1, b"invalid", &params).unwrap();
        let last = invalid.len() - 1;
        invalid[last] ^= 0x80;
        stream.extend_from_slice(&invalid);

        let mut receiver = LowerReceiver::new(key, params.clone()).unwrap();
        let result = receiver.receive(&stream);
        assert_eq!(result.plaintext, b"");
        assert_eq!(result.records_decoded, 1);
        assert_eq!(
            result.new_failure,
            Some(LowerFailure::PayloadAuthentication)
        );
        assert_eq!(receiver.next_record(), 1);

        let later = encrypt_record(&key, 1, b"later", &params).unwrap();
        let ignored = receiver.receive(&later);
        assert_eq!(ignored.plaintext, b"");
        assert!(ignored.failed);
        assert_eq!(ignored.new_failure, None);
        assert_eq!(receiver.next_record(), 1);
    }

    #[test]
    fn invalid_encrypted_header_is_sticky() {
        let params = params();
        let key = [0x55; 32];
        let mut record = encrypt_record(&key, 0, b"value", &params).unwrap();
        record[0] ^= 1;
        let mut receiver = LowerReceiver::new(key, params).unwrap();
        let result = receiver.receive(&record);
        assert_eq!(result.new_failure, Some(LowerFailure::LengthAuthentication));
        assert!(receiver.failed());
        assert_eq!(receiver.buffered_ciphertext_len(), 0);
    }

    #[test]
    fn authenticated_out_of_range_length_fails_without_waiting() {
        let params = params();
        let key = [0x66; 32];
        let header = aead_encrypt(&key, 0, &17_u16.to_be_bytes()).unwrap();
        let mut receiver = LowerReceiver::new(key, params).unwrap();
        let result = receiver.receive(&header);
        assert!(matches!(
            result.new_failure,
            Some(LowerFailure::CiphertextLengthOutOfRange { encoded: 17, .. })
        ));
    }

    #[test]
    fn selected_specialization_rejects_nonzero_lower_padding() {
        let params = params();
        let key = [0x77; 32];
        let payload = aead_encrypt(&key, 1, &[0, 1, 0, b'x']).unwrap();
        let header = aead_encrypt(&key, 0, &(payload.len() as u16).to_be_bytes()).unwrap();
        let mut stream = header;
        stream.extend_from_slice(&payload);
        let mut receiver = LowerReceiver::new(key, params).unwrap();
        let result = receiver.receive(&stream);
        assert_eq!(
            result.new_failure,
            Some(LowerFailure::NonZeroPadding { encoded: 1 })
        );
    }

    #[test]
    fn session_record_limit_prevents_nonce_reuse() {
        let mut params = params();
        params.session_record_limit = 1;
        let key = [0x88; 32];
        assert!(encrypt_record(&key, 0, b"ok", &params).is_ok());
        assert!(matches!(
            encrypt_record(&key, 1, b"no", &params),
            Err(LowerError::RecordSequenceExhausted { .. })
        ));

        let mut stream = encrypt_record(&key, 0, b"ok", &params).unwrap();
        // Any byte after the sole allowed complete record attempts record 1.
        stream.push(0);
        let mut receiver = LowerReceiver::new(key, params).unwrap();
        let result = receiver.receive(&stream);
        assert_eq!(result.new_failure, Some(LowerFailure::SequenceExhausted));
        assert_eq!(result.records_decoded, 1);
        assert_eq!(result.plaintext, b"");
    }

    #[test]
    fn oversized_plaintext_is_rejected() {
        let mut params = params();
        params.b_rec = params.min_protected_object();
        let too_large = vec![0; params.b_rec + 1];
        assert!(matches!(
            encrypt_record(&[0x99; 32], 0, &too_large, &params),
            Err(LowerError::PlaintextTooLong { .. })
        ));
    }
}
