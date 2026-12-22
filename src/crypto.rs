//! Concrete cryptographic instantiation shared by the wrapper and lower FEP.
//!
//! The wire format never carries a nonce.  Every encryption key has its own
//! monotonically increasing sequence space and the nonce is the public,
//! injective encoding
//!
//! ```text
//!     nonce = BE32(domain) || BE64(sequence).
//! ```
//!
//! The selected protocol domain is zero.  Layer and direction separation is
//! provided by four independently generated keys; accepting an explicit domain
//! in the low-level helpers also makes the nonce encoding testable and avoids
//! baking an accidental native-endian representation into the implementation.

use std::fmt;

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, array::Array},
};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use thiserror::Error;

use crate::config::{AES_256_GCM_KEY_BYTES, AES_256_GCM_NONCE_BYTES, Direction};

/// The nonce domain used by the concrete BD-FEP instantiation.
///
/// Direction and layer separation use independent keys, so the same numeric
/// sequence can safely appear in each of the four key domains.
pub const PROTOCOL_NONCE_DOMAIN: u32 = 0;

pub type KeyBytes = [u8; AES_256_GCM_KEY_BYTES];

/// The two independently sampled keys used in one traffic direction.
#[derive(Clone, PartialEq, Eq)]
pub struct DirectionalKeys {
    pub lower: KeyBytes,
    pub wrapper: KeyBytes,
}

/// All out-of-band session key material.
///
/// This type deliberately does not serialize and its `Debug` implementation
/// redacts key bytes.  Production deployments must provision the two endpoint
/// views over an authenticated, confidential channel outside measured BD-FEP
/// traffic.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyMaterial {
    pub a_to_b: DirectionalKeys,
    pub b_to_a: DirectionalKeys,
}

impl fmt::Debug for DirectionalKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DirectionalKeys")
            .field("lower", &"[REDACTED]")
            .field("wrapper", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for KeyMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyMaterial")
            .field("a_to_b", &self.a_to_b)
            .field("b_to_a", &self.b_to_a)
            .finish()
    }
}

impl KeyMaterial {
    /// Generate production key material with the process CSPRNG, which is
    /// initially seeded and periodically reseeded from the operating system.
    pub fn random() -> Self {
        Self::generate_with(&mut rand::rng())
    }

    /// Generate reproducible harness-only key material.
    ///
    /// A numeric seed is convenient for repeatable conformance traces, but it
    /// does not contain enough entropy for a real session and must never be
    /// treated as production key provisioning.
    pub fn deterministic(seed: u64) -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        Self::generate_with(&mut rng)
    }

    pub const fn for_direction(&self, direction: Direction) -> &DirectionalKeys {
        match direction {
            Direction::AToB => &self.a_to_b,
            Direction::BToA => &self.b_to_a,
        }
    }

    fn generate_with<R: rand::Rng + ?Sized>(rng: &mut R) -> Self {
        fn key<R: rand::Rng + ?Sized>(rng: &mut R) -> KeyBytes {
            let mut key = [0_u8; AES_256_GCM_KEY_BYTES];
            rng.fill(&mut key[..]);
            key
        }

        Self {
            a_to_b: DirectionalKeys {
                lower: key(rng),
                wrapper: key(rng),
            },
            b_to_a: DirectionalKeys {
                lower: key(rng),
                wrapper: key(rng),
            },
        }
    }
}

/// Encode the implicit 96-bit AES-GCM nonce.
pub fn nonce_bytes(domain: u32, sequence: u64) -> [u8; AES_256_GCM_NONCE_BYTES] {
    let mut nonce = [0_u8; AES_256_GCM_NONCE_BYTES];
    nonce[..4].copy_from_slice(&domain.to_be_bytes());
    nonce[4..].copy_from_slice(&sequence.to_be_bytes());
    nonce
}

/// Encrypt with AES-256-GCM, empty associated data, and the protocol nonce
/// domain.
pub fn aead_encrypt(
    key: &KeyBytes,
    sequence: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    aead_encrypt_in_domain(key, PROTOCOL_NONCE_DOMAIN, sequence, plaintext)
}

/// Decrypt with AES-256-GCM, empty associated data, and the protocol nonce
/// domain.
pub fn aead_decrypt(
    key: &KeyBytes,
    sequence: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    aead_decrypt_in_domain(key, PROTOCOL_NONCE_DOMAIN, sequence, ciphertext)
}

pub fn aead_encrypt_in_domain(
    key: &KeyBytes,
    domain: u32,
    sequence: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new(&Array(*key));
    let nonce = Array(nonce_bytes(domain, sequence));
    cipher
        .encrypt(&nonce, plaintext)
        .map_err(|_| CryptoError::Encryption)
}

pub fn aead_decrypt_in_domain(
    key: &KeyBytes,
    domain: u32,
    sequence: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new(&Array(*key));
    let nonce = Array(nonce_bytes(domain, sequence));
    cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

/// Encrypt with an explicit 96-bit nonce.
///
/// Datagram FEP ciphertexts carry this nonce on the wire because datagrams
/// may be lost or delivered out of order.  Callers must ensure that a nonce
/// is fresh for the selected key.
pub fn aead_encrypt_with_nonce(
    key: &KeyBytes,
    nonce: &[u8; AES_256_GCM_NONCE_BYTES],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new(&Array(*key));
    cipher
        .encrypt(&Array(*nonce), plaintext)
        .map_err(|_| CryptoError::Encryption)
}

/// Decrypt a ciphertext under an explicit 96-bit nonce.
pub fn aead_decrypt_with_nonce(
    key: &KeyBytes,
    nonce: &[u8; AES_256_GCM_NONCE_BYTES],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new(&Array(*key));
    cipher
        .decrypt(&Array(*nonce), ciphertext)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum CryptoError {
    #[error("AES-256-GCM encryption failed")]
    Encryption,
    #[error("AES-256-GCM authentication failed")]
    AuthenticationFailed,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_is_fixed_width_and_big_endian() {
        assert_eq!(
            nonce_bytes(0x0102_0304, 0x0506_0708_090a_0b0c),
            [
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
            ]
        );
    }

    #[test]
    fn deterministic_keys_are_reproducible_and_separated() {
        let first = KeyMaterial::deterministic(7);
        let second = KeyMaterial::deterministic(7);
        assert_eq!(first, second);
        assert_ne!(first.a_to_b.lower, first.a_to_b.wrapper);
        assert_ne!(first.a_to_b.lower, first.b_to_a.lower);
        assert!(format!("{first:?}").contains("REDACTED"));
        assert!(!format!("{first:?}").contains(&hex::encode(first.a_to_b.lower)));
    }

    #[test]
    fn aead_round_trip_and_authentication_failure() {
        let key = [0x42; AES_256_GCM_KEY_BYTES];
        let ciphertext = aead_encrypt(&key, 9, b"wrapper bytes").unwrap();
        assert_eq!(
            aead_decrypt(&key, 9, &ciphertext).unwrap(),
            b"wrapper bytes"
        );
        assert_eq!(
            aead_decrypt(&key, 10, &ciphertext),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn aes_256_gcm_matches_empty_plaintext_known_answer() {
        // NIST AES-GCM validation vector: 256-bit zero key, 96-bit zero IV,
        // empty AAD and empty plaintext. Our domain/sequence (0, 0) encodes
        // exactly that IV; the ciphertext consists only of the 16-byte tag.
        let ciphertext = aead_encrypt(&[0_u8; 32], 0, &[]).unwrap();
        assert_eq!(hex::encode(ciphertext), "530f8afbc74536b9a963b4f1c4cb738b");
    }

    #[test]
    fn explicit_nonce_helpers_round_trip() {
        let key = [0x17; AES_256_GCM_KEY_BYTES];
        let nonce = [0x29; AES_256_GCM_NONCE_BYTES];
        let ciphertext = aead_encrypt_with_nonce(&key, &nonce, b"atomic datagram").unwrap();
        assert_eq!(
            aead_decrypt_with_nonce(&key, &nonce, &ciphertext).unwrap(),
            b"atomic datagram"
        );

        let mut wrong_nonce = nonce;
        wrong_nonce[0] ^= 1;
        assert_eq!(
            aead_decrypt_with_nonce(&key, &wrong_nonce, &ciphertext),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}
