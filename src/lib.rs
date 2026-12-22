//! Runnable reference implementation and evaluation harness for the BD-FEP
//! construction in `BD_FEP_paper/Construction.tex`.
//!
//! The protocol implementation deliberately keeps the formal state-machine
//! surface separate from the deterministic, TCP, and timed harnesses.

pub mod config;
pub mod coordinator;
pub mod crypto;
pub mod datagram;
pub mod datagram_evaluation;
pub mod endpoint;
pub mod evaluation;
pub mod lower;
pub mod mitm;
pub mod sweeps;
pub mod tcp;
pub mod timed;
pub mod trace;

pub use config::{Direction, EndpointId, ProtocolParams, ScheduleConfig, SessionConfig};
pub use coordinator::{EpochCoordinator, EpochInput};
pub use crypto::KeyMaterial;
pub use datagram::{DatagramEndpoint, DatagramKeyMaterial};
pub use endpoint::{ApplicationInput, Endpoint};
