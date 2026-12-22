//! Deterministic, byte-stream-level man-in-the-middle transformations.
//!
//! The conformance harness operates on the bytes returned by the BD-FEP API,
//! not on TCP packets.  All offsets in [`Mutation`] are therefore offsets in
//! the current datastream value at the point where that operation is applied.
//! Operations are applied in declaration order.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::config::Direction;

/// A complete, independently configurable plan for both wire directions.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BidirectionalMitmConfig {
    /// Seed used only by explicitly random operations.
    pub seed: u64,
    pub a_to_b: DirectionMitmConfig,
    pub b_to_a: DirectionMitmConfig,
}

impl BidirectionalMitmConfig {
    pub fn validate(&self) -> Result<(), MitmError> {
        self.a_to_b.validate(Direction::AToB)?;
        self.b_to_a.validate(Direction::BToA)?;
        Ok(())
    }

    pub fn direction(&self, direction: Direction) -> &DirectionMitmConfig {
        match direction {
            Direction::AToB => &self.a_to_b,
            Direction::BToA => &self.b_to_a,
        }
    }
}

/// Default and epoch-specific plans for one direction.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectionMitmConfig {
    pub default: EpochMitmPlan,
    #[serde(default)]
    pub epochs: BTreeMap<u64, EpochMitmPlan>,
}

impl DirectionMitmConfig {
    pub fn plan_at(&self, epoch: u64) -> &EpochMitmPlan {
        self.epochs.get(&epoch).unwrap_or(&self.default)
    }

    fn validate(&self, direction: Direction) -> Result<(), MitmError> {
        self.default.validate(direction, None)?;
        for (epoch, plan) in &self.epochs {
            if *epoch == 0 {
                return Err(MitmError::EpochZeroInPlan { direction });
            }
            plan.validate(direction, Some(*epoch))?;
        }
        Ok(())
    }
}

/// Mutations and queue-delivery policy used for one emission.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochMitmPlan {
    #[serde(default)]
    pub mutations: Vec<Mutation>,
    #[serde(default)]
    pub delivery: DeliveryPlan,
}

impl EpochMitmPlan {
    fn validate(&self, direction: Direction, epoch: Option<u64>) -> Result<(), MitmError> {
        for (operation_index, mutation) in self.mutations.iter().enumerate() {
            mutation.validate(direction, epoch, operation_index)?;
        }
        self.delivery.validate(direction, epoch)
    }
}

/// The immutable stage from which a replay copies bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayStage {
    /// The exact BD-FEP API output, before any MiTM operation.
    ApiOutput,
    /// The stream after every MiTM mutation in that historical epoch.
    PostMitm,
}

/// The concrete source stage recorded for any copied mutation bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationSourceStage {
    ApiOutput,
    PostMitm,
    /// The target direction immediately before the listed operation.
    CurrentBeforeOperation,
}

impl From<ReplayStage> for MutationSourceStage {
    fn from(value: ReplayStage) -> Self {
        match value {
            ReplayStage::ApiOutput => Self::ApiOutput,
            ReplayStage::PostMitm => Self::PostMitm,
        }
    }
}

/// An ordered mutation of a direction's current byte string.
///
/// `Duplicate` reads from the current target immediately before that
/// operation. `Replay` reads an explicitly named historical stream.
/// `Reflect` reads the opposite direction's same-epoch **API output**. This
/// immutable-source rule prevents evaluation order from changing the result.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Mutation {
    Insert {
        offset: usize,
        bytes: Vec<u8>,
    },
    InsertRandom {
        offset: usize,
        length: usize,
    },
    Delete {
        offset: usize,
        length: usize,
    },
    /// Keep exactly `new_len` leading bytes.
    Truncate {
        new_len: usize,
    },
    Overwrite {
        offset: usize,
        bytes: Vec<u8>,
    },
    Xor {
        offset: usize,
        mask: Vec<u8>,
    },
    XorRandom {
        offset: usize,
        length: usize,
    },
    /// Bit offsets are numbered most-significant-bit first within each byte.
    FlipBits {
        bit_offsets: Vec<usize>,
    },
    Duplicate {
        source_offset: usize,
        length: usize,
        destination_offset: usize,
    },
    Replay {
        source_direction: Direction,
        source_epoch: u64,
        stage: ReplayStage,
        source_offset: usize,
        length: usize,
        destination_offset: usize,
    },
    Reflect {
        source_offset: usize,
        length: usize,
        destination_offset: usize,
    },
}

impl Mutation {
    fn validate(
        &self,
        direction: Direction,
        epoch: Option<u64>,
        operation_index: usize,
    ) -> Result<(), MitmError> {
        let invalid = match self {
            Self::Insert { bytes, .. } | Self::Overwrite { bytes, .. } => bytes.is_empty(),
            Self::Xor { mask, .. } => mask.is_empty(),
            Self::InsertRandom { length, .. }
            | Self::Delete { length, .. }
            | Self::XorRandom { length, .. }
            | Self::Duplicate { length, .. }
            | Self::Reflect { length, .. }
            | Self::Replay { length, .. } => *length == 0,
            Self::FlipBits { bit_offsets } => bit_offsets.is_empty(),
            Self::Truncate { .. } => false,
        };
        if invalid {
            return Err(MitmError::EmptyMutation {
                direction,
                epoch,
                operation_index,
            });
        }
        if let Self::Replay { source_epoch, .. } = self {
            if *source_epoch == 0 {
                return Err(MitmError::ReplayEpochZero {
                    direction,
                    epoch,
                    operation_index,
                });
            }
        }
        Ok(())
    }
}

/// How many queued bytes are selected for this epoch's single receive call.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeliverySelection {
    Hold,
    #[default]
    All,
    Exact {
        bytes: usize,
    },
    AtMost {
        bytes: usize,
    },
}

/// A deterministic delivery selection and fragmentation plan.
///
/// `fragment_sizes` contains successive non-zero fragment sizes. If these
/// sizes do not cover the selected stream, one final fragment contains the
/// remainder. If a size is larger than the remaining stream, that final
/// fragment is shortened. An empty list produces one fragment (unless the
/// selected stream is empty).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryPlan {
    #[serde(default)]
    pub selection: DeliverySelection,
    #[serde(default)]
    pub fragment_sizes: Vec<usize>,
}

impl DeliveryPlan {
    pub fn immediate() -> Self {
        Self::default()
    }

    pub fn hold() -> Self {
        Self {
            selection: DeliverySelection::Hold,
            fragment_sizes: Vec::new(),
        }
    }

    pub fn exact(bytes: usize, fragment_sizes: Vec<usize>) -> Self {
        Self {
            selection: DeliverySelection::Exact { bytes },
            fragment_sizes,
        }
    }

    pub fn at_most(bytes: usize, fragment_sizes: Vec<usize>) -> Self {
        Self {
            selection: DeliverySelection::AtMost { bytes },
            fragment_sizes,
        }
    }

    fn validate(&self, direction: Direction, epoch: Option<u64>) -> Result<(), MitmError> {
        if let Some((fragment_index, _)) = self
            .fragment_sizes
            .iter()
            .enumerate()
            .find(|(_, size)| **size == 0)
        {
            return Err(MitmError::ZeroFragmentSize {
                direction,
                epoch,
                fragment_index,
            });
        }
        Ok(())
    }
}

/// Exact provenance for bytes copied into a mutation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationSourceTrace {
    pub direction: Direction,
    pub epoch: u64,
    pub stage: MutationSourceStage,
    pub offset: usize,
    pub bytes: Vec<u8>,
}

/// Audit record for one applied mutation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppliedMutation {
    pub operation_index: usize,
    pub operation: Mutation,
    pub input_length: usize,
    pub output_length: usize,
    pub target_offset: Option<usize>,
    pub before_bytes: Vec<u8>,
    pub after_bytes: Vec<u8>,
    pub source: Option<MutationSourceTrace>,
}

/// Provenance of one contiguous span in a delivered fragment.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliverySpan {
    pub source_epoch: u64,
    pub transformed_stream_offset: usize,
    pub fragment_offset: usize,
    pub length: usize,
}

/// One fragment selected by the deterministic delivery policy.
///
/// All fragments for a direction are concatenated before the endpoint's one
/// `epoch_receive` call. Keeping the boundaries here lets tests deliberately
/// emulate arbitrary read fragmentation without treating those boundaries as
/// protocol records.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryFragment {
    pub bytes: Vec<u8>,
    pub provenance: Vec<DeliverySpan>,
}

/// Queue and fragmentation result for one direction in one epoch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryReport {
    pub plan: DeliveryPlan,
    pub queue_bytes_before_enqueue: usize,
    pub enqueued_bytes: usize,
    pub queue_bytes_after_enqueue: usize,
    pub selected_bytes: usize,
    pub fragments: Vec<DeliveryFragment>,
    /// Concatenation of `fragments[*].bytes`, passed to the receiver.
    pub delivered_stream: Vec<u8>,
    pub queue_bytes_after_delivery: usize,
}

/// Complete transformation and delivery record for one direction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectionMitmResult {
    pub direction: Direction,
    pub seed: u64,
    pub plan: EpochMitmPlan,
    /// Exact bytes returned by the sender's BD-FEP API.
    pub bd_fep_api_output: Vec<u8>,
    /// Bytes after all declared datastream mutations, before queueing.
    pub post_mitm_stream: Vec<u8>,
    pub applied_mutations: Vec<AppliedMutation>,
    pub delivery: DeliveryReport,
}

/// Both directional results for one logical epoch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BidirectionalMitmEpochResult {
    pub epoch: u64,
    pub a_to_b: DirectionMitmResult,
    pub b_to_a: DirectionMitmResult,
}

impl BidirectionalMitmEpochResult {
    pub fn direction(&self, direction: Direction) -> &DirectionMitmResult {
        match direction {
            Direction::AToB => &self.a_to_b,
            Direction::BToA => &self.b_to_a,
        }
    }
}

#[derive(Clone, Debug)]
struct HistoricalStream {
    epoch: u64,
    api_output: Vec<u8>,
    post_mitm: Vec<u8>,
}

impl HistoricalStream {
    fn bytes(&self, stage: ReplayStage) -> &[u8] {
        match stage {
            ReplayStage::ApiOutput => &self.api_output,
            ReplayStage::PostMitm => &self.post_mitm,
        }
    }
}

#[derive(Clone, Debug)]
struct QueuedByte {
    value: u8,
    source_epoch: u64,
    transformed_stream_offset: usize,
}

#[derive(Clone, Debug, Default)]
struct DeliveryQueue {
    bytes: VecDeque<QueuedByte>,
}

impl DeliveryQueue {
    fn apply(
        &mut self,
        epoch: u64,
        stream: &[u8],
        plan: &DeliveryPlan,
        direction: Direction,
    ) -> Result<DeliveryReport, MitmError> {
        let before = self.bytes.len();
        self.bytes
            .extend(stream.iter().enumerate().map(|(offset, value)| QueuedByte {
                value: *value,
                source_epoch: epoch,
                transformed_stream_offset: offset,
            }));
        let after_enqueue = self.bytes.len();
        let selected = match plan.selection {
            DeliverySelection::Hold => 0,
            DeliverySelection::All => after_enqueue,
            DeliverySelection::Exact { bytes } => {
                if bytes > after_enqueue {
                    return Err(MitmError::InsufficientQueuedBytes {
                        direction,
                        epoch,
                        requested: bytes,
                        available: after_enqueue,
                    });
                }
                bytes
            }
            DeliverySelection::AtMost { bytes } => bytes.min(after_enqueue),
        };

        let selected_bytes: Vec<QueuedByte> = self.bytes.drain(..selected).collect();
        let fragments = fragment_selected(&selected_bytes, &plan.fragment_sizes);
        let delivered_stream = selected_bytes.iter().map(|item| item.value).collect();

        Ok(DeliveryReport {
            plan: plan.clone(),
            queue_bytes_before_enqueue: before,
            enqueued_bytes: stream.len(),
            queue_bytes_after_enqueue: after_enqueue,
            selected_bytes: selected,
            fragments,
            delivered_stream,
            queue_bytes_after_delivery: self.bytes.len(),
        })
    }
}

fn fragment_selected(selected: &[QueuedByte], requested_sizes: &[usize]) -> Vec<DeliveryFragment> {
    if selected.is_empty() {
        return Vec::new();
    }

    let mut ranges = Vec::new();
    let mut start = 0;
    if requested_sizes.is_empty() {
        ranges.push((0, selected.len()));
    } else {
        for size in requested_sizes {
            if start == selected.len() {
                break;
            }
            let end = start.saturating_add(*size).min(selected.len());
            ranges.push((start, end));
            start = end;
        }
        if start < selected.len() {
            ranges.push((start, selected.len()));
        }
    }

    ranges
        .into_iter()
        .map(|(start, end)| {
            let slice = &selected[start..end];
            let bytes = slice.iter().map(|item| item.value).collect();
            let mut provenance: Vec<DeliverySpan> = Vec::new();
            for (fragment_offset, item) in slice.iter().enumerate() {
                let extends_previous = provenance.last_mut().is_some_and(|span| {
                    span.source_epoch == item.source_epoch
                        && span.transformed_stream_offset + span.length
                            == item.transformed_stream_offset
                        && span.fragment_offset + span.length == fragment_offset
                });
                if extends_previous {
                    provenance.last_mut().expect("checked above").length += 1;
                } else {
                    provenance.push(DeliverySpan {
                        source_epoch: item.source_epoch,
                        transformed_stream_offset: item.transformed_stream_offset,
                        fragment_offset,
                        length: 1,
                    });
                }
            }
            DeliveryFragment { bytes, provenance }
        })
        .collect()
}

/// Stateful deterministic transformer and FIFO delivery queues.
///
/// A call is transactional with respect to stream history and queue contents:
/// if either direction has an invalid offset, missing replay source, or exact
/// delivery request that cannot be met, neither direction advances.
#[derive(Clone, Debug)]
pub struct DeterministicMitm {
    config: BidirectionalMitmConfig,
    a_to_b_history: Vec<HistoricalStream>,
    b_to_a_history: Vec<HistoricalStream>,
    a_to_b_queue: DeliveryQueue,
    b_to_a_queue: DeliveryQueue,
    last_epoch: Option<u64>,
}

impl DeterministicMitm {
    pub fn new(config: BidirectionalMitmConfig) -> Result<Self, MitmError> {
        config.validate()?;
        Ok(Self {
            config,
            a_to_b_history: Vec::new(),
            b_to_a_history: Vec::new(),
            a_to_b_queue: DeliveryQueue::default(),
            b_to_a_queue: DeliveryQueue::default(),
            last_epoch: None,
        })
    }

    pub fn config(&self) -> &BidirectionalMitmConfig {
        &self.config
    }

    pub fn queued_bytes(&self, direction: Direction) -> usize {
        match direction {
            Direction::AToB => self.a_to_b_queue.bytes.len(),
            Direction::BToA => self.b_to_a_queue.bytes.len(),
        }
    }

    /// Mutate, enqueue, select, and fragment both same-epoch API outputs.
    pub fn process_epoch(
        &mut self,
        epoch: u64,
        a_to_b_api_output: &[u8],
        b_to_a_api_output: &[u8],
    ) -> Result<BidirectionalMitmEpochResult, MitmError> {
        if epoch == 0 {
            return Err(MitmError::InvalidEpoch(epoch));
        }
        if let Some(previous) = self.last_epoch {
            if epoch <= previous {
                return Err(MitmError::NonIncreasingEpoch {
                    previous,
                    next: epoch,
                });
            }
        }

        let a_plan = self.config.a_to_b.plan_at(epoch).clone();
        let b_plan = self.config.b_to_a.plan_at(epoch).clone();

        let (a_transformed, a_mutations) = apply_mutations(
            self.config.seed,
            epoch,
            Direction::AToB,
            a_to_b_api_output,
            b_to_a_api_output,
            &a_plan.mutations,
            &self.a_to_b_history,
            &self.b_to_a_history,
        )?;
        let (b_transformed, b_mutations) = apply_mutations(
            self.config.seed,
            epoch,
            Direction::BToA,
            b_to_a_api_output,
            a_to_b_api_output,
            &b_plan.mutations,
            &self.a_to_b_history,
            &self.b_to_a_history,
        )?;

        // Work on queue clones to keep a two-direction call transactional.
        let mut a_queue = self.a_to_b_queue.clone();
        let mut b_queue = self.b_to_a_queue.clone();
        let a_delivery = a_queue.apply(epoch, &a_transformed, &a_plan.delivery, Direction::AToB)?;
        let b_delivery = b_queue.apply(epoch, &b_transformed, &b_plan.delivery, Direction::BToA)?;

        self.a_to_b_queue = a_queue;
        self.b_to_a_queue = b_queue;
        self.a_to_b_history.push(HistoricalStream {
            epoch,
            api_output: a_to_b_api_output.to_vec(),
            post_mitm: a_transformed.clone(),
        });
        self.b_to_a_history.push(HistoricalStream {
            epoch,
            api_output: b_to_a_api_output.to_vec(),
            post_mitm: b_transformed.clone(),
        });
        self.last_epoch = Some(epoch);

        Ok(BidirectionalMitmEpochResult {
            epoch,
            a_to_b: DirectionMitmResult {
                direction: Direction::AToB,
                seed: self.config.seed,
                plan: a_plan,
                bd_fep_api_output: a_to_b_api_output.to_vec(),
                post_mitm_stream: a_transformed,
                applied_mutations: a_mutations,
                delivery: a_delivery,
            },
            b_to_a: DirectionMitmResult {
                direction: Direction::BToA,
                seed: self.config.seed,
                plan: b_plan,
                bd_fep_api_output: b_to_a_api_output.to_vec(),
                post_mitm_stream: b_transformed,
                applied_mutations: b_mutations,
                delivery: b_delivery,
            },
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_mutations(
    seed: u64,
    epoch: u64,
    direction: Direction,
    api_output: &[u8],
    opposite_api_output: &[u8],
    operations: &[Mutation],
    a_to_b_history: &[HistoricalStream],
    b_to_a_history: &[HistoricalStream],
) -> Result<(Vec<u8>, Vec<AppliedMutation>), MitmError> {
    let mut stream = api_output.to_vec();
    let mut reports = Vec::with_capacity(operations.len());

    for (operation_index, operation) in operations.iter().enumerate() {
        let input_length = stream.len();
        let target_offset;
        let mut before_bytes = Vec::new();
        let mut after_bytes = Vec::new();
        let mut source = None;

        match operation {
            Mutation::Insert { offset, bytes } => {
                check_insert_offset(direction, epoch, operation_index, *offset, stream.len())?;
                target_offset = Some(*offset);
                after_bytes = bytes.clone();
                stream.splice(*offset..*offset, bytes.iter().copied());
            }
            Mutation::InsertRandom { offset, length } => {
                check_insert_offset(direction, epoch, operation_index, *offset, stream.len())?;
                let bytes =
                    deterministic_bytes(seed, direction, epoch, operation_index, *length, 0x01);
                target_offset = Some(*offset);
                after_bytes = bytes.clone();
                stream.splice(*offset..*offset, bytes);
            }
            Mutation::Delete { offset, length } => {
                let range = checked_range(
                    direction,
                    epoch,
                    operation_index,
                    *offset,
                    *length,
                    stream.len(),
                )?;
                target_offset = Some(*offset);
                before_bytes = stream[range.clone()].to_vec();
                stream.drain(range);
            }
            Mutation::Truncate { new_len } => {
                if *new_len > stream.len() {
                    return Err(MitmError::TruncationBeyondEnd {
                        direction,
                        epoch,
                        operation_index,
                        requested: *new_len,
                        available: stream.len(),
                    });
                }
                target_offset = Some(*new_len);
                before_bytes = stream[*new_len..].to_vec();
                stream.truncate(*new_len);
            }
            Mutation::Overwrite { offset, bytes } => {
                let range = checked_range(
                    direction,
                    epoch,
                    operation_index,
                    *offset,
                    bytes.len(),
                    stream.len(),
                )?;
                target_offset = Some(*offset);
                before_bytes = stream[range.clone()].to_vec();
                after_bytes = bytes.clone();
                stream[range].copy_from_slice(bytes);
            }
            Mutation::Xor { offset, mask } => {
                let range = checked_range(
                    direction,
                    epoch,
                    operation_index,
                    *offset,
                    mask.len(),
                    stream.len(),
                )?;
                target_offset = Some(*offset);
                before_bytes = stream[range.clone()].to_vec();
                for (value, mask_byte) in stream[range.clone()].iter_mut().zip(mask) {
                    *value ^= *mask_byte;
                }
                after_bytes = stream[range].to_vec();
            }
            Mutation::XorRandom { offset, length } => {
                let range = checked_range(
                    direction,
                    epoch,
                    operation_index,
                    *offset,
                    *length,
                    stream.len(),
                )?;
                let mask =
                    deterministic_bytes(seed, direction, epoch, operation_index, *length, 0x02);
                target_offset = Some(*offset);
                before_bytes = stream[range.clone()].to_vec();
                for (value, mask_byte) in stream[range.clone()].iter_mut().zip(mask) {
                    *value ^= mask_byte;
                }
                after_bytes = stream[range].to_vec();
            }
            Mutation::FlipBits { bit_offsets } => {
                let bit_length = stream
                    .len()
                    .checked_mul(8)
                    .ok_or(MitmError::LengthOverflow {
                        direction,
                        epoch,
                        operation_index,
                    })?;
                if let Some(invalid) = bit_offsets.iter().find(|offset| **offset >= bit_length) {
                    return Err(MitmError::BitOffsetOutOfBounds {
                        direction,
                        epoch,
                        operation_index,
                        offset: *invalid,
                        bit_length,
                    });
                }
                let min_byte = bit_offsets.iter().map(|offset| offset / 8).min().unwrap();
                let max_byte = bit_offsets.iter().map(|offset| offset / 8).max().unwrap();
                target_offset = Some(min_byte);
                before_bytes = stream[min_byte..=max_byte].to_vec();
                for bit_offset in bit_offsets {
                    let byte_offset = bit_offset / 8;
                    let bit_in_byte = bit_offset % 8;
                    stream[byte_offset] ^= 1 << (7 - bit_in_byte);
                }
                after_bytes = stream[min_byte..=max_byte].to_vec();
            }
            Mutation::Duplicate {
                source_offset,
                length,
                destination_offset,
            } => {
                let range = checked_range(
                    direction,
                    epoch,
                    operation_index,
                    *source_offset,
                    *length,
                    stream.len(),
                )?;
                check_insert_offset(
                    direction,
                    epoch,
                    operation_index,
                    *destination_offset,
                    stream.len(),
                )?;
                let copied = stream[range].to_vec();
                target_offset = Some(*destination_offset);
                after_bytes = copied.clone();
                source = Some(MutationSourceTrace {
                    direction,
                    epoch,
                    stage: MutationSourceStage::CurrentBeforeOperation,
                    offset: *source_offset,
                    bytes: copied.clone(),
                });
                stream.splice(*destination_offset..*destination_offset, copied);
            }
            Mutation::Replay {
                source_direction,
                source_epoch,
                stage,
                source_offset,
                length,
                destination_offset,
            } => {
                check_insert_offset(
                    direction,
                    epoch,
                    operation_index,
                    *destination_offset,
                    stream.len(),
                )?;
                let historical = find_history(
                    *source_direction,
                    *source_epoch,
                    a_to_b_history,
                    b_to_a_history,
                )
                .ok_or(MitmError::MissingReplaySource {
                    direction,
                    epoch,
                    operation_index,
                    source_direction: *source_direction,
                    source_epoch: *source_epoch,
                })?;
                let historical_bytes = historical.bytes(*stage);
                let range = checked_source_range(
                    direction,
                    epoch,
                    operation_index,
                    *source_offset,
                    *length,
                    historical_bytes.len(),
                )?;
                let copied = historical_bytes[range].to_vec();
                target_offset = Some(*destination_offset);
                after_bytes = copied.clone();
                source = Some(MutationSourceTrace {
                    direction: *source_direction,
                    epoch: *source_epoch,
                    stage: (*stage).into(),
                    offset: *source_offset,
                    bytes: copied.clone(),
                });
                stream.splice(*destination_offset..*destination_offset, copied);
            }
            Mutation::Reflect {
                source_offset,
                length,
                destination_offset,
            } => {
                check_insert_offset(
                    direction,
                    epoch,
                    operation_index,
                    *destination_offset,
                    stream.len(),
                )?;
                let range = checked_source_range(
                    direction,
                    epoch,
                    operation_index,
                    *source_offset,
                    *length,
                    opposite_api_output.len(),
                )?;
                let copied = opposite_api_output[range].to_vec();
                target_offset = Some(*destination_offset);
                after_bytes = copied.clone();
                source = Some(MutationSourceTrace {
                    direction: opposite(direction),
                    epoch,
                    stage: MutationSourceStage::ApiOutput,
                    offset: *source_offset,
                    bytes: copied.clone(),
                });
                stream.splice(*destination_offset..*destination_offset, copied);
            }
        }

        reports.push(AppliedMutation {
            operation_index,
            operation: operation.clone(),
            input_length,
            output_length: stream.len(),
            target_offset,
            before_bytes,
            after_bytes,
            source,
        });
    }

    Ok((stream, reports))
}

fn deterministic_bytes(
    seed: u64,
    direction: Direction,
    epoch: u64,
    operation_index: usize,
    length: usize,
    purpose: u8,
) -> Vec<u8> {
    let mut result = Vec::with_capacity(length);
    let mut counter = 0_u64;
    while result.len() < length {
        let mut hasher = Sha256::new();
        hasher.update(b"BD-FEP deterministic MiTM v1");
        hasher.update(seed.to_be_bytes());
        hasher.update([direction_byte(direction), purpose]);
        hasher.update(epoch.to_be_bytes());
        hasher.update((operation_index as u64).to_be_bytes());
        hasher.update(counter.to_be_bytes());
        let block = hasher.finalize();
        let remaining = length - result.len();
        result.extend_from_slice(&block[..remaining.min(block.len())]);
        counter = counter.wrapping_add(1);
    }
    result
}

fn find_history<'a>(
    direction: Direction,
    epoch: u64,
    a_to_b_history: &'a [HistoricalStream],
    b_to_a_history: &'a [HistoricalStream],
) -> Option<&'a HistoricalStream> {
    let history = match direction {
        Direction::AToB => a_to_b_history,
        Direction::BToA => b_to_a_history,
    };
    history.iter().find(|entry| entry.epoch == epoch)
}

fn check_insert_offset(
    direction: Direction,
    epoch: u64,
    operation_index: usize,
    offset: usize,
    stream_length: usize,
) -> Result<(), MitmError> {
    if offset > stream_length {
        return Err(MitmError::OffsetOutOfBounds {
            direction,
            epoch,
            operation_index,
            offset,
            stream_length,
        });
    }
    Ok(())
}

fn checked_range(
    direction: Direction,
    epoch: u64,
    operation_index: usize,
    offset: usize,
    length: usize,
    stream_length: usize,
) -> Result<std::ops::Range<usize>, MitmError> {
    let end = offset
        .checked_add(length)
        .ok_or(MitmError::LengthOverflow {
            direction,
            epoch,
            operation_index,
        })?;
    if end > stream_length {
        return Err(MitmError::RangeOutOfBounds {
            direction,
            epoch,
            operation_index,
            offset,
            length,
            stream_length,
        });
    }
    Ok(offset..end)
}

fn checked_source_range(
    direction: Direction,
    epoch: u64,
    operation_index: usize,
    offset: usize,
    length: usize,
    source_length: usize,
) -> Result<std::ops::Range<usize>, MitmError> {
    let end = offset
        .checked_add(length)
        .ok_or(MitmError::LengthOverflow {
            direction,
            epoch,
            operation_index,
        })?;
    if end > source_length {
        return Err(MitmError::SourceRangeOutOfBounds {
            direction,
            epoch,
            operation_index,
            offset,
            length,
            source_length,
        });
    }
    Ok(offset..end)
}

const fn opposite(direction: Direction) -> Direction {
    match direction {
        Direction::AToB => Direction::BToA,
        Direction::BToA => Direction::AToB,
    }
}

const fn direction_byte(direction: Direction) -> u8 {
    match direction {
        Direction::AToB => 0xa1,
        Direction::BToA => 0xb2,
    }
}

#[derive(Debug, Error)]
pub enum MitmError {
    #[error("logical epoch must be positive, got {0}")]
    InvalidEpoch(u64),
    #[error("logical epochs must increase: previous {previous}, next {next}")]
    NonIncreasingEpoch { previous: u64, next: u64 },
    #[error("direction {direction:?} has an epoch-zero plan")]
    EpochZeroInPlan { direction: Direction },
    #[error("empty mutation for {direction:?}, epoch {epoch:?}, operation {operation_index}")]
    EmptyMutation {
        direction: Direction,
        epoch: Option<u64>,
        operation_index: usize,
    },
    #[error(
        "replay source epoch zero for {direction:?}, epoch {epoch:?}, operation {operation_index}"
    )]
    ReplayEpochZero {
        direction: Direction,
        epoch: Option<u64>,
        operation_index: usize,
    },
    #[error("zero fragment size for {direction:?}, epoch {epoch:?}, fragment {fragment_index}")]
    ZeroFragmentSize {
        direction: Direction,
        epoch: Option<u64>,
        fragment_index: usize,
    },
    #[error(
        "{direction:?} epoch {epoch} operation {operation_index}: offset {offset} exceeds stream length {stream_length}"
    )]
    OffsetOutOfBounds {
        direction: Direction,
        epoch: u64,
        operation_index: usize,
        offset: usize,
        stream_length: usize,
    },
    #[error(
        "{direction:?} epoch {epoch} operation {operation_index}: range {offset}+{length} exceeds stream length {stream_length}"
    )]
    RangeOutOfBounds {
        direction: Direction,
        epoch: u64,
        operation_index: usize,
        offset: usize,
        length: usize,
        stream_length: usize,
    },
    #[error(
        "{direction:?} epoch {epoch} operation {operation_index}: source range {offset}+{length} exceeds source length {source_length}"
    )]
    SourceRangeOutOfBounds {
        direction: Direction,
        epoch: u64,
        operation_index: usize,
        offset: usize,
        length: usize,
        source_length: usize,
    },
    #[error(
        "{direction:?} epoch {epoch} operation {operation_index}: truncation length {requested} exceeds stream length {available}"
    )]
    TruncationBeyondEnd {
        direction: Direction,
        epoch: u64,
        operation_index: usize,
        requested: usize,
        available: usize,
    },
    #[error(
        "{direction:?} epoch {epoch} operation {operation_index}: bit offset {offset} exceeds bit length {bit_length}"
    )]
    BitOffsetOutOfBounds {
        direction: Direction,
        epoch: u64,
        operation_index: usize,
        offset: usize,
        bit_length: usize,
    },
    #[error(
        "{direction:?} epoch {epoch} operation {operation_index}: missing {source_direction:?} replay source epoch {source_epoch}"
    )]
    MissingReplaySource {
        direction: Direction,
        epoch: u64,
        operation_index: usize,
        source_direction: Direction,
        source_epoch: u64,
    },
    #[error(
        "{direction:?} epoch {epoch} requested {requested} queued bytes but only {available} are available"
    )]
    InsufficientQueuedBytes {
        direction: Direction,
        epoch: u64,
        requested: usize,
        available: usize,
    },
    #[error("{direction:?} epoch {epoch} operation {operation_index}: length overflow")]
    LengthOverflow {
        direction: Direction,
        epoch: u64,
        operation_index: usize,
    },
}
