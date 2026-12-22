use std::collections::{BTreeMap, BTreeSet};

use bd_fep::config::{Direction, EndpointId};
use bd_fep::mitm::{
    BidirectionalMitmConfig, DeliveryPlan, DeliverySelection, DeterministicMitm,
    DirectionMitmConfig, EpochMitmPlan, MitmError, Mutation, MutationSourceStage, ReplayStage,
};
use bd_fep::trace::{
    ApplicationInputTrace, CloseUpdateTrace, DirectionEpochTrace, EndpointEpochTrace,
    EndpointStateTrace, EpochTimingTrace, EpochTrace, HarnessKind, OperationTimingTrace,
    ReceiveCompletion, ReceiveOperationTrace, RunManifestTrace, RunTrace, SendOperationTrace,
    authoritative_operation_order,
};
use proptest::prelude::*;

fn plans(
    a_epochs: BTreeMap<u64, EpochMitmPlan>,
    b_epochs: BTreeMap<u64, EpochMitmPlan>,
) -> BidirectionalMitmConfig {
    BidirectionalMitmConfig {
        seed: 0xfeed_f00d_dead_beef,
        a_to_b: DirectionMitmConfig {
            default: EpochMitmPlan::default(),
            epochs: a_epochs,
        },
        b_to_a: DirectionMitmConfig {
            default: EpochMitmPlan::default(),
            epochs: b_epochs,
        },
    }
}

#[test]
fn identity_is_exact_and_direction_independent() {
    let mut mitm = DeterministicMitm::new(BidirectionalMitmConfig::default()).unwrap();
    let result = mitm.process_epoch(1, &[1, 2, 3], &[9, 8]).unwrap();

    assert_eq!(result.a_to_b.bd_fep_api_output, [1, 2, 3]);
    assert_eq!(result.a_to_b.post_mitm_stream, [1, 2, 3]);
    assert_eq!(result.a_to_b.delivery.delivered_stream, [1, 2, 3]);
    assert_eq!(result.b_to_a.delivery.delivered_stream, [9, 8]);
    assert!(result.a_to_b.applied_mutations.is_empty());
    assert_eq!(result.a_to_b.delivery.queue_bytes_after_delivery, 0);
    assert_eq!(result.b_to_a.delivery.queue_bytes_after_delivery, 0);
}

#[test]
fn ordered_insert_delete_modify_and_truncate_are_precise() {
    let plan = EpochMitmPlan {
        mutations: vec![
            Mutation::Xor {
                offset: 1,
                mask: vec![0xff],
            },
            Mutation::Insert {
                offset: 2,
                bytes: vec![9, 8],
            },
            Mutation::Delete {
                offset: 4,
                length: 2,
            },
            Mutation::Overwrite {
                offset: 0,
                bytes: vec![7],
            },
            Mutation::Truncate { new_len: 4 },
        ],
        delivery: DeliveryPlan::immediate(),
    };
    let mut mitm =
        DeterministicMitm::new(plans(BTreeMap::from([(1, plan)]), BTreeMap::new())).unwrap();
    let result = mitm.process_epoch(1, &[0, 1, 2, 3, 4], &[42]).unwrap();

    assert_eq!(result.a_to_b.post_mitm_stream, [7, 0xfe, 9, 8]);
    assert_eq!(result.a_to_b.applied_mutations.len(), 5);
    assert_eq!(result.a_to_b.applied_mutations[1].after_bytes, vec![9, 8]);
    assert_eq!(result.a_to_b.applied_mutations[2].before_bytes, vec![2, 3]);
    assert_eq!(result.a_to_b.applied_mutations[4].before_bytes, vec![4]);
}

#[test]
fn duplicate_replay_and_reflection_name_their_sources() {
    let a_epoch_1 = EpochMitmPlan {
        mutations: vec![Mutation::Reflect {
            source_offset: 1,
            length: 2,
            destination_offset: 1,
        }],
        delivery: DeliveryPlan::immediate(),
    };
    let a_epoch_2 = EpochMitmPlan {
        mutations: vec![Mutation::Replay {
            source_direction: Direction::BToA,
            source_epoch: 1,
            stage: ReplayStage::PostMitm,
            source_offset: 0,
            length: 5,
            destination_offset: 1,
        }],
        delivery: DeliveryPlan::immediate(),
    };
    let b_epoch_1 = EpochMitmPlan {
        mutations: vec![Mutation::Duplicate {
            source_offset: 0,
            length: 2,
            destination_offset: 3,
        }],
        delivery: DeliveryPlan::immediate(),
    };
    let mut mitm = DeterministicMitm::new(plans(
        BTreeMap::from([(1, a_epoch_1), (2, a_epoch_2)]),
        BTreeMap::from([(1, b_epoch_1)]),
    ))
    .unwrap();

    let first = mitm.process_epoch(1, &[1, 2], &[9, 8, 7]).unwrap();
    assert_eq!(first.a_to_b.post_mitm_stream, [1, 8, 7, 2]);
    assert_eq!(first.b_to_a.post_mitm_stream, [9, 8, 7, 9, 8]);
    let reflected = first.a_to_b.applied_mutations[0].source.as_ref().unwrap();
    assert_eq!(reflected.direction, Direction::BToA);
    assert_eq!(reflected.stage, MutationSourceStage::ApiOutput);
    assert_eq!(reflected.bytes, [8, 7]);

    let second = mitm.process_epoch(2, &[4, 5], &[]).unwrap();
    assert_eq!(second.a_to_b.post_mitm_stream, [4, 9, 8, 7, 9, 8, 5]);
    let replayed = second.a_to_b.applied_mutations[0].source.as_ref().unwrap();
    assert_eq!(replayed.epoch, 1);
    assert_eq!(replayed.stage, MutationSourceStage::PostMitm);
    assert_eq!(replayed.bytes, [9, 8, 7, 9, 8]);
}

#[test]
fn held_emissions_coalesce_then_fragment_with_provenance() {
    let first = EpochMitmPlan {
        mutations: vec![],
        delivery: DeliveryPlan::hold(),
    };
    let second = EpochMitmPlan {
        mutations: vec![],
        delivery: DeliveryPlan::at_most(4, vec![1, 2]),
    };
    let mut mitm = DeterministicMitm::new(plans(
        BTreeMap::from([(1, first), (2, second)]),
        BTreeMap::new(),
    ))
    .unwrap();

    let held = mitm.process_epoch(1, &[1, 2, 3], &[]).unwrap();
    assert!(held.a_to_b.delivery.delivered_stream.is_empty());
    assert_eq!(held.a_to_b.delivery.queue_bytes_after_delivery, 3);

    let coalesced = mitm.process_epoch(2, &[4, 5], &[]).unwrap();
    assert_eq!(coalesced.a_to_b.delivery.delivered_stream, [1, 2, 3, 4]);
    let fragments: Vec<Vec<u8>> = coalesced
        .a_to_b
        .delivery
        .fragments
        .iter()
        .map(|fragment| fragment.bytes.clone())
        .collect();
    assert_eq!(fragments, [vec![1], vec![2, 3], vec![4]]);
    assert_eq!(coalesced.a_to_b.delivery.queue_bytes_after_delivery, 1);
    assert_eq!(
        coalesced.a_to_b.delivery.fragments[2].provenance[0].source_epoch,
        2
    );

    let drained = mitm.process_epoch(3, &[], &[]).unwrap();
    assert_eq!(drained.a_to_b.delivery.delivered_stream, [5]);
}

#[test]
fn seeded_random_mutations_are_reproducible_and_domain_separated() {
    let random = EpochMitmPlan {
        mutations: vec![Mutation::InsertRandom {
            offset: 0,
            length: 64,
        }],
        delivery: DeliveryPlan::immediate(),
    };
    let config = BidirectionalMitmConfig {
        seed: 77,
        a_to_b: DirectionMitmConfig {
            default: random.clone(),
            epochs: BTreeMap::new(),
        },
        b_to_a: DirectionMitmConfig {
            default: random,
            epochs: BTreeMap::new(),
        },
    };
    let mut first = DeterministicMitm::new(config.clone()).unwrap();
    let mut second = DeterministicMitm::new(config).unwrap();
    let first_result = first.process_epoch(1, &[], &[]).unwrap();
    let second_result = second.process_epoch(1, &[], &[]).unwrap();

    assert_eq!(
        first_result.a_to_b.post_mitm_stream,
        second_result.a_to_b.post_mitm_stream
    );
    assert_ne!(
        first_result.a_to_b.post_mitm_stream,
        first_result.b_to_a.post_mitm_stream
    );
}

#[test]
fn invalid_exact_delivery_is_transactional() {
    let plan = EpochMitmPlan {
        mutations: vec![],
        delivery: DeliveryPlan::exact(5, vec![]),
    };
    let mut mitm =
        DeterministicMitm::new(plans(BTreeMap::from([(1, plan)]), BTreeMap::new())).unwrap();
    let error = mitm.process_epoch(1, &[1, 2, 3], &[9]).unwrap_err();

    assert!(matches!(
        error,
        MitmError::InsufficientQueuedBytes {
            direction: Direction::AToB,
            epoch: 1,
            requested: 5,
            available: 3
        }
    ));
    assert_eq!(mitm.queued_bytes(Direction::AToB), 0);
    assert_eq!(mitm.queued_bytes(Direction::BToA), 0);
}

fn endpoint_trace(
    endpoint: EndpointId,
    send_bytes: Vec<u8>,
    receive_fragments: Vec<Vec<u8>>,
) -> EndpointEpochTrace {
    let state = EndpointStateTrace::minimal(endpoint, false, false);
    let delivered_stream = receive_fragments.iter().flatten().copied().collect();
    EndpointEpochTrace {
        endpoint,
        live_at_start: true,
        application_input: ApplicationInputTrace::Idle,
        state_at_epoch_start: state.clone(),
        send: SendOperationTrace {
            endpoint,
            scheduled_output_bytes: Some(send_bytes.len()),
            bd_fep_api_output: send_bytes,
            send_close_output: false,
            timing: OperationTimingTrace::default(),
            extensions: BTreeMap::new(),
        },
        state_after_send: state.clone(),
        receive: ReceiveOperationTrace {
            endpoint,
            delivered_fragments: receive_fragments,
            delivered_stream,
            application_data_chunks: vec![],
            receive_close_output: false,
            completion: ReceiveCompletion::Completed,
            deadline_ms: None,
            timing: OperationTimingTrace::default(),
            extensions: BTreeMap::new(),
        },
        state_after_receive: state.clone(),
        close_update: CloseUpdateTrace {
            send_side_close: false,
            receive_side_close: false,
            combined_close: false,
            closed_before_update: false,
            closed_after_update: false,
        },
        state_after_close_update: state,
    }
}

#[test]
fn full_epoch_trace_validates_and_round_trips() {
    let mut mitm = DeterministicMitm::new(BidirectionalMitmConfig::default()).unwrap();
    let transformed = mitm.process_epoch(1, &[1, 2], &[3]).unwrap();
    let endpoint_a = endpoint_trace(
        EndpointId::A,
        vec![1, 2],
        transformed
            .b_to_a
            .delivery
            .fragments
            .iter()
            .map(|fragment| fragment.bytes.clone())
            .collect(),
    );
    let endpoint_b = endpoint_trace(
        EndpointId::B,
        vec![3],
        transformed
            .a_to_b
            .delivery
            .fragments
            .iter()
            .map(|fragment| fragment.bytes.clone())
            .collect(),
    );
    let epoch = EpochTrace {
        epoch: 1,
        operation_order: authoritative_operation_order(),
        endpoint_a,
        endpoint_b,
        a_to_b: DirectionEpochTrace {
            direction: Direction::AToB,
            scheduled_bd_fep_api_bytes: Some(2),
            mitm: transformed.a_to_b,
            socket_writes: vec![],
            tcp_segments: vec![],
            useful_application_bytes: Some(0),
            authenticated_dummy_payload_bytes: None,
            extensions: BTreeMap::new(),
        },
        b_to_a: DirectionEpochTrace {
            direction: Direction::BToA,
            scheduled_bd_fep_api_bytes: Some(1),
            mitm: transformed.b_to_a,
            socket_writes: vec![],
            tcp_segments: vec![],
            useful_application_bytes: Some(0),
            authenticated_dummy_payload_bytes: None,
            extensions: BTreeMap::new(),
        },
        timing: EpochTimingTrace::default(),
        assertions: vec![],
        extensions: BTreeMap::new(),
    };
    assert!(epoch.validation_issues().is_empty());

    let manifest = RunManifestTrace::new(
        "trace-test",
        HarnessKind::DeterministicConformance,
        0,
        serde_json::json!({"profile": "test"}),
    );
    let mut run = RunTrace::new(manifest);
    run.epochs.push(epoch);
    run.validate().unwrap();
    let json = run.to_pretty_json().unwrap();
    assert!(json.contains("\"bd_fep_api_output\""));
    assert!(json.contains("\"socket_writes\""));
    assert!(json.contains("\"tcp_segments\""));
    let decoded: RunTrace = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, run);
}

#[test]
fn trace_validator_detects_order_and_close_errors() {
    let mut mitm = DeterministicMitm::new(BidirectionalMitmConfig::default()).unwrap();
    let transformed = mitm.process_epoch(1, &[1], &[2]).unwrap();
    let mut endpoint_a = endpoint_trace(EndpointId::A, vec![1], vec![vec![2]]);
    endpoint_a.close_update.combined_close = true;
    let epoch = EpochTrace {
        epoch: 1,
        operation_order: vec![],
        endpoint_a,
        endpoint_b: endpoint_trace(EndpointId::B, vec![2], vec![vec![1]]),
        a_to_b: DirectionEpochTrace {
            direction: Direction::AToB,
            scheduled_bd_fep_api_bytes: Some(1),
            mitm: transformed.a_to_b,
            socket_writes: vec![],
            tcp_segments: vec![],
            useful_application_bytes: None,
            authenticated_dummy_payload_bytes: None,
            extensions: BTreeMap::new(),
        },
        b_to_a: DirectionEpochTrace {
            direction: Direction::BToA,
            scheduled_bd_fep_api_bytes: Some(1),
            mitm: transformed.b_to_a,
            socket_writes: vec![],
            tcp_segments: vec![],
            useful_application_bytes: None,
            authenticated_dummy_payload_bytes: None,
            extensions: BTreeMap::new(),
        },
        timing: EpochTimingTrace::default(),
        assertions: vec![],
        extensions: BTreeMap::new(),
    };
    let codes: BTreeSet<_> = epoch
        .validation_issues()
        .into_iter()
        .map(|entry| entry.code)
        .collect();
    assert!(codes.contains("operation_order"));
    assert!(codes.contains("close_combination"));
    assert!(codes.contains("absorbing_close"));
}

#[test]
fn invalid_fragment_plan_is_rejected_before_execution() {
    let bad = EpochMitmPlan {
        mutations: vec![],
        delivery: DeliveryPlan {
            selection: DeliverySelection::All,
            fragment_sizes: vec![1, 0, 2],
        },
    };
    let result = DeterministicMitm::new(plans(BTreeMap::from([(1, bad)]), BTreeMap::new()));
    assert!(matches!(result, Err(MitmError::ZeroFragmentSize { .. })));
}

proptest! {
    #[test]
    fn arbitrary_fragmentation_preserves_the_selected_datastream(
        bytes in proptest::collection::vec(any::<u8>(), 0..512),
        fragment_sizes in proptest::collection::vec(1usize..64, 0..32),
    ) {
        let plan = EpochMitmPlan {
            mutations: vec![],
            delivery: DeliveryPlan {
                selection: DeliverySelection::All,
                fragment_sizes,
            },
        };
        let mut mitm = DeterministicMitm::new(plans(
            BTreeMap::from([(1, plan)]),
            BTreeMap::new(),
        )).unwrap();
        let result = mitm.process_epoch(1, &bytes, &[]).unwrap();
        let concatenated: Vec<u8> = result
            .a_to_b
            .delivery
            .fragments
            .iter()
            .flat_map(|fragment| fragment.bytes.iter().copied())
            .collect();

        prop_assert_eq!(&concatenated, &bytes);
        prop_assert_eq!(&result.a_to_b.delivery.delivered_stream, &bytes);
        prop_assert_eq!(result.a_to_b.delivery.queue_bytes_after_delivery, 0);
    }
}
