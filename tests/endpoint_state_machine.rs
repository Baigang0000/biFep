use std::collections::BTreeSet;

use bd_fep::{
    ApplicationInput, Endpoint, EndpointId, KeyMaterial,
    config::{ByteSchedule, SessionConfig},
    crypto::aead_encrypt,
    endpoint::{InputDisposition, WrapperReceiveSafetyState, WriteCloseState},
    lower::encrypt_record,
};

fn session(gamma_a: usize, gamma_b: usize, close_epochs: &[u64]) -> SessionConfig {
    let mut config = SessionConfig::default();
    config.schedule.gamma_a = ByteSchedule::Constant { bytes: gamma_a };
    config.schedule.gamma_b = ByteSchedule::Constant { bytes: gamma_b };
    config.schedule.close_epochs = close_epochs.iter().copied().collect::<BTreeSet<_>>();
    config
}

fn endpoints(config: &SessionConfig) -> (Endpoint, Endpoint, KeyMaterial) {
    let keys = KeyMaterial::deterministic(0x1234_5678);
    let a = Endpoint::initialize(EndpointId::A, config, &keys, [0xa1; 32]).unwrap();
    let b = Endpoint::initialize(EndpointId::B, config, &keys, [0xb2; 32]).unwrap();
    (a, b, keys)
}

fn protected_object(
    config: &SessionConfig,
    key: &[u8; 32],
    sequence: u64,
    tag: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = vec![tag];
    frame.extend_from_slice(payload);
    let ciphertext = aead_encrypt(key, sequence, &frame).unwrap();
    let mut protected = Vec::with_capacity(config.protocol.l_in + ciphertext.len());
    protected.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
    protected.extend_from_slice(&ciphertext);
    protected
}

#[test]
fn simultaneous_data_obeys_both_schedules_and_round_trips() {
    let config = session(6_000, 5_000, &[]);
    let (mut a, mut b, _) = endpoints(&config);
    let a_message = vec![0x41; 2_500];
    let b_message = vec![0x42; 1_700];

    // Authoritative order: send A, send B, receive B, receive A.
    let sent_a = a
        .epoch_send(1, ApplicationInput::Data(a_message.clone()))
        .unwrap();
    let sent_b = b
        .epoch_send(1, ApplicationInput::Data(b_message.clone()))
        .unwrap();
    assert_eq!(sent_a.bytes.len(), 6_000);
    assert_eq!(sent_b.bytes.len(), 5_000);
    assert!(!sent_a.close);
    assert!(!sent_b.close);

    let received_b = b.epoch_receive(1, &sent_a.bytes).unwrap();
    let received_a = a.epoch_receive(1, &sent_b.bytes).unwrap();
    assert_eq!(received_b.application_data.concat(), a_message);
    assert_eq!(received_a.application_data.concat(), b_message);
    assert!(!received_a.close);
    assert!(!received_b.close);

    a.apply_close_state_update(sent_a.close || received_a.close);
    b.apply_close_state_update(sent_b.close || received_b.close);
    assert!(!a.instrumentation_snapshot().visibly_closed);
    assert!(!b.instrumentation_snapshot().visibly_closed);
}

#[test]
fn arbitrary_epoch_fragmentation_preserves_data() {
    let config = session(7, 9, &[]);
    let (mut a, mut b, _) = endpoints(&config);
    let message = b"fragmented across many logical epochs".to_vec();
    let mut delivered = Vec::new();

    for epoch in 1..=40 {
        let input = if epoch == 1 {
            ApplicationInput::Data(message.clone())
        } else {
            ApplicationInput::NoData
        };
        let sent_a = a.epoch_send(epoch, input).unwrap();
        let sent_b = b.epoch_send(epoch, ApplicationInput::NoData).unwrap();
        assert_eq!(sent_a.bytes.len(), 7);
        assert_eq!(sent_b.bytes.len(), 9);

        delivered.extend(
            b.epoch_receive(epoch, &sent_a.bytes)
                .unwrap()
                .application_data,
        );
        let _ = a.epoch_receive(epoch, &sent_b.bytes).unwrap();
        if delivered.concat() == message {
            break;
        }
    }

    assert_eq!(delivered.concat(), message);
    assert!(!a.instrumentation_snapshot().bad);
    assert!(!b.instrumentation_snapshot().bad);
}

#[test]
fn close_epoch_still_emits_full_schedule_then_becomes_absorbing() {
    let config = session(256, 320, &[1, 2]);
    let (mut a, mut b, _) = endpoints(&config);

    let sent_a = a.epoch_send(1, ApplicationInput::CloseRequest).unwrap();
    let sent_b = b.epoch_send(1, ApplicationInput::CloseRequest).unwrap();
    assert_eq!(sent_a.bytes.len(), 256);
    assert_eq!(sent_b.bytes.len(), 320);
    assert_eq!(sent_a.input_disposition, InputDisposition::CloseQueued);
    assert_eq!(sent_b.input_disposition, InputDisposition::CloseQueued);
    assert!(!sent_a.close);
    assert!(!sent_b.close);

    let received_b = b.epoch_receive(1, &sent_a.bytes).unwrap();
    let received_a = a.epoch_receive(1, &sent_b.bytes).unwrap();
    assert!(received_a.close);
    assert!(received_b.close);

    a.apply_close_state_update(sent_a.close || received_a.close);
    b.apply_close_state_update(sent_b.close || received_b.close);
    assert!(a.instrumentation_snapshot().visibly_closed);
    assert!(b.instrumentation_snapshot().visibly_closed);

    let later_a = a.epoch_send(2, ApplicationInput::NoData).unwrap();
    let later_b = b.epoch_send(2, ApplicationInput::NoData).unwrap();
    assert!(later_a.bytes.is_empty());
    assert!(later_b.bytes.is_empty());
    assert!(later_a.close);
    assert!(later_b.close);
    assert_eq!(
        later_a.input_disposition,
        InputDisposition::EndpointAlreadyClosed
    );
}

#[test]
fn authenticated_peer_fin_is_not_a_standalone_eof_output() {
    let config = session(256, 256, &[1]);
    let (mut a, mut b, _) = endpoints(&config);

    let sent = a.epoch_send(1, ApplicationInput::CloseRequest).unwrap();
    let received = b.epoch_receive(1, &sent.bytes).unwrap();

    assert!(received.application_data.is_empty());
    assert!(!received.close, "B has not drained its own FIN");
    let snapshot = b.instrumentation_snapshot();
    assert!(snapshot.peer_fin_authenticated);
    assert_eq!(snapshot.write_close_state, WriteCloseState::Open);
    assert!(!snapshot.visibly_closed);
}

#[test]
fn authenticated_data_after_peer_fin_is_not_delivered() {
    let config = session(256, 256, &[]);
    let (_, mut b, keys) = endpoints(&config);
    let direction = &keys.a_to_b;

    let fin = protected_object(&config, &direction.wrapper, 0, config.protocol.fin_tag, &[]);
    let data = protected_object(
        &config,
        &direction.wrapper,
        1,
        config.protocol.data_tag,
        b"forbidden after FIN",
    );
    let mut stream = encrypt_record(&direction.lower, 0, &fin, &config.protocol).unwrap();
    stream
        .extend_from_slice(&encrypt_record(&direction.lower, 1, &data, &config.protocol).unwrap());

    let output = b.epoch_receive(1, &stream).unwrap();
    assert!(output.application_data.is_empty());
    let snapshot = b.instrumentation_snapshot();
    assert!(snapshot.peer_fin_authenticated);
    assert!(snapshot.bad);
    assert_eq!(snapshot.wrapper_receive_sequence, 1);
    assert_eq!(snapshot.accepted_fin_objects, 1);
    assert_eq!(snapshot.accepted_data_objects, 0);
}

#[test]
fn data_after_local_fin_is_rejected_but_schedule_continues() {
    let config = session(128, 128, &[]);
    let (mut a, _, _) = endpoints(&config);

    let close_epoch = a.epoch_send(1, ApplicationInput::CloseRequest).unwrap();
    assert_eq!(close_epoch.bytes.len(), 128);
    assert_eq!(
        a.instrumentation_snapshot().write_close_state,
        WriteCloseState::FinDrained
    );

    let rejected = a
        .epoch_send(2, ApplicationInput::Data(b"must not send".to_vec()))
        .unwrap();
    assert_eq!(rejected.bytes.len(), 128);
    assert_eq!(
        rejected.input_disposition,
        InputDisposition::DataRejectedAfterFin
    );
    assert!(a.instrumentation_snapshot().bad);
}

#[test]
fn complete_wrapper_auth_failure_is_consumed_without_sequence_advance() {
    let config = session(128, 128, &[]);
    let (_, mut b, keys) = endpoints(&config);
    let direction = &keys.a_to_b;

    let declared = config.protocol.min_inner_ciphertext();
    let mut invalid = Vec::new();
    invalid.extend_from_slice(&(declared as u32).to_be_bytes());
    invalid.extend(std::iter::repeat_n(0x5a, declared));
    let lower_bad = encrypt_record(&direction.lower, 0, &invalid, &config.protocol).unwrap();

    let failed = b.epoch_receive(1, &lower_bad).unwrap();
    assert!(failed.application_data.is_empty());
    let after_failure = b.instrumentation_snapshot();
    assert!(after_failure.bad);
    assert_eq!(after_failure.wrapper_receive_sequence, 0);
    assert!(!after_failure.lower_receive_failed);
    assert_eq!(after_failure.wrapper_receive_buffer_bytes, 0);

    // A later object for the exact still-expected sequence is accepted.  This
    // is continuation, not scanning or sequence resynchronization.
    let valid = protected_object(
        &config,
        &direction.wrapper,
        0,
        config.protocol.data_tag,
        b"accepted later",
    );
    let lower_valid = encrypt_record(&direction.lower, 1, &valid, &config.protocol).unwrap();
    let recovered = b.epoch_receive(2, &lower_valid).unwrap();
    assert_eq!(recovered.application_data, vec![b"accepted later".to_vec()]);
    assert_eq!(b.instrumentation_snapshot().wrapper_receive_sequence, 1);
}

#[test]
fn higher_sequence_after_wrapper_failure_is_not_accepted() {
    let config = session(128, 128, &[]);
    let (_, mut b, keys) = endpoints(&config);
    let direction = &keys.a_to_b;

    let declared = config.protocol.min_inner_ciphertext();
    let mut invalid = Vec::new();
    invalid.extend_from_slice(&(declared as u32).to_be_bytes());
    invalid.extend(std::iter::repeat_n(0x6b, declared));
    let first = encrypt_record(&direction.lower, 0, &invalid, &config.protocol).unwrap();
    let _ = b.epoch_receive(1, &first).unwrap();

    let higher = protected_object(
        &config,
        &direction.wrapper,
        1,
        config.protocol.data_tag,
        b"wrong sequence",
    );
    let second = encrypt_record(&direction.lower, 1, &higher, &config.protocol).unwrap();
    let output = b.epoch_receive(2, &second).unwrap();
    assert!(output.application_data.is_empty());
    assert_eq!(b.instrumentation_snapshot().wrapper_receive_sequence, 0);
}

#[test]
fn impossible_wrapper_length_enters_permanent_non_delivering_state() {
    let config = session(128, 128, &[]);
    let (_, mut b, keys) = endpoints(&config);
    let direction = &keys.a_to_b;

    let impossible = config.protocol.max_inner_ciphertext() + 1;
    let malformed = (impossible as u32).to_be_bytes();
    let first = encrypt_record(&direction.lower, 0, &malformed, &config.protocol).unwrap();
    let output = b.epoch_receive(1, &first).unwrap();
    assert!(output.application_data.is_empty());
    assert!(matches!(
        b.instrumentation_snapshot().wrapper_receive_safety,
        Some(WrapperReceiveSafetyState::DeclaredLengthTooLarge {
            declared,
            ..
        }) if declared == impossible
    ));

    let valid = protected_object(
        &config,
        &direction.wrapper,
        0,
        config.protocol.data_tag,
        b"must be discarded",
    );
    let later = encrypt_record(&direction.lower, 1, &valid, &config.protocol).unwrap();
    let ignored = b.epoch_receive(2, &later).unwrap();
    assert!(ignored.application_data.is_empty());
    assert_eq!(b.instrumentation_snapshot().wrapper_receive_sequence, 0);
}

#[test]
fn too_small_complete_wrapper_object_uses_literal_failure_progression() {
    let config = session(128, 128, &[]);
    let (_, mut b, keys) = endpoints(&config);
    let direction = &keys.a_to_b;

    let mut malformed = Vec::new();
    malformed.extend_from_slice(&0_u32.to_be_bytes());
    let first = encrypt_record(&direction.lower, 0, &malformed, &config.protocol).unwrap();
    let output = b.epoch_receive(1, &first).unwrap();
    assert!(output.application_data.is_empty());
    let failed = b.instrumentation_snapshot();
    assert!(failed.bad);
    assert!(failed.wrapper_receive_safety.is_none());
    assert_eq!(failed.wrapper_receive_sequence, 0);

    let valid = protected_object(
        &config,
        &direction.wrapper,
        0,
        config.protocol.data_tag,
        b"still expected",
    );
    let later = encrypt_record(&direction.lower, 1, &valid, &config.protocol).unwrap();
    let recovered = b.epoch_receive(2, &later).unwrap();
    assert_eq!(recovered.application_data, vec![b"still expected".to_vec()]);
}

#[test]
fn sender_backpressure_is_atomic_but_still_emits_the_live_schedule() {
    let mut config = session(128, 128, &[]);
    config.protocol.max_sender_plaintext_buffer =
        config.protocol.max_inner_ciphertext() + config.protocol.l_in;
    let (mut a, _, _) = endpoints(&config);
    let (mut idle_control, _, _) = endpoints(&config);

    let oversized = vec![0x41; config.protocol.l_max + 1];
    let output = a.epoch_send(1, ApplicationInput::Data(oversized)).unwrap();
    let control = idle_control
        .epoch_send(1, ApplicationInput::NoData)
        .unwrap();
    assert_eq!(
        output.input_disposition,
        InputDisposition::DataBackpressured
    );
    assert_eq!(output.bytes.len(), 128);
    assert_eq!(output.bytes, control.bytes);
    let after = a.instrumentation_snapshot();
    let control_after = idle_control.instrumentation_snapshot();
    assert_eq!(
        after.wrapper_send_sequence,
        control_after.wrapper_send_sequence
    );
    assert_eq!(
        after.pending_lower_plaintext_bytes,
        control_after.pending_lower_plaintext_bytes
    );
    assert!(!after.bad);
}

#[test]
fn backpressured_fin_can_be_retried_after_the_queue_drains() {
    let mut config = session(1, 1, &[]);
    config.protocol.max_sender_plaintext_buffer =
        config.protocol.max_inner_ciphertext() + config.protocol.l_in;
    config.schedule.gamma_a = ByteSchedule::Sequence {
        bytes: vec![1, 1, 100, 1],
        repeat: false,
    };
    config.max_epochs = 4;
    let (mut a, _, _) = endpoints(&config);

    a.epoch_send(1, ApplicationInput::Data(Vec::new())).unwrap();
    a.epoch_send(2, ApplicationInput::Data(vec![0x41; config.protocol.l_max]))
        .unwrap();
    let sequence_before_close = a.instrumentation_snapshot().wrapper_send_sequence;

    let rejected = a.epoch_send(3, ApplicationInput::CloseRequest).unwrap();
    assert_eq!(
        rejected.input_disposition,
        InputDisposition::CloseBackpressured
    );
    assert_eq!(rejected.bytes.len(), 100);
    assert_eq!(
        a.instrumentation_snapshot().write_close_state,
        WriteCloseState::Open
    );
    assert_eq!(
        a.instrumentation_snapshot().wrapper_send_sequence,
        sequence_before_close
    );

    let accepted = a.epoch_send(4, ApplicationInput::CloseRequest).unwrap();
    assert_eq!(accepted.input_disposition, InputDisposition::CloseQueued);
    assert_eq!(accepted.bytes.len(), 1);
    assert_eq!(
        a.instrumentation_snapshot().write_close_state,
        WriteCloseState::FinQueued
    );
}

#[test]
fn partial_length_prefix_is_covered_by_incomplete_epoch_bound() {
    let mut config = session(128, 128, &[]);
    config.protocol.max_incomplete_epochs = 3;
    let (_, mut b, keys) = endpoints(&config);
    let direction = &keys.a_to_b;

    let fragment = encrypt_record(&direction.lower, 0, &[0, 0], &config.protocol).unwrap();
    let _ = b.epoch_receive(1, &fragment).unwrap();
    assert_eq!(b.instrumentation_snapshot().incomplete_wrapper_epochs, 1);
    let _ = b.epoch_receive(2, &[]).unwrap();
    assert_eq!(b.instrumentation_snapshot().incomplete_wrapper_epochs, 2);
    let _ = b.epoch_receive(3, &[]).unwrap();
    assert!(matches!(
        b.instrumentation_snapshot().wrapper_receive_safety,
        Some(WrapperReceiveSafetyState::IncompleteObjectEpochLimit {
            declared: None,
            buffered: 2,
            epochs: 3,
        })
    ));
    assert_eq!(b.instrumentation_snapshot().wrapper_receive_buffer_bytes, 0);
    assert_eq!(b.instrumentation_snapshot().incomplete_wrapper_epochs, 0);

    let later = encrypt_record(&direction.lower, 1, &[0, 0], &config.protocol).unwrap();
    let _ = b.epoch_receive(4, &later).unwrap();
    let quarantined = b.instrumentation_snapshot();
    assert_eq!(quarantined.wrapper_receive_buffer_bytes, 0);
    assert_eq!(quarantined.incomplete_wrapper_epochs, 0);
    assert_eq!(quarantined.wrapper_receive_sequence, 0);
    assert!(!quarantined.lower_receive_failed);
}

#[test]
fn complete_coalesced_objects_are_parsed_before_residual_buffer_limit() {
    let mut config = session(128, 128, &[]);
    config.protocol.max_wrapper_buffer =
        config.protocol.max_inner_ciphertext() + config.protocol.l_in;
    let (_, mut b, keys) = endpoints(&config);
    let direction = &keys.a_to_b;
    let first_payload = vec![0x31; config.protocol.l_max];
    let second_payload = vec![0x32; config.protocol.l_max];
    let mut lower_plaintext = protected_object(
        &config,
        &direction.wrapper,
        0,
        config.protocol.data_tag,
        &first_payload,
    );
    lower_plaintext.extend(protected_object(
        &config,
        &direction.wrapper,
        1,
        config.protocol.data_tag,
        &second_payload,
    ));
    assert!(lower_plaintext.len() > config.protocol.max_wrapper_buffer);
    assert!(lower_plaintext.len() <= config.protocol.b_rec);

    let record = encrypt_record(&direction.lower, 0, &lower_plaintext, &config.protocol).unwrap();
    let received = b.epoch_receive(1, &record).unwrap();
    assert_eq!(
        received.application_data,
        vec![first_payload, second_payload]
    );
    let snapshot = b.instrumentation_snapshot();
    assert!(snapshot.wrapper_receive_safety.is_none());
    assert_eq!(snapshot.wrapper_receive_buffer_bytes, 0);
    assert_eq!(snapshot.wrapper_receive_sequence, 2);
}

#[test]
fn receive_ciphertext_input_cap_is_checked_before_lower_copying() {
    let mut config = session(128, 128, &[]);
    config.protocol.max_receive_ciphertext_per_call = config.protocol.b_rec + config.protocol.c_enc;
    let (_, mut b, _) = endpoints(&config);
    let attempted = config.protocol.max_receive_ciphertext_per_call + 1;

    let received = b.epoch_receive(1, &vec![0x55; attempted]).unwrap();
    assert!(received.application_data.is_empty());
    let snapshot = b.instrumentation_snapshot();
    assert!(snapshot.bad);
    assert!(matches!(
        snapshot.wrapper_receive_safety,
        Some(WrapperReceiveSafetyState::CiphertextInputLimitExceeded {
            attempted: actual,
            maximum
        }) if actual == attempted && maximum == config.protocol.max_receive_ciphertext_per_call
    ));
    assert_eq!(snapshot.lower_receive_record, 0);
    assert_eq!(snapshot.buffered_lower_ciphertext_bytes, 0);
    assert_eq!(snapshot.wrapper_receive_buffer_bytes, 0);
}

#[test]
fn later_lower_failure_in_same_call_suppresses_earlier_valid_plaintext() {
    let config = session(128, 128, &[]);
    let (_, mut b, keys) = endpoints(&config);
    let direction = &keys.a_to_b;
    let protected = protected_object(
        &config,
        &direction.wrapper,
        0,
        config.protocol.data_tag,
        b"must not escape",
    );
    let mut stream = encrypt_record(&direction.lower, 0, &protected, &config.protocol).unwrap();
    let mut corrupt =
        encrypt_record(&direction.lower, 1, b"later record", &config.protocol).unwrap();
    *corrupt.last_mut().unwrap() ^= 1;
    stream.extend(corrupt);

    let received = b.epoch_receive(1, &stream).unwrap();
    assert!(received.application_data.is_empty());
    let snapshot = b.instrumentation_snapshot();
    assert!(snapshot.lower_receive_failed);
    assert!(snapshot.bad);
    assert_eq!(snapshot.wrapper_receive_sequence, 0);
}

#[test]
fn endpoint_operations_reject_zero_duplicate_and_skipped_epochs() {
    let config = session(128, 128, &[]);
    let (mut a, mut b, _) = endpoints(&config);
    assert!(matches!(
        a.epoch_send(0, ApplicationInput::NoData),
        Err(bd_fep::endpoint::EndpointError::InvalidEpochCall {
            operation: "send",
            expected: 1,
            actual: 0
        })
    ));
    a.epoch_send(1, ApplicationInput::NoData).unwrap();
    assert!(matches!(
        a.epoch_send(1, ApplicationInput::NoData),
        Err(bd_fep::endpoint::EndpointError::InvalidEpochCall {
            operation: "send",
            expected: 2,
            actual: 1
        })
    ));
    assert!(matches!(
        b.epoch_receive(2, &[]),
        Err(bd_fep::endpoint::EndpointError::InvalidEpochCall {
            operation: "receive",
            expected: 1,
            actual: 2
        })
    ));
}
