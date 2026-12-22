use bd_fep::{
    ApplicationInput, Endpoint, EndpointId, KeyMaterial,
    config::SessionConfig,
    coordinator::{EpochCoordinator, EpochInput},
    crypto::{aead_decrypt, aead_encrypt},
    lower::{LowerReceiver, encrypt_record},
    mitm::BidirectionalMitmConfig,
};
use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};

fn cryptographic_primitives(c: &mut Criterion) {
    let config = SessionConfig::default();
    let keys = KeyMaterial::deterministic(7);
    let key = keys.a_to_b.wrapper;
    let plaintext = vec![0x42; 1024];
    let ciphertext = aead_encrypt(&key, 0, &plaintext).unwrap();

    let mut group = c.benchmark_group("cryptography");
    group.throughput(Throughput::Bytes(plaintext.len() as u64));
    group.bench_function("wrapper_aes256gcm_encrypt_1024", |b| {
        b.iter(|| aead_encrypt(&key, 0, std::hint::black_box(&plaintext)).unwrap())
    });
    group.bench_function("wrapper_aes256gcm_decrypt_1024", |b| {
        b.iter(|| aead_decrypt(&key, 0, std::hint::black_box(&ciphertext)).unwrap())
    });

    let lower_plaintext = vec![0x51; config.protocol.b_rec];
    let record = encrypt_record(&keys.a_to_b.lower, 0, &lower_plaintext, &config.protocol).unwrap();
    group.throughput(Throughput::Bytes(lower_plaintext.len() as u64));
    group.bench_function("lower_encrypt_record_4096", |b| {
        b.iter(|| {
            encrypt_record(
                &keys.a_to_b.lower,
                0,
                std::hint::black_box(&lower_plaintext),
                &config.protocol,
            )
            .unwrap()
        })
    });
    group.bench_function("lower_receive_record_4096", |b| {
        b.iter_batched(
            || LowerReceiver::new(keys.a_to_b.lower, config.protocol.clone()).unwrap(),
            |mut receiver| receiver.receive(std::hint::black_box(&record)),
            BatchSize::SmallInput,
        )
    });
    group.finish();
}

fn state_machine_operations(c: &mut Criterion) {
    let config = SessionConfig::default();
    let keys = KeyMaterial::deterministic(11);
    let data = vec![0x61; 600];

    c.bench_function("endpoint/epoch_send_600", |b| {
        b.iter_batched(
            || Endpoint::initialize(EndpointId::A, &config, &keys, [0xa5; 32]).unwrap(),
            |mut endpoint| {
                endpoint
                    .epoch_send(1, ApplicationInput::Data(data.clone()))
                    .unwrap()
            },
            BatchSize::SmallInput,
        )
    });

    c.bench_function("coordinator/full_duplex_identity_epoch", |b| {
        b.iter_batched(
            || EpochCoordinator::new(config.clone(), BidirectionalMitmConfig::default()).unwrap(),
            |mut coordinator| {
                coordinator
                    .run_epoch(EpochInput::new(
                        ApplicationInput::Data(vec![0x41; 600]),
                        ApplicationInput::Data(vec![0x42; 500]),
                    ))
                    .unwrap()
            },
            BatchSize::SmallInput,
        )
    });
}

criterion_group!(benches, cryptographic_primitives, state_machine_operations);
criterion_main!(benches);
