use std::hint::black_box;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use hpke::rand_core::{Infallible, TryCryptoRng, TryRng};
use wcp_core::{
    ENC_LEN, Envelope, HEADER_LEN, KeyPair, TAG_LEN, export, info, open, open_inout,
    seal_inout_with_rng, seal_with_rng,
};
#[cfg(feature = "alloc")]
use wcp_core::{export_authenticated, open_capped, open_exact, open_owned};

// deterministic rng for repeatable benchmarks.
struct Fixed {
    bytes: [u8; 32],
    pos: usize,
}

impl Fixed {
    fn new() -> Self {
        Self {
            bytes: [0x42; 32],
            pos: 0,
        }
    }

    fn reset(&mut self) {
        self.pos = 0;
    }
}

impl TryRng for Fixed {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for b in dest {
            *b = self.bytes[self.pos % self.bytes.len()];
            self.pos += 1;
        }
        Ok(())
    }
}

impl TryCryptoRng for Fixed {}

const IKM: &[u8] = b"bench ikm bench ikm bench ikm 0123";
const PAYLOAD: &[u8] = b"the quick brown fox jumps over the lazy dog";
const AAD: &[u8] = b"bench aad";
const EXPORT_CTX: &[u8] = b"bench export";

fn suite(c: &mut Criterion) {
    let mut group = c.benchmark_group("default");

    let keys = KeyPair::from_ikm(IKM).unwrap();
    let info = info(b"bench", b"context").unwrap();
    let mut rng = Fixed::new();

    group.bench_function("keypair_from_ikm", |b| {
        b.iter(|| KeyPair::from_ikm(black_box(IKM)).unwrap())
    });

    let seed = [0x5a; 64];
    group.bench_function("private_from_seed", |b| {
        b.iter(|| wcp_core::PrivateKey::from_seed(black_box(&seed)).unwrap())
    });

    group.bench_function("seal_with_rng", |b| {
        b.iter(|| {
            rng.reset();
            seal_with_rng(
                black_box(&info),
                black_box(keys.public()),
                black_box(PAYLOAD),
                black_box(AAD),
                &mut rng,
            )
            .unwrap()
        })
    });

    rng.reset();
    let sealed = seal_with_rng(&info, keys.public(), PAYLOAD, AAD, &mut rng).unwrap();

    group.bench_function("open", |b| {
        b.iter(|| {
            open(
                black_box(&info),
                keys.private(),
                black_box(&sealed),
                black_box(AAD),
            )
            .unwrap()
        })
    });

    let mut exported = [0u8; 32];
    group.bench_function("export", |b| {
        b.iter(|| {
            export(
                black_box(&info),
                keys.private(),
                black_box(&sealed),
                black_box(EXPORT_CTX),
                &mut exported,
            )
            .unwrap()
        })
    });

    let mut aad_buf = [0u8; HEADER_LEN + AAD.len()];
    let mut env_buf = [0u8; HEADER_LEN + ENC_LEN + PAYLOAD.len() + TAG_LEN];
    group.bench_function("seal_inout_with_rng", |b| {
        b.iter(|| {
            rng.reset();
            seal_inout_with_rng(
                black_box(&info),
                keys.public(),
                black_box(PAYLOAD),
                black_box(AAD),
                &mut aad_buf,
                &mut env_buf,
                &mut rng,
            )
            .unwrap()
        })
    });

    // make sure the buffer holds a valid envelope even when run in isolation.
    rng.reset();
    seal_inout_with_rng(
        &info,
        keys.public(),
        PAYLOAD,
        AAD,
        &mut aad_buf,
        &mut env_buf,
        &mut rng,
    )
    .unwrap();

    let mut aad_buf2 = [0u8; HEADER_LEN + AAD.len()];
    let mut pt_buf = [0u8; PAYLOAD.len()];
    group.bench_function("open_inout", |b| {
        b.iter(|| {
            open_inout(
                black_box(&info),
                keys.private(),
                black_box(&env_buf),
                black_box(AAD),
                &mut aad_buf2,
                &mut pt_buf,
            )
            .unwrap()
        })
    });

    group.finish();
}

const SIZES: &[usize] = &[0, 16, 1024, 65536, 1048576];

// payload-size sweep: separates the fixed per-envelope kem cost from the
// per-byte aead cost.
fn size(c: &mut Criterion) {
    let mut group = c.benchmark_group("size");

    let keys = KeyPair::from_ikm(IKM).unwrap();
    let info = info(b"bench", b"context").unwrap();
    let mut rng = Fixed::new();

    for &n in SIZES {
        let payload = vec![0xa5u8; n];
        group.throughput(Throughput::Bytes(n as u64));

        group.bench_function(format!("seal_with_rng/{n}"), |b| {
            b.iter(|| {
                rng.reset();
                seal_with_rng(
                    black_box(&info),
                    black_box(keys.public()),
                    black_box(&payload),
                    black_box(AAD),
                    &mut rng,
                )
                .unwrap()
            })
        });

        rng.reset();
        let sealed = seal_with_rng(&info, keys.public(), &payload, AAD, &mut rng).unwrap();

        group.bench_function(format!("open/{n}"), |b| {
            b.iter(|| {
                open(
                    black_box(&info),
                    keys.private(),
                    black_box(&sealed),
                    black_box(AAD),
                )
                .unwrap()
            })
        });

        #[cfg(feature = "alloc")]
        {
            group.bench_function(format!("open_owned/{n}"), |b| {
                b.iter(|| {
                    open_owned(
                        black_box(&info),
                        keys.private(),
                        black_box(&sealed),
                        black_box(AAD),
                    )
                    .unwrap()
                })
            });

            group.bench_function(format!("open_capped/{n}"), |b| {
                b.iter(|| {
                    open_capped(
                        black_box(&info),
                        keys.private(),
                        black_box(&sealed),
                        black_box(AAD),
                        black_box(n),
                    )
                    .unwrap()
                })
            });

            group.bench_function(format!("open_exact/{n}"), |b| {
                b.iter(|| {
                    open_exact(
                        black_box(&info),
                        keys.private(),
                        black_box(&sealed),
                        black_box(AAD),
                        black_box(n),
                    )
                    .unwrap()
                })
            });
        }

        // buffers are allocated once per size, outside the timed loop.
        let mut aad_buf = vec![0u8; HEADER_LEN + AAD.len()];
        let mut env_buf = vec![0u8; HEADER_LEN + ENC_LEN + n + TAG_LEN];
        group.bench_function(format!("seal_inout_with_rng/{n}"), |b| {
            b.iter(|| {
                rng.reset();
                seal_inout_with_rng(
                    black_box(&info),
                    keys.public(),
                    black_box(&payload),
                    black_box(AAD),
                    &mut aad_buf,
                    &mut env_buf,
                    &mut rng,
                )
                .unwrap()
            })
        });

        // make sure env_buf holds a valid envelope for open_inout.
        rng.reset();
        seal_inout_with_rng(
            &info,
            keys.public(),
            &payload,
            AAD,
            &mut aad_buf,
            &mut env_buf,
            &mut rng,
        )
        .unwrap();

        let mut aad_buf2 = vec![0u8; HEADER_LEN + AAD.len()];
        let mut pt_buf = vec![0u8; n];
        group.bench_function(format!("open_inout/{n}"), |b| {
            b.iter(|| {
                open_inout(
                    black_box(&info),
                    keys.private(),
                    black_box(&env_buf),
                    black_box(AAD),
                    &mut aad_buf2,
                    &mut pt_buf,
                )
                .unwrap()
            })
        });

        // parsing frames the envelope without touching the payload, so the
        // cost should stay flat as n grows: measured per envelope.
        group.throughput(Throughput::Elements(1));
        group.bench_function(format!("parse/{n}"), |b| {
            b.iter(|| Envelope::parse(black_box(&sealed)).unwrap())
        });

        // export derives a fixed-size secret from the encapsulated key, so
        // its cost stays flat as n grows; export_authenticated also opens,
        // so it grows with n. both are measured per envelope.
        let mut exported = [0u8; 32];
        group.bench_function(format!("export/{n}"), |b| {
            b.iter(|| {
                export(
                    black_box(&info),
                    keys.private(),
                    black_box(&sealed),
                    black_box(EXPORT_CTX),
                    &mut exported,
                )
                .unwrap()
            })
        });

        #[cfg(feature = "alloc")]
        {
            // export_authenticated opens with an empty aad, so it needs an
            // envelope sealed with one.
            rng.reset();
            let sealed_no_aad =
                seal_with_rng(&info, keys.public(), &payload, b"", &mut rng).unwrap();
            let mut exported_auth = [0u8; 32];
            group.bench_function(format!("export_authenticated/{n}"), |b| {
                b.iter(|| {
                    export_authenticated(
                        black_box(&info),
                        keys.private(),
                        black_box(&sealed_no_aad),
                        black_box(EXPORT_CTX),
                        &mut exported_auth,
                    )
                    .unwrap()
                })
            });
        }
    }

    group.finish();
}

#[cfg(feature = "hybrid")]
fn hybrid(c: &mut Criterion) {
    use wcp_core::hybrid;

    let mut group = c.benchmark_group("hybrid");
    let keys = hybrid::KeyPair::from_ikm(IKM).unwrap();
    let info = info(b"bench", b"context").unwrap();
    let mut rng = Fixed::new();

    group.bench_function("keypair_from_ikm", |b| {
        b.iter(|| hybrid::KeyPair::from_ikm(black_box(IKM)).unwrap())
    });

    group.bench_function("seal_with_rng", |b| {
        b.iter(|| {
            rng.reset();
            hybrid::seal_with_rng(
                black_box(&info),
                black_box(keys.public()),
                black_box(PAYLOAD),
                black_box(AAD),
                &mut rng,
            )
            .unwrap()
        })
    });

    rng.reset();
    let sealed = hybrid::seal_with_rng(&info, keys.public(), PAYLOAD, AAD, &mut rng).unwrap();
    group.bench_function("open", |b| {
        b.iter(|| {
            hybrid::open(
                black_box(&info),
                keys.private(),
                black_box(&sealed),
                black_box(AAD),
            )
            .unwrap()
        })
    });

    group.finish();
}

// armor is optional; the group is empty when the feature is off.
fn armor(c: &mut Criterion) {
    #[cfg(feature = "armor")]
    {
        use wcp_core::armor::{armor_into, armor_len, dearmor_into, max_decoded_len};

        // line-boundary sizes: every base64 quad and 64-column line edge.
        const ARMOR_SIZES: &[usize] = &[0, 1, 2, 3, 47, 48, 49, 63, 64, 65, 192, 1024, 65536];

        let mut group = c.benchmark_group("armor");
        for &n in ARMOR_SIZES {
            let data = vec![0xa5u8; n];
            let mut text = vec![0u8; armor_len(n)];
            let tn = armor_into(&data, &mut text).unwrap();
            text.truncate(tn);

            let mut text_buf = vec![0u8; armor_len(n)];
            let mut out = vec![0u8; max_decoded_len(tn)];

            group.throughput(Throughput::Bytes(n as u64));

            group.bench_function(format!("armor_into/{n}"), |b| {
                b.iter(|| armor_into(black_box(&data), black_box(text_buf.as_mut_slice())).unwrap())
            });

            group.bench_function(format!("dearmor_into/{n}"), |b| {
                b.iter(|| dearmor_into(black_box(&text), black_box(out.as_mut_slice())).unwrap())
            });
        }
        group.finish();
    }
    #[cfg(not(feature = "armor"))]
    let _ = c;
}

// text is optional; the group is empty when the feature is off.
fn text(c: &mut Criterion) {
    #[cfg(feature = "text")]
    {
        use wcp_core::{PrivateKey, PublicKey};

        let mut group = c.benchmark_group("text");
        let keys = KeyPair::from_ikm(IKM).unwrap();
        let public_text = keys.public().to_text();
        let private_text = keys.private().to_text();

        group.throughput(Throughput::Bytes(public_text.len() as u64));
        group.bench_function("public_to_text", |b| {
            b.iter(|| black_box(keys.public()).to_text())
        });
        group.bench_function("public_from_text", |b| {
            b.iter(|| PublicKey::from_text(black_box(&public_text)).unwrap())
        });

        group.throughput(Throughput::Bytes(private_text.len() as u64));
        group.bench_function("private_to_text", |b| {
            b.iter(|| black_box(keys.private()).to_text())
        });
        group.bench_function("private_from_text", |b| {
            b.iter(|| PrivateKey::from_text(black_box(&private_text)).unwrap())
        });

        group.finish();
    }
    #[cfg(not(feature = "text"))]
    let _ = c;
}

#[cfg(feature = "hybrid")]
criterion_group!(benches, suite, size, armor, text, hybrid);
#[cfg(not(feature = "hybrid"))]
criterion_group!(benches, suite, size, armor, text);
criterion_main!(benches);
