//! Measurement only: times, on the chip and away from the USB link, the
//! software the token runs for AES-GCM and ML-DSA, split into the parts an
//! engine could take over.

use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ml_dsa::signature::rand_core::{TryCryptoRng, TryRng};
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};

/// Fills with a counter run through SHAKE: varied, repeatable randomness for
/// signing, so that the number of attempts a signature takes varies.
struct Counter(u64);

impl TryRng for Counter {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0 += 1;
        let mut hasher = Shake256::default();
        hasher.update(&self.0.to_le_bytes());
        hasher.finalize_xof().read(dst);
        Ok(())
    }
}

impl TryCryptoRng for Counter {}

/// Runs `f` `n` times and logs the time each run took on average.
fn each(what: &str, n: u32, mut f: impl FnMut()) -> Duration {
    let start = Instant::now();
    for _ in 0..n {
        f();
    }
    let each = start.elapsed() / n;
    log::info!("SOFT {what}: {each:?} each ({n} runs)");
    each
}

fn aes() {
    let key = [0x42u8; 32];
    let nonce = Nonce::from([7u8; 12]);
    each("AES-256-GCM key schedule", 200, || {
        core::hint::black_box(Aes256Gcm::new_from_slice(&key).unwrap());
    });
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    let encrypt = |msg: &[u8], aad: &[u8]| {
        core::hint::black_box(cipher.encrypt(&nonce, Payload { msg, aad }).unwrap());
    };
    let bytes = vec![0x5au8; 12 * 1024];
    let fixed = each("GCM, nothing to encrypt", 200, || encrypt(&[], &[]));
    for len in [64, 1024, 12 * 1024] {
        each(&format!("GCM encrypt {len} bytes"), 20, || {
            encrypt(&bytes[..len], &[])
        });
    }
    // GHASH alone: associated data is hashed but not encrypted.
    let ghash = each("GCM, 12 KiB of associated data only", 20, || {
        encrypt(&[], &bytes)
    });
    let whole = each("GCM encrypt 12 KiB, again", 20, || encrypt(&bytes, &[]));
    let ghash = ghash.saturating_sub(fixed);
    let ctr = whole.saturating_sub(fixed).saturating_sub(ghash);
    log::info!("SOFT GCM over 12 KiB: GHASH {ghash:?}, AES-CTR {ctr:?}, fixed {fixed:?}");
}

fn ml_dsa_for<P: MlDsaParams>(name: &str) {
    let seed = ml_dsa::Seed::try_from(&[0x24u8; 32][..]).unwrap();
    each(&format!("{name} key expansion from the seed"), 5, || {
        core::hint::black_box(ml_dsa::SigningKey::<P>::from_seed(&seed).expanded_key());
    });
    let key = ml_dsa::SigningKey::<P>::from_seed(&seed);
    let expanded = key.expanded_key();
    each(
        &format!("{name} public key from the expanded key"),
        5,
        || {
            core::hint::black_box(expanded.verifying_key().encode());
        },
    );
    let mu = [0x33u8; 64];
    let mut rng = Counter(0);
    let mut times = Vec::new();
    for _ in 0..20 {
        let start = Instant::now();
        let signature = expanded.sign_mu_randomized(&mu.into(), &mut rng);
        times.push(start.elapsed());
        assert!(signature.is_ok());
    }
    times.sort();
    let mean = times.iter().sum::<Duration>() / times.len() as u32;
    log::info!(
        "SOFT {name} sign, expanded key: min {:?} median {:?} mean {mean:?} max {:?} (20 runs)",
        times[0],
        times[times.len() / 2],
        times[times.len() - 1]
    );
}

fn shake() {
    let data = vec![0xa5u8; 16 * 1024];
    each("SHAKE256 absorb 16 KiB", 10, || {
        let mut hasher = Shake256::default();
        hasher.update(&data);
        let mut out = [0u8; 64];
        hasher.finalize_xof().read(&mut out);
        core::hint::black_box(out);
    });
    let mut out = vec![0u8; 16 * 1024];
    each("SHAKE128 squeeze 16 KiB", 10, || {
        let mut hasher = Shake128::default();
        hasher.update(&[1, 2, 3]);
        hasher.finalize_xof().read(&mut out);
        core::hint::black_box(&out);
    });
}

pub fn run() {
    crate::aes_engine::bench::run();
    log::info!("SOFT start");
    aes();
    shake();
    ml_dsa_for::<MlDsa44>("ML-DSA-44");
    ml_dsa_for::<MlDsa65>("ML-DSA-65");
    ml_dsa_for::<MlDsa87>("ML-DSA-87");
    log::info!("SOFT done");
}
