//! Whether the time the token takes depends on its secrets, measured with the
//! method of dudect (Reparaz, Balasch and Verbauwhede, "Dude, is my code
//! constant time?", 2017): many runs of one operation on two classes of
//! input, in random order, timed one by one, then Welch's t-test between the
//! two classes' times, over all of them and over those below several
//! percentiles. A |t| above [`THRESHOLD`] says the classes take different
//! times.
//!
//! What is measured, each on the platform's engines and in software:
//!
//! - the PIN check: a PIN wrong in its first byte against one wrong in its
//!   last, and a random wrong PIN against one right in all but its last byte;
//!   the right PIN against a wrong one is measured too, but differs by
//!   design, since the answer says which it was;
//! - ECDSA signing on P-384 and P-521: key A against key B, each with random
//!   digests, so that only the private key differs; and, on the engine, the
//!   multiplication of the base point by the nonce, the one secret ECDSA
//!   gives the engine: a fixed nonce against random ones, one fixed nonce
//!   against another, few bits set against many, and a short nonce against
//!   a random one;
//! - RSA-3072 PKCS#1 v1.5 signing, blinded, on the engine only: key A
//!   against keys B and C, each with random messages;
//! - AES-256-GCM decryption: a tag wrong in its first byte against one wrong
//!   in its last.
//!
//! The PIN check here is the record's check alone, which raises no counter;
//! `scripts/timing.py` measures logins, signing and decryption through the
//! link. The board runs this in its `timing` image, with the cycle counter.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::KeyKind;
use crate::crypto;
use crate::ecdsa_engine;
use crate::engine_check::{Inputs, RSA_3072};
use crate::objects;
use crate::rsa_engine::{self, Blinding, ModExp, NoEngine};
use baohsm_proto::message::Role;

use crate::token::PinRecord;
use crate::tries::Tally;

/// |t| above which two classes are taken to differ: dudect's threshold.
pub const THRESHOLD: f64 = 4.5;

/// A clock that counts up, in any unit, for timing one operation.
pub trait Clock {
    fn now(&mut self) -> u64;
}

/// How many timed runs of each kind, split at random between the two classes.
#[derive(Clone, Copy, Debug)]
pub struct Rounds {
    pub pin: usize,
    pub aes: usize,
    pub ecdsa: usize,
    pub nonce: usize,
    pub rsa: usize,
}

/// One comparison between two classes of input.
#[derive(Clone, Debug)]
pub struct Measurement {
    /// What was compared, and on what.
    pub name: String,
    /// How many runs of each class were timed.
    pub counts: [usize; 2],
    /// Each class's mean time, in the clock's unit.
    pub means: [f64; 2],
    /// Each class's standard deviation, in the clock's unit.
    pub sds: [f64; 2],
    /// Welch's t at the percentile where |t| was largest.
    pub t: f64,
    /// Why the classes differ by design, when they do.
    pub expected: Option<&'static str>,
}

impl Measurement {
    /// Whether the classes took different times when they should not have.
    pub fn leaks(&self) -> bool {
        self.expected.is_none() && self.t.abs() > THRESHOLD
    }
}

/// Runs that are timed but left out, while caches and the engines warm up.
const WARM_UP: usize = 16;

/// Two more RSA-3072 test keys, made with OpenSSL for this: the primes one
/// after the other.
const RSA_3072_B: &str = include_str!("timing_rsa_b.hex");
const RSA_3072_C: &str = include_str!("timing_rsa_c.hex");

fn unhex(hex: &str) -> Zeroizing<Vec<u8>> {
    let hex: Vec<u8> = hex.bytes().filter(u8::is_ascii_hexdigit).collect();
    Zeroizing::new(
        hex.chunks(2)
            .map(|pair| {
                u8::from_str_radix(core::str::from_utf8(pair).expect("ascii"), 16).expect("hex")
            })
            .collect(),
    )
}

/// Times `rounds` runs of `run`, each given a class at random, and compares
/// the classes. `run` prepares its input, then times only the operation.
fn measure(
    name: String,
    rounds: usize,
    inputs: &mut Inputs,
    clock: &mut dyn Clock,
    expected: Option<&'static str>,
    run: &mut dyn FnMut(usize, &mut Inputs, &mut dyn Clock) -> u64,
) -> Measurement {
    let mut samples = Vec::with_capacity(rounds);
    for round in 0..rounds + WARM_UP {
        let class = inputs.below(2);
        let took = run(class, inputs, clock);
        if round >= WARM_UP {
            samples.push((class, took));
        }
    }
    let (counts, means, sds, t) = analyse(&samples);
    Measurement {
        name,
        counts,
        means,
        sds,
        t,
        expected,
    }
}

/// Times one call of `op`.
fn time<T>(clock: &mut dyn Clock, op: impl FnOnce() -> T) -> u64 {
    let start = clock.now();
    let result = op();
    let took = clock.now().wrapping_sub(start);
    drop(core::hint::black_box(result));
    took
}

/// The percentiles below which the t-test is also run, as dudect does, so
/// that rare long runs (interrupts, other work) do not hide a difference.
const CROPS: [f64; 6] = [1.0, 0.99, 0.95, 0.9, 0.75, 0.5];

/// The counts, means and standard deviations of each class over every
/// sample, and the t of largest magnitude over [`CROPS`].
pub fn analyse(samples: &[(usize, u64)]) -> ([usize; 2], [f64; 2], [f64; 2], f64) {
    let mut sorted: Vec<u64> = samples.iter().map(|&(_, took)| took).collect();
    sorted.sort_unstable();
    let (counts, means, sds, _) = welch(samples, u64::MAX);
    let mut worst = 0.0f64;
    for crop in CROPS {
        if sorted.is_empty() {
            break;
        }
        let index = ((sorted.len() - 1) as f64 * crop) as usize;
        let (_, _, _, t) = welch(samples, sorted[index]);
        if t.abs() > worst.abs() {
            worst = t;
        }
    }
    (counts, means, sds, worst)
}

/// Welch's t between the classes, over the samples no longer than `limit`,
/// with each class's count, mean and standard deviation.
fn welch(samples: &[(usize, u64)], limit: u64) -> ([usize; 2], [f64; 2], [f64; 2], f64) {
    let mut n = [0usize; 2];
    let mut mean = [0f64; 2];
    let mut m2 = [0f64; 2];
    for &(class, took) in samples {
        if took > limit {
            continue;
        }
        // Welford's running mean and sum of squared differences.
        n[class] += 1;
        let x = took as f64;
        let delta = x - mean[class];
        mean[class] += delta / n[class] as f64;
        m2[class] += delta * (x - mean[class]);
    }
    if n[0] < 2 || n[1] < 2 {
        return (n, mean, [0.0; 2], 0.0);
    }
    let var = [m2[0] / (n[0] - 1) as f64, m2[1] / (n[1] - 1) as f64];
    let sd = [sqrt(var[0]), sqrt(var[1])];
    let se = sqrt(var[0] / n[0] as f64 + var[1] / n[1] as f64);
    let t = if se > 0.0 {
        (mean[0] - mean[1]) / se
    } else if mean[0] == mean[1] {
        0.0
    } else {
        f64::INFINITY.copysign(mean[0] - mean[1])
    };
    (n, mean, sd, t)
}

/// A square root by Newton's method, as core has none.
fn sqrt(x: f64) -> f64 {
    if x <= 0.0 || !x.is_finite() {
        return if x == 0.0 { 0.0 } else { x.max(0.0) };
    }
    let mut guess = if x > 1.0 { x / 2.0 } else { 1.0 };
    for _ in 0..64 {
        let next = (guess + x / guess) / 2.0;
        if (next - guess).abs() <= guess * 1e-15 {
            return next;
        }
        guess = next;
    }
    guess
}

/// Measures everything, on `engine`'s engines and in software, logging a
/// line for each comparison.
pub fn run<E: rsa::rand_core::TryCryptoRng + ModExp + ?Sized>(
    engine: &mut E,
    clock: &mut dyn Clock,
    rounds: Rounds,
    log: &mut dyn FnMut(core::fmt::Arguments<'_>),
) -> Vec<Measurement> {
    let mut seed = [0; 32];
    if engine.try_fill_bytes(&mut seed).is_err() {
        log(format_args!("no randomness for a seed; using zeros"));
    }
    let mut inputs = Inputs::new(&seed);
    let mut found = Vec::new();
    let mut note = |m: Measurement, log: &mut dyn FnMut(core::fmt::Arguments<'_>)| {
        log(format_args!(
            "{}: {} and {} runs, means {:.0} and {:.0}, sd {:.0} and {:.0}, t {:.2}{}",
            m.name,
            m.counts[0],
            m.counts[1],
            m.means[0],
            m.means[1],
            m.sds[0],
            m.sds[1],
            m.t,
            match (m.leaks(), m.expected) {
                (true, _) => " LEAK",
                (false, Some(_)) => " (differs by design)",
                (false, None) => "",
            }
        ));
        found.push(m);
    };

    for m in pins(&mut inputs, clock, rounds.pin) {
        note(m, log);
    }
    for (path, on_engine) in [("engine", true), ("software", false)] {
        if on_engine && !engine.has_aes_ctr() {
            log(format_args!("AES-GCM on the engine: no engine"));
        } else {
            let m = if on_engine {
                aes_gcm(engine, path, &mut inputs, clock, rounds.aes)
            } else {
                aes_gcm(&mut NoEngine, path, &mut inputs, clock, rounds.aes)
            };
            note(m, log);
        }
        for kind in [KeyKind::EcP384, KeyKind::EcP521] {
            if on_engine && !engine.has_base_mul(kind) {
                log(format_args!("{kind:?} on the engine: no engine"));
                continue;
            }
            let m = if on_engine {
                ecdsa(engine, kind, path, &mut inputs, clock, rounds.ecdsa)
            } else {
                ecdsa(&mut NoEngine, kind, path, &mut inputs, clock, rounds.ecdsa)
            };
            note(m, log);
            if on_engine {
                for m in nonce(engine, kind, &mut inputs, clock, rounds.nonce) {
                    note(m, log);
                }
            }
        }
    }
    if engine.has_mod_exp() {
        if let Some(m) = rsa(engine, &mut inputs, clock, rounds.rsa) {
            note(m, log);
        }
    } else {
        log(format_args!("RSA on the engine: no engine"));
    }
    found
}

/// [`run`] with a platform's engines and generator.
pub fn run_on<P: crate::Platform + ?Sized>(
    platform: &mut P,
    clock: &mut dyn Clock,
    rounds: Rounds,
    log: &mut dyn FnMut(core::fmt::Arguments<'_>),
) -> Vec<Measurement> {
    run(
        &mut crate::platform::PlatformRng(platform),
        clock,
        rounds,
        log,
    )
}

/// The PIN check: the user's record opened with PINs of the same length.
fn pins(inputs: &mut Inputs, clock: &mut dyn Clock, rounds: usize) -> Vec<Measurement> {
    let secret: [u8; 32] = inputs.bytes(32).try_into().expect("32 bytes");
    let salt = inputs.bytes(16).try_into().expect("16 bytes");
    let token_key = Zeroizing::new(inputs.bytes(32).try_into().expect("32 bytes"));
    let pin = inputs.bytes(12);
    let tally = Tally {
        counter: 0,
        baseline: 0,
    };
    let record =
        PinRecord::new(&secret, Role::User, &pin, salt, &token_key, tally).expect("a record");
    let altered = |at: usize, inputs: &mut Inputs| {
        let mut wrong = pin.clone();
        wrong[at] ^= 1 + inputs.below(255) as u8;
        wrong
    };
    let open = |candidate: &[u8], clock: &mut dyn Clock| {
        time(clock, || record.open(&secret, Role::User, candidate))
    };
    let last = pin.len() - 1;
    alloc::vec![
        measure(
            "PIN check, wrong in the first byte against wrong in the last".into(),
            rounds,
            inputs,
            clock,
            None,
            &mut |class, inputs, clock| {
                let candidate = altered(if class == 0 { 0 } else { last }, inputs);
                open(&candidate, clock)
            },
        ),
        measure(
            "PIN check, a random wrong PIN against one right but for its last byte".into(),
            rounds,
            inputs,
            clock,
            None,
            &mut |class, inputs, clock| {
                let candidate = if class == 0 {
                    let mut random = inputs.bytes(pin.len());
                    if random == pin {
                        random[0] ^= 1;
                    }
                    random
                } else {
                    altered(last, inputs)
                };
                open(&candidate, clock)
            },
        ),
        measure(
            "PIN check, the right PIN against a wrong one".into(),
            rounds,
            inputs,
            clock,
            Some("a right PIN unseals the token key; the answer says which it was"),
            &mut |class, inputs, clock| {
                let candidate = if class == 0 {
                    pin.clone()
                } else {
                    altered(0, inputs)
                };
                open(&candidate, clock)
            },
        ),
    ]
}

/// AES-256-GCM decryption of a 64-byte message whose tag is wrong in its
/// first byte (class 0) or its last (class 1).
fn aes_gcm<E: ModExp + ?Sized>(
    engine: &mut E,
    path: &str,
    inputs: &mut Inputs,
    clock: &mut dyn Clock,
    rounds: usize,
) -> Measurement {
    let key = Zeroizing::new(inputs.bytes(32));
    let nonce = inputs.bytes(12);
    let message = inputs.bytes(64);
    let sealed =
        crypto::aes_gcm_encrypt(&key, &nonce, &[], &message, &mut NoEngine).expect("seals");
    let tag_at = sealed.len() - 16;
    measure(
        format!("AES-GCM decryption on the {path}, tag wrong in the first byte against the last"),
        rounds,
        inputs,
        clock,
        None,
        &mut |class, inputs, clock| {
            let mut forged = sealed.clone();
            let at = if class == 0 { tag_at } else { sealed.len() - 1 };
            forged[at] ^= 1 + inputs.below(255) as u8;
            time(clock, || {
                crypto::aes_gcm_decrypt(&key, &nonce, &[], &forged, engine)
            })
        },
    )
}

/// A random private key of an EC kind, and its public key.
fn ec_key(kind: KeyKind, inputs: &mut Inputs) -> (Zeroizing<Vec<u8>>, Vec<u8>) {
    loop {
        let mut secret = Zeroizing::new(inputs.bytes(objects::secret_len(kind)));
        if kind == KeyKind::EcP521 {
            secret[0] &= 1;
        }
        if let Some(public) = objects::public_part(kind, &secret) {
            return (secret, public);
        }
    }
}

/// ECDSA signing with key A (class 0) against key B (class 1), each with
/// random digests, so that the classes differ only in the private key; the
/// signature the engine path verifies is random in both.
fn ecdsa<E: rsa::rand_core::TryCryptoRng + ModExp + ?Sized>(
    engine: &mut E,
    kind: KeyKind,
    path: &str,
    inputs: &mut Inputs,
    clock: &mut dyn Clock,
    rounds: usize,
) -> Measurement {
    let digest_len = if kind == KeyKind::EcP384 { 48 } else { 64 };
    let keys = [ec_key(kind, inputs), ec_key(kind, inputs)];
    measure(
        format!(
            "ECDSA {} on the {path}, key A against key B, random digests",
            curve_name(kind)
        ),
        rounds,
        inputs,
        clock,
        None,
        &mut |class, inputs, clock| {
            let (secret, public) = &keys[class];
            let digest = inputs.bytes(digest_len);
            time(clock, || {
                crypto::ecdsa_sign(kind, secret, public, &digest, engine)
            })
        },
    )
}

fn curve_name(kind: KeyKind) -> &'static str {
    if kind == KeyKind::EcP384 {
        "P-384"
    } else {
        "P-521"
    }
}

/// The engine's multiplication of the base point by a nonce, in the form
/// the ECDSA glue sends (k + n or k + 2n, one bit longer than n). The nonce
/// is the one secret ECDSA gives the engine. Four comparisons: a fixed nonce
/// against random ones; one fixed nonce against another; nonces whose sent
/// form has few bits set against many; and nonces whose top byte is zero
/// against random ones, the property lattice attacks on short nonces use.
fn nonce<E: ModExp + ?Sized>(
    engine: &mut E,
    kind: KeyKind,
    inputs: &mut Inputs,
    clock: &mut dyn Clock,
    rounds: usize,
) -> Vec<Measurement> {
    // A random nonce, with its top byte cleared when `short`, in the form
    // sent to the engine.
    let draw = |inputs: &mut Inputs, short: bool| loop {
        let mut bytes = Zeroizing::new(inputs.bytes(objects::secret_len(kind)));
        let k = match kind {
            KeyKind::EcP384 => {
                if short {
                    bytes[0] = 0;
                }
                p384::NonZeroScalar::try_from(&bytes[..])
                    .ok()
                    .map(|k| ecdsa_engine::fixed_length::<p384::NistP384>(&k))
            }
            _ => {
                bytes[0] &= 1;
                if short {
                    bytes[0] = 0;
                    bytes[1] = 0;
                }
                p521::NonZeroScalar::try_from(&bytes[..])
                    .ok()
                    .map(|k| ecdsa_engine::fixed_length::<p521::NistP521>(&k))
            }
        };
        if let Some(k) = k {
            return k;
        }
    };
    let weight = |k: &[u8]| k.iter().map(|byte| byte.count_ones()).sum::<u32>();
    let half = (if kind == KeyKind::EcP384 { 385 } else { 522 }) / 2;
    let curve = curve_name(kind);
    let fixed = [draw(inputs, false), draw(inputs, false)];
    let mut base_mul = |k: &[u8], clock: &mut dyn Clock| time(clock, || engine.base_mul(kind, k));
    let mut found = Vec::new();
    found.push(measure(
        format!(
            "{curve} nonce times the base point on the engine, a fixed nonce against random ones"
        ),
        rounds,
        inputs,
        clock,
        Some(ENGINE_OWN),
        &mut |class, inputs, clock| {
            let k = if class == 0 {
                fixed[0].clone()
            } else {
                draw(inputs, false)
            };
            base_mul(&k, clock)
        },
    ));
    found.push(measure(
        format!(
            "{curve} nonce times the base point on the engine, fixed nonce A against fixed nonce B"
        ),
        rounds,
        inputs,
        clock,
        Some(ENGINE_OWN),
        &mut |class, _, clock| base_mul(&fixed[class], clock),
    ));
    found.push(measure(
        format!("{curve} nonce times the base point on the engine, few bits set against many"),
        rounds,
        inputs,
        clock,
        None,
        &mut |class, inputs, clock| {
            let k = loop {
                let k = draw(inputs, false);
                let w = weight(&k) as usize;
                if (class == 0 && w + 8 < half) || (class == 1 && w > half + 8) {
                    break k;
                }
            };
            base_mul(&k, clock)
        },
    ));
    found.push(measure(
        format!(
            "{curve} nonce times the base point on the engine, a short nonce against a random one"
        ),
        rounds,
        inputs,
        clock,
        None,
        &mut |class, inputs, clock| {
            let k = draw(inputs, class == 0);
            base_mul(&k, clock)
        },
    ));
    // What signing does: the nonce split by a new random share each time.
    let fixed = [scalar_bytes(kind, inputs), scalar_bytes(kind, inputs)];
    found.push(measure(
        format!("{curve} nonce split into random shares on the engine, fixed nonce A against fixed nonce B"),
        rounds,
        inputs,
        clock,
        None,
        &mut |class, inputs, clock| {
            let mask = scalar_bytes(kind, inputs);
            split_times(engine, kind, &fixed[class], &mask, clock)
        },
    ));
    found
}

/// Why the engine's own multiplication may differ by nonce.
const ENGINE_OWN: &str = "the engine's own time; signing splits the nonce";

/// A random nonzero scalar on `kind`'s curve, big-endian.
fn scalar_bytes(kind: KeyKind, inputs: &mut Inputs) -> Zeroizing<Vec<u8>> {
    loop {
        let mut bytes = Zeroizing::new(inputs.bytes(objects::secret_len(kind)));
        let valid = match kind {
            KeyKind::EcP384 => p384::NonZeroScalar::try_from(&bytes[..]).is_ok(),
            _ => {
                bytes[0] &= 1;
                p521::NonZeroScalar::try_from(&bytes[..]).is_ok()
            }
        };
        if valid {
            return bytes;
        }
    }
}

/// The time to work out `k`·G as signing does, split by `mask`.
fn split_times<E: ModExp + ?Sized>(
    engine: &mut E,
    kind: KeyKind,
    k: &[u8],
    mask: &[u8],
    clock: &mut dyn Clock,
) -> u64 {
    let mut base_mul = |k: &[u8]| engine.base_mul(kind, k);
    match kind {
        KeyKind::EcP384 => {
            let k = p384::NonZeroScalar::try_from(k).expect("a scalar");
            let mask = p384::NonZeroScalar::try_from(mask).expect("a scalar");
            time(clock, || {
                ecdsa_engine::split_base_point_times::<p384::NistP384>(
                    &k,
                    &mask,
                    &mut base_mul,
                    &|point| p384::PublicKey::from_sec1_bytes(point).is_ok(),
                )
            })
        }
        _ => {
            let k = p521::NonZeroScalar::try_from(k).expect("a scalar");
            let mask = p521::NonZeroScalar::try_from(mask).expect("a scalar");
            time(clock, || {
                ecdsa_engine::split_base_point_times::<p521::NistP521>(
                    &k,
                    &mask,
                    &mut base_mul,
                    &|point| p521::PublicKey::from_sec1_bytes(point).is_ok(),
                )
            })
        }
    }
}

/// Blinded RSA-3072 PKCS#1 v1.5 signing on the engine, with key A (class 0)
/// against keys B and C (class 1), each with random messages. Each key keeps
/// its own blinding, and the engine forgets its modulus before every run, so
/// that neither class gains from what the last run left.
fn rsa<E: rsa::rand_core::TryCryptoRng + ModExp + ?Sized>(
    engine: &mut E,
    inputs: &mut Inputs,
    clock: &mut dyn Clock,
    rounds: usize,
) -> Option<Measurement> {
    let mut keys = Vec::new();
    for primes in [RSA_3072, RSA_3072_B, RSA_3072_C] {
        let secret = unhex(primes);
        let half = secret.len() / 2;
        let prime = |bytes: &[u8]| rsa::BoxedUint::from_be_slice(bytes, 1536).expect("fits");
        let key = rsa_engine::Key::new(
            engine,
            &prime(&secret[..half]),
            &prime(&secret[half..]),
            3072,
        )?;
        keys.push((key, Blinding::default()));
    }
    let measurement = measure(
        "RSA-3072 PKCS#1 v1.5 on the engine, key A against keys B and C, random messages".into(),
        rounds,
        inputs,
        clock,
        None,
        &mut |class, inputs, clock| {
            let index = if class == 0 { 0 } else { 1 + inputs.below(2) };
            let message = inputs.bytes(51);
            let (key, blinding) = &mut keys[index];
            engine.forget_modulus();
            time(clock, || {
                rsa_engine::pkcs1_sign(key, &message, engine, blinding)
            })
        },
    );
    for (_, blinding) in &mut keys {
        blinding.clear();
    }
    engine.forget_modulus();
    Some(measurement)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Samples whose times come from `class` and a counter, so that each
    /// class has spread.
    fn samples(n: usize, extra: [u64; 2]) -> Vec<(usize, u64)> {
        (0..n)
            .map(|i| {
                let class = (i * 7 + i / 3) % 2;
                (class, 1000 + (i as u64 * 37) % 101 + extra[class])
            })
            .collect()
    }

    #[test]
    fn equal_classes_do_not_differ() {
        let (counts, _, _, t) = analyse(&samples(4000, [0, 0]));
        assert_eq!(counts[0] + counts[1], 4000);
        assert!(t.abs() < THRESHOLD, "t {t}");
    }

    #[test]
    fn a_slower_class_is_found() {
        let (_, means, _, t) = analyse(&samples(4000, [0, 10]));
        assert!(means[1] > means[0]);
        assert!(t < -THRESHOLD, "t {t}");
    }

    #[test]
    fn rare_long_runs_do_not_hide_a_difference() {
        let mut samples = samples(4000, [0, 10]);
        for (i, sample) in samples.iter_mut().enumerate() {
            if i % 50 == 0 {
                sample.1 += 1_000_000;
            }
        }
        let (_, _, _, t) = analyse(&samples);
        assert!(t < -THRESHOLD, "t {t}");
    }

    #[test]
    fn square_roots() {
        for x in [0.0, 1e-12, 0.25, 2.0, 1e12] {
            let root = sqrt(x);
            assert!((root * root - x).abs() <= x * 1e-12, "{x}");
        }
    }
}
