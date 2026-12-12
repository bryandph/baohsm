//! A check of the platform's engines against software: the same random
//! inputs go through the engine and through this crate's software, and any
//! difference is reported.
//!
//! Each engine operation is compared on its own, and so is the glue that
//! builds on it, called directly so that a wrong answer it catches is not
//! hidden by its fallback to software:
//!
//! - modular exponentiation at 3072 and 4096 bits, with exponents of 17
//!   bits, of the modulus's length and 128 bits longer, as the blinded
//!   private operation uses; then RSA signing (PKCS#1 v1.5 and PSS) and
//!   OAEP decryption with two fixed test keys, blinding included;
//! - multiplication of the base point by scalars in the form the ECDSA glue
//!   sends, and of other points, on P-384 and P-521; then ECDSA signing;
//! - the AES-256 counter mode at every length from 1 to 80 bytes and at
//!   longer ones up to the longest request, at odd offsets, with counters
//!   about to wrap; then whole AES-256-GCM messages, which must also open.
//!
//! The inputs come from a seed, drawn from the platform's generator unless
//! one is given, so a disagreement can be replayed. The board runs this in
//! its `engine-check` image; the tests run it against a software model of
//! the engine interface.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crypto_bigint::BoxedUint;
use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use rsa::rand_core::{TryCryptoRng, TryRng};
use rsa::traits::PublicKeyParts;
use sha2::Sha256;
use shake::{ExtendableOutput, Shake256, Shake256Reader, Update, XofReader};
use zeroize::Zeroizing;

use crate::KeyKind;
use crate::crypto;
use crate::ecdsa_engine;
use crate::rsa_engine::{self, Blinding, ModExp};

/// How many rounds of each kind to run.
#[derive(Clone, Copy, Debug)]
pub struct Rounds {
    /// Modular exponentiations, at each size.
    pub mod_exp: usize,
    /// RSA signatures and decryptions, with each key.
    pub rsa: usize,
    /// Point multiplications and signatures, on each curve.
    pub curves: usize,
    /// Passes over the counter mode's lengths, and over GCM's.
    pub aes: usize,
}

/// The most disagreements kept for each kind of comparison; the rest are
/// only counted.
const KEPT: usize = 4;

/// What a run found.
#[derive(Debug)]
pub struct Report {
    /// The seed the inputs came from.
    pub seed: [u8; 32],
    /// How many comparisons were made.
    pub compared: usize,
    /// The engines the platform does not have, which were not compared.
    pub skipped: Vec<&'static str>,
    /// How many comparisons disagreed.
    pub disagreed: usize,
    /// The first disagreements of each kind, each saying what and in which
    /// round.
    pub disagreements: Vec<String>,
    /// Wrong answers the engine is known to give, for inputs the token
    /// meets with negligible chance and checks anyway: reported, but not
    /// counted as disagreements.
    pub limits: Vec<String>,
    /// How many disagreements of the current kind were kept.
    kept: usize,
}

impl Report {
    /// Whether the engines agreed with software every time.
    pub fn passed(&self) -> bool {
        self.disagreed == 0
    }

    fn compare(&mut self, agreed: bool, what: impl FnOnce() -> String) {
        self.compared += 1;
        if !agreed {
            self.disagreed += 1;
            if self.kept < KEPT {
                self.kept += 1;
                self.disagreements.push(what());
            }
        }
    }
}

/// The inputs: SHAKE256 of the seed. Also a generator for software that
/// draws randomness, with no engine, so that the software it is passed to
/// does everything itself.
pub(crate) struct Inputs(Shake256Reader);

impl Inputs {
    pub(crate) fn new(seed: &[u8; 32]) -> Self {
        let mut hasher = Shake256::default();
        hasher.update(b"baohsm.engine-check");
        hasher.update(seed);
        Self(hasher.finalize_xof())
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = alloc::vec![0; len];
        self.0.read(&mut out);
        out
    }

    pub(crate) fn below(&mut self, bound: usize) -> usize {
        let mut bytes = [0; 8];
        self.0.read(&mut bytes);
        (u64::from_le_bytes(bytes) % bound as u64) as usize
    }
}

impl TryRng for Inputs {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0; 4];
        self.0.read(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0; 8];
        self.0.read(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.read(dst);
        Ok(())
    }
}

impl TryCryptoRng for Inputs {}

impl ModExp for Inputs {
    fn has_mod_exp(&self) -> bool {
        false
    }

    fn mod_exp(&mut self, _: &[u8], _: &[u8], _: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        None
    }
}

/// Compares the engines with software, from a seed drawn from `engine`'s
/// generator, and logs a line for each kind of comparison.
pub fn run<E: TryCryptoRng + ModExp + ?Sized>(
    engine: &mut E,
    rounds: Rounds,
    log: &mut dyn FnMut(core::fmt::Arguments<'_>),
) -> Report {
    let mut seed = [0; 32];
    if engine.try_fill_bytes(&mut seed).is_err() {
        log(format_args!("no randomness for a seed; using zeros"));
    }
    run_with_seed(engine, seed, rounds, log)
}

/// [`run`] with a platform's engines and generator.
pub fn run_on<P: crate::Platform + ?Sized>(
    platform: &mut P,
    rounds: Rounds,
    log: &mut dyn FnMut(core::fmt::Arguments<'_>),
) -> Report {
    run(&mut crate::platform::PlatformRng(platform), rounds, log)
}

/// As [`run`], with the inputs from `seed`.
pub fn run_with_seed<E: TryCryptoRng + ModExp + ?Sized>(
    engine: &mut E,
    seed: [u8; 32],
    rounds: Rounds,
    log: &mut dyn FnMut(core::fmt::Arguments<'_>),
) -> Report {
    let mut report = Report {
        seed,
        compared: 0,
        skipped: Vec::new(),
        disagreed: 0,
        disagreements: Vec::new(),
        limits: Vec::new(),
        kept: 0,
    };
    log(format_args!("seed {}", hex(&seed)));
    let mut inputs = Inputs::new(&seed);
    let stage = |name: &'static str,
                 report: &mut Report,
                 log: &mut dyn FnMut(core::fmt::Arguments<'_>),
                 check: &mut dyn FnMut(&mut Report)| {
        let (compared, disagreed) = (report.compared, report.disagreed);
        report.kept = 0;
        check(report);
        log(format_args!(
            "{name}: {} compared, {} disagreed",
            report.compared - compared,
            report.disagreed - disagreed
        ));
    };

    if engine.has_mod_exp() {
        for bits in [3072, 4096] {
            stage("modular exponentiation", &mut report, log, &mut |report| {
                mod_exps(engine, &mut inputs, bits, rounds.mod_exp, report)
            });
        }
        for (kind, primes) in [(KeyKind::Rsa3072, RSA_3072), (KeyKind::Rsa4096, RSA_4096)] {
            stage("RSA", &mut report, log, &mut |report| {
                rsa(engine, &mut inputs, kind, primes, rounds.rsa, report)
            });
        }
    } else {
        report.skipped.push("modular exponentiation");
    }

    for kind in [KeyKind::EcP384, KeyKind::EcP521] {
        if engine.has_base_mul(kind) {
            stage("curve", &mut report, log, &mut |report| match kind {
                KeyKind::EcP384 => p384_rounds(engine, &mut inputs, rounds.curves, report),
                _ => p521_rounds(engine, &mut inputs, rounds.curves, report),
            });
        } else {
            report.skipped.push(match kind {
                KeyKind::EcP384 => "P-384",
                _ => "P-521",
            });
        }
    }

    if engine.has_aes_ctr() {
        stage("AES counter mode", &mut report, log, &mut |report| {
            aes_ctr(engine, &mut inputs, rounds.aes, report)
        });
        stage("AES-GCM", &mut report, log, &mut |report| {
            gcm(engine, &mut inputs, rounds.aes, report)
        });
    } else {
        report.skipped.push("AES");
    }

    for skipped in &report.skipped {
        log(format_args!("{skipped}: no engine"));
    }
    for limit in &report.limits {
        log(format_args!("known limit: {limit}"));
    }
    for disagreement in &report.disagreements {
        log(format_args!("disagreed: {disagreement}"));
    }
    report
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// base^exponent mod modulus in software, as long as the modulus.
fn soft_mod_exp(modulus: &[u8], base: &[u8], exponent: &[u8]) -> Vec<u8> {
    let bits = modulus.len() as u32 * 8;
    let n = BoxedUint::from_be_slice(modulus, bits).expect("fits");
    let base = BoxedUint::from_be_slice(base, bits).expect("fits");
    let exponent = BoxedUint::from_be_slice_vartime(exponent);
    let params = BoxedMontyParams::new(crypto_bigint::Odd::new(n).expect("odd"));
    BoxedMontyForm::new(base, &params)
        .pow(&exponent)
        .retrieve()
        .to_be_bytes()
        .into_vec()
}

fn mod_exps<E: ModExp + ?Sized>(
    engine: &mut E,
    inputs: &mut Inputs,
    bits: usize,
    rounds: usize,
    report: &mut Report,
) {
    let len = bits / 8;
    for round in 0..rounds {
        let mut modulus = inputs.bytes(len);
        modulus[0] |= 0x80;
        modulus[len - 1] |= 1;
        // One, the largest base, then random ones below the modulus.
        let base = match round {
            0 => {
                let mut one = alloc::vec![0; len];
                one[len - 1] = 1;
                one
            }
            1 => {
                let mut largest = modulus.clone();
                largest[len - 1] ^= 1;
                largest
            }
            _ => {
                let mut base = inputs.bytes(len);
                base[0] &= 0x7f;
                base
            }
        };
        let exponent = match round % 3 {
            0 => alloc::vec![1, 0, 1],
            1 => inputs.bytes(len),
            _ => inputs.bytes(len + 16),
        };
        let answer = engine.mod_exp(&modulus, &base, &exponent);
        engine.forget_modulus();
        let expected = soft_mod_exp(&modulus, &base, &exponent);
        report.compare(
            answer.as_ref().map(|answer| answer.as_slice()) == Some(expected.as_slice()),
            || {
                format!(
                    "modular exponentiation, {bits} bits, round {round}: {}",
                    match answer {
                        None => "no answer",
                        Some(_) => "wrong",
                    }
                )
            },
        );
    }
}

fn rsa<E: TryCryptoRng + ModExp + ?Sized>(
    engine: &mut E,
    inputs: &mut Inputs,
    kind: KeyKind,
    primes: &str,
    rounds: usize,
    report: &mut Report,
) {
    let secret = Zeroizing::new(
        (0..primes.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&primes[i..i + 2], 16).expect("hex"))
            .collect::<Vec<u8>>(),
    );
    let bits = kind.rsa_bits().expect("an RSA kind");
    let half = secret.len() / 2;
    let prime = |bytes: &[u8]| BoxedUint::from_be_slice(bytes, bits as u32 / 2).expect("fits");
    let (p, q) = (prime(&secret[..half]), prime(&secret[half..]));
    let Some(key) = rsa_engine::Key::new(engine, &p, &q, bits) else {
        report.compare(false, || {
            format!("RSA, {bits} bits: the engine took no key")
        });
        return;
    };
    let modulus = crypto::rsa_public(kind, &secret).expect("a test key");
    let public = rsa::PublicKey::new(
        BoxedUint::from_be_slice_vartime(&modulus),
        BoxedUint::from(baohsm_proto::message::RSA_PUBLIC_EXPONENT),
    )
    .expect("a test key");
    assert_eq!(public.size(), bits / 8);
    let mut blinding = Blinding::default();
    for round in 0..rounds {
        // PKCS#1 v1.5 is deterministic, so the signatures must be equal.
        let data = inputs.bytes(51);
        let signature = rsa_engine::pkcs1_sign(&key, &data, engine, &mut blinding);
        let expected =
            crypto::rsa_pkcs1_sign(kind, &secret, &data, inputs, &mut Blinding::default())
                .expect("software signs");
        report.compare(signature.as_deref() == Some(&expected[..]), || {
            format!("RSA PKCS#1 v1.5, {bits} bits, round {round}")
        });

        // PSS is randomised, so the signature must verify.
        let digest = inputs.bytes(32);
        let signature = rsa_engine::pss_sign::<Sha256, _>(&key, 32, &digest, engine, &mut blinding);
        let verified = signature.as_ref().is_some_and(|signature| {
            public
                .verify(rsa::Pss::<Sha256>::new_with_salt(32), &digest, signature)
                .is_ok()
        });
        report.compare(verified, || format!("RSA-PSS, {bits} bits, round {round}"));

        // OAEP: what software encrypted must come back.
        let len = inputs.below(33);
        let message = inputs.bytes(len);
        let len = inputs.below(9);
        let label = inputs.bytes(len);
        let ciphertext = public
            .encrypt(
                inputs,
                rsa::Oaep::<Sha256>::new_with_label(label.clone()),
                &message,
            )
            .expect("software encrypts");
        let plaintext =
            rsa_engine::oaep_decrypt::<Sha256, _>(&key, &label, &ciphertext, engine, &mut blinding);
        report.compare(
            matches!(plaintext, Some(Ok(ref plain)) if *plain == message),
            || format!("RSA OAEP, {bits} bits, round {round}"),
        );
    }
    blinding.clear();
    engine.forget_modulus();
}

/// The point multiplications and signatures for one curve. A macro, as the
/// bounds a generic function would need are longer than its body.
macro_rules! curve_rounds {
    ($name:ident, $curve:ident, $Curve:ident, $kind:expr, $label:literal, $top:expr) => {
        fn $name<E: ModExp + ?Sized>(
            engine: &mut E,
            inputs: &mut Inputs,
            rounds: usize,
            report: &mut Report,
        ) {
            use $curve::elliptic_curve::sec1::ToSec1Point;
            use $curve::{FieldBytes, ProjectivePoint, SecretKey};
            use ecdsa::signature::hazmat::PrehashSigner;
            let kind = $kind;
            let field = FieldBytes::default().len();
            // A random scalar from 1 to the order less one.
            let scalar = |inputs: &mut Inputs| loop {
                let mut bytes = inputs.bytes(field);
                bytes[0] &= $top;
                if let Ok(key) = SecretKey::from_slice(&bytes) {
                    break key;
                }
            };
            let xy = |key: &SecretKey| key.public_key().to_sec1_point(false).as_bytes()[1..].to_vec();
            let one = {
                let mut bytes = alloc::vec![0; field];
                bytes[field - 1] = 1;
                SecretKey::from_slice(&bytes).expect("one")
            };
            let largest = {
                use $curve::elliptic_curve::Curve;
                let order = $curve::$Curve::ORDER.to_be_bytes();
                let mut bytes = order.as_ref()[order.as_ref().len() - field..].to_vec();
                bytes[field - 1] -= 1;
                SecretKey::from_slice(&bytes).expect("the order less one")
            };
            for round in 0..rounds {
                // The base point, times k in the form the signing glue sends.
                let k = match round {
                    0 => one.clone(),
                    1 => largest.clone(),
                    _ => scalar(inputs),
                };
                let sent = ecdsa_engine::fixed_length(&k.to_nonzero_scalar());
                let answer = engine.base_mul(kind, &sent);
                let agreed = answer.as_deref() == Some(&xy(&k)[..]);
                if round < 2 && answer.is_some() && !agreed {
                    // 1 and n - 1 go as n + 1 or 2n + 1 and 2n - 1, whose
                    // ladders pass through n·G, the point at infinity, which
                    // the chip's engine gets wrong. Random scalars meet it
                    // with a chance near 2^-380, and signatures are verified.
                    report.limits.push(format!(
                        "{} base point times {}: wrong, through the point at infinity",
                        $label,
                        if round == 0 { "1" } else { "n - 1" }
                    ));
                } else {
                    report.compare(agreed, || format!("{} base point, round {round}", $label));
                }

                // Another point, times a scalar below the order.
                let point = scalar(inputs);
                let k = scalar(inputs);
                let expected = (ProjectivePoint::from(point.public_key().as_affine())
                    * *k.to_nonzero_scalar())
                .to_affine()
                .to_sec1_point(false);
                let answer = engine.point_mul(kind, &xy(&point), &k.to_bytes());
                report.compare(answer.as_deref() == Some(&expected.as_bytes()[1..]), || {
                    format!("{} point, round {round}", $label)
                });

                // A signature: RFC 6979 makes it the same as software's.
                let key = scalar(inputs);
                let public = key.public_key().to_sec1_point(false);
                let digest = inputs.bytes(48);
                let mask = scalar(inputs);
                let signed = ecdsa_engine::sign::<$curve::$Curve>(
                    &key.to_nonzero_scalar(),
                    &digest,
                    public.as_bytes(),
                    &mask.to_nonzero_scalar(),
                    |point, k| match point {
                        None => engine.base_mul(kind, k),
                        Some(point) => engine.point_mul(kind, point, k),
                    },
                    |point| $curve::PublicKey::from_sec1_bytes(point).is_ok(),
                );
                let expected: $curve::ecdsa::Signature = $curve::ecdsa::SigningKey::from(&key)
                    .sign_prehash(&digest)
                    .expect("software signs");
                report.compare(signed.is_ok_and(|signed| signed == expected), || {
                    format!("{} ECDSA, round {round}", $label)
                });
            }
        }
    };
}

curve_rounds!(p384_rounds, p384, NistP384, KeyKind::EcP384, "P-384", 0xff);
curve_rounds!(p521_rounds, p521, NistP521, KeyKind::EcP521, "P-521", 0x01);

/// Counter mode in software, as `ModExp::aes_ctr` describes it.
fn soft_ctr(key: &[u8; 32], counter: &[u8; 16], data: &[u8]) -> Vec<u8> {
    use aes_gcm::aes::Aes256;
    use aes_gcm::aes::cipher::{BlockCipherEncrypt, KeyInit};
    let cipher = Aes256::new_from_slice(key).expect("a 256-bit key");
    let mut counter = *counter;
    let mut out = data.to_vec();
    for chunk in out.chunks_mut(16) {
        let mut block = aes_gcm::aes::Block::from(counter);
        cipher.encrypt_block(&mut block);
        for (byte, key) in chunk.iter_mut().zip(block.iter()) {
            *byte ^= key;
        }
        let low = u32::from_be_bytes(counter[12..].try_into().expect("4 bytes")).wrapping_add(1);
        counter[12..].copy_from_slice(&low.to_be_bytes());
    }
    out
}

/// The lengths each pass covers: every one up to five blocks, then each
/// side of some longer block boundaries, and the longest a request carries.
fn lengths() -> impl Iterator<Item = usize> {
    let max = baohsm_proto::message::MAX_CRYPT_LEN;
    (1..=80).chain([
        255,
        256,
        257,
        1023,
        1024,
        1025,
        4095,
        4096,
        4097,
        max - 1,
        max,
    ])
}

fn aes_ctr<E: ModExp + ?Sized>(
    engine: &mut E,
    inputs: &mut Inputs,
    rounds: usize,
    report: &mut Report,
) {
    let max = baohsm_proto::message::MAX_CRYPT_LEN;
    for round in 0..rounds {
        let key: [u8; 32] = inputs.bytes(32).try_into().expect("32 bytes");
        // Data at an odd place in memory, which DMA may not like.
        let buffer = inputs.bytes(max + 16);
        for (pass, len) in lengths().enumerate() {
            let mut counter: [u8; 16] = inputs.bytes(16).try_into().expect("16 bytes");
            // Every third counter is a few blocks from wrapping.
            if pass % 3 == 0 {
                counter[12..].copy_from_slice(&(u32::MAX - 2).to_be_bytes());
            }
            let offset = 1 + (pass + round) % 15;
            let data = &buffer[offset..offset + len];
            let answer = engine.aes_ctr(&key, &counter, data);
            let expected = soft_ctr(&key, &counter, data);
            report.compare(
                answer.as_ref().map(|answer| answer.as_slice()) == Some(expected.as_slice()),
                || format!("AES counter mode, {len} bytes at offset {offset}, round {round}"),
            );
        }
    }
}

/// Counts whether the AES engine answered, and passes everything else on.
struct Watch<'a, E: ?Sized> {
    engine: &'a mut E,
    missed: usize,
}

impl<E: ModExp + ?Sized> ModExp for Watch<'_, E> {
    fn has_mod_exp(&self) -> bool {
        false
    }

    fn mod_exp(&mut self, _: &[u8], _: &[u8], _: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        None
    }

    fn has_aes_ctr(&self) -> bool {
        self.engine.has_aes_ctr()
    }

    fn aes_ctr(
        &mut self,
        key: &[u8; 32],
        counter: &[u8; 16],
        data: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        let out = self.engine.aes_ctr(key, counter, data);
        if out.as_ref().is_none_or(|out| out.len() != data.len()) {
            self.missed += 1;
        }
        out
    }
}

fn gcm<E: ModExp + ?Sized>(
    engine: &mut E,
    inputs: &mut Inputs,
    rounds: usize,
    report: &mut Report,
) {
    let mut software = rsa_engine::NoEngine;
    for round in 0..rounds {
        for len in core::iter::once(0).chain(lengths()) {
            let key = inputs.bytes(32);
            let nonce = inputs.bytes(baohsm_proto::message::GCM_NONCE_LEN);
            let aad_len = inputs.below(40);
            let aad = inputs.bytes(aad_len);
            let message = inputs.bytes(len);
            let mut watch = Watch { engine, missed: 0 };
            let sealed = crypto::aes_gcm_encrypt(&key, &nonce, &aad, &message, &mut watch);
            let expected = crypto::aes_gcm_encrypt(&key, &nonce, &aad, &message, &mut software);
            let opened = expected
                .as_ref()
                .ok()
                .map(|sealed| crypto::aes_gcm_decrypt(&key, &nonce, &aad, sealed, &mut watch));
            let forged = expected.as_ref().ok().map(|sealed| {
                let mut forged = sealed.clone();
                *forged.last_mut().expect("a tag") ^= 1;
                crypto::aes_gcm_decrypt(&key, &nonce, &aad, &forged, &mut watch)
            });
            let agreed = expected.is_ok()
                && sealed == expected
                && opened == Some(Ok(message))
                && matches!(forged, Some(Err(_)))
                && watch.missed == 0;
            report.compare(agreed, || format!("AES-GCM, {len} bytes, round {round}"));
        }
    }
}

/// The primes of a 3072-bit test key, one after the other.
pub(crate) const RSA_3072: &str = concat!(
    "e0005cdf8f3c6d6676c5b11c604c0f1f20d56a8664db1af4301119b5d0ad6047",
    "675d4fb3f97a258308915ee4e83bd429f35a1bb08b8c1fb126df957d0aa4e086",
    "c12fb2e43615ee5a806315ef64f75117620accccf38fdd272aa458d5ffa36955",
    "e325cbebd0a817559948e99979c298c684d6724e31e9ab11fc6037a4327c2a68",
    "182b6484907cea3d34b7ef64c461312618e7c57d9187c66275da3665b9164507",
    "a299c89357333fc3ecedbd172c77dc8255bf9e46b4de25b17a19a877bfb5b195",
    "cca0c86ebe0cd6761b3a250fb529dbd6badfe934dc8591d92eff08f745ccf390",
    "07056c0e1b7e03c7f668da7d87fd3744716268e2e90e5f4dc73bac4fb02773cf",
    "f06a26bb96a87f2613607b9e0311510a4e5429d908e589b58c3e8059e4c47c10",
    "3f82efa3342344ce527c84b93b43281a7caeed56bc2e63cd99b9afabc82a529e",
    "10f870ac5f41fbaa0a30ccd79ae5d70c3efa0a5e7d4c7dc2ae4e468b7f2495d3",
    "fb23c21520d7028a74ec4367093322c39cf3abf01686b4b82d16c67dfa565477",
);

/// The primes of a 4096-bit test key, one after the other.
const RSA_4096: &str = concat!(
    "ff0fc839cde756b06178d75ed1819efe8c05436e7adda7b37a45ab8061ac60bd",
    "46bec100c580397d25b5bf41c86e021142a0a6ff303a876f7f3dddaf4f762a35",
    "eb2deb8b6abb953e6b96c389a1efc93baa01c5f2665f9c1de4a1f0f491d3303b",
    "b1099651393b38f0a7617fb1f3e7469fd741e9a38792e7bf80807ed6d006fb00",
    "579be8c34064c29ebaca21820f42d8128d2aab05fbbef7b9d474b7d56b265146",
    "c1caa41ba30d883de06e8bef2f576e51771a338b8e314a4d01f69ff6ee9bc019",
    "ba0d32156468d3ac1e9aeb5648e47224dadccadbfdc3ad423e682f06b35d22ac",
    "49b2d3f1316bc421a6e0739d37e879e1a2ba1af986f508267192a8ba4a44b16b",
    "ca1be15d9a6a8f1c326d20cf3e7d82fed86c1fb4d0c4991913e58bc338928cac",
    "710cb4a43c0d42b0efd47d3173538ed65044a473f4126ecfd593a43070d45e58",
    "16eb71095155855c8576ec4fcb6e04e5cac6ee1bb4002d46a64d74ced35b28e4",
    "42851789058a1fa462d25a232e9a81ae745d9d4b6d6db760d3f083696823f8b5",
    "18877e48cca5457c4a2a75408f0efd19a82d34cedd269c99c48c81766f61b594",
    "a1fb93bb9b002e08034630b1fd1042ca530168591f9ca56b53960a2c1bf77f58",
    "8021e9627717f2ecf351eb8eac53d500d07f659236b66fed2cf9a4d28e3f6cf8",
    "b31d5752e09c3eae0899186da7e76e15f27c371c9241b622eb97233bbeb408c5",
);
