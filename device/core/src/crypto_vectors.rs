//! Standard test vectors, run through this crate's own entry points: the
//! wrappers around the RustCrypto crates, with and without an engine.
//!
//! The files are listed, with the commit each comes from and its SHA-256, in
//! `device/core/vectors.txt`; `scripts/fetch-vectors.sh` downloads them into
//! `target/vectors`, or `$BAOHSM_VECTORS` names another directory. Without
//! them each test says so and passes, unless `$BAOHSM_VECTORS_REQUIRED` is
//! set, as it is in CI.
//!
//! What the token cannot do is left out, and each test says what:
//!
//! - Wycheproof's ECDSA, RSA-PSS and Ed25519 files hold public keys only,
//!   for checking signatures, which the token does not do. ECDSA and Ed25519
//!   signing are checked against the examples in RFC 6979 (P-384 and P-521)
//!   and RFC 8032 (Ed25519), read from the RFCs' text. PSS signatures the
//!   token makes are checked with the rsa crate's verifier instead.
//! - RSA keys other than 3072 and 4096 bits, or with a public exponent other
//!   than 65537, are not keys the token holds, and are skipped.
//! - AES-GCM vectors with a key other than 256 bits are skipped; those with
//!   a nonce other than 96 bits or a tag other than 128 must be refused.
//! - ACVP's ML-DSA groups with a pre-hash, and its internal groups that sign
//!   a message rather than mu, have no request that matches them.
//! - ACVP gives ML-DSA signing keys in their expanded form, which the token
//!   never stores: it keeps the seed. Those are loaded with a constructor the
//!   token does not use, then signed with through the same wrapper.

extern crate std;

use std::path::PathBuf;
use std::string::String;
use std::vec::Vec;

use baohsm_proto::message::{ErrorCode, HashAlg, KeyKind};
use serde_json::Value;
use sha2::Digest;

use super::tests::{Engine, TestRng};
use super::*;

const ENGINES: [Engine; 2] = [Engine::Absent, Engine::Working];

/// A vector file, or `None` if it has not been fetched.
fn vectors_dir() -> PathBuf {
    std::env::var_os("BAOHSM_VECTORS").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/vectors"),
        PathBuf::from,
    )
}

fn load(name: &str) -> Option<Value> {
    let path = vectors_dir().join(name);
    match std::fs::read(&path) {
        Ok(bytes) => Some(serde_json::from_slice(&bytes).expect("a vector file is JSON")),
        Err(_) if std::env::var_os("BAOHSM_VECTORS_REQUIRED").is_none() => {
            std::eprintln!(
                "{} is missing: run scripts/fetch-vectors.sh",
                path.display()
            );
            None
        }
        Err(error) => panic!("{}: {error}", path.display()),
    }
}

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("a hex string");
    assert!(text.len().is_multiple_of(2), "odd hex: {text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn text(value: &Value) -> &str {
    value.as_str().expect("a string")
}

fn number(value: &Value) -> u64 {
    value.as_u64().expect("a number")
}

fn groups(file: &Value) -> &Vec<Value> {
    file["testGroups"].as_array().expect("test groups")
}

fn tests(group: &Value) -> &Vec<Value> {
    group["tests"].as_array().expect("tests")
}

fn hash_alg(name: &str) -> HashAlg {
    match name {
        "SHA-1" => HashAlg::Sha1,
        "SHA-224" => HashAlg::Sha224,
        "SHA-256" => HashAlg::Sha256,
        "SHA-384" => HashAlg::Sha384,
        "SHA-512" => HashAlg::Sha512,
        other => panic!("hash {other}"),
    }
}

/// Counts what ran, so a test can tell it ran something.
#[derive(Default)]
struct Ran {
    valid: usize,
    invalid: usize,
}

impl Ran {
    fn check(self, what: &str) {
        std::eprintln!("{what}: {} valid, {} invalid", self.valid, self.invalid);
        assert!(self.valid > 0, "{what}: no vector ran");
    }
}

#[test]
fn wycheproof_aes_gcm() {
    let Some(file) = load("wycheproof-aes_gcm_test.json") else {
        return;
    };
    let mut ran = Ran::default();
    for group in groups(&file) {
        if number(&group["keySize"]) != 256 {
            continue;
        }
        let standard = number(&group["ivSize"]) == 96 && number(&group["tagSize"]) == 128;
        for test in tests(group) {
            let id = number(&test["tcId"]);
            let [key, iv, aad, msg, ct, tag] =
                ["key", "iv", "aad", "msg", "ct", "tag"].map(|field| hex(&test[field]));
            let sealed = [ct.as_slice(), tag.as_slice()].concat();
            let valid = text(&test["result"]) != "invalid";
            for engine in ENGINES {
                let mut rng = TestRng::with_engine(b"aes", engine);
                let encrypted = aes_gcm_encrypt(&key, &iv, &aad, &msg, &mut rng);
                let decrypted = aes_gcm_decrypt(&key, &iv, &aad, &sealed, &mut rng);
                let at = std::format!("AES-GCM {id} ({engine:?})");
                if !standard {
                    // The token takes a 96-bit nonce and makes a 128-bit tag.
                    if number(&group["ivSize"]) != 96 {
                        assert_eq!(encrypted, Err(ErrorCode::InvalidArgument), "{at}");
                    }
                    assert!(
                        decrypted.is_err(),
                        "{at}: opened with a short tag or odd nonce"
                    );
                } else if valid {
                    assert_eq!(encrypted.as_deref(), Ok(&sealed[..]), "{at}");
                    assert_eq!(decrypted.as_deref(), Ok(&msg[..]), "{at}");
                } else {
                    assert!(decrypted.is_err(), "{at}: an invalid ciphertext opened");
                }
            }
            if standard && valid {
                ran.valid += 1;
            } else {
                ran.invalid += 1;
            }
        }
    }
    ran.check("AES-GCM");
}

/// A Wycheproof RSA private key as the token stores one: its two primes,
/// each as long as half the modulus. A key given without its primes has
/// them recovered from the exponents first.
fn rsa_secret(key: &Value) -> Option<(KeyKind, Vec<u8>)> {
    let modulus = hex(&key["modulus"]);
    let bits = modulus.iter().skip_while(|&&b| b == 0).count() * 8;
    let kind = match bits {
        3072 => KeyKind::Rsa3072,
        4096 => KeyKind::Rsa4096,
        _ => return None,
    };
    // The token's keys all have 65537 as their public exponent.
    if hex(&key["publicExponent"]) != [1, 0, 1] {
        return None;
    }
    let half = bits / 16;
    let primes: [Vec<u8>; 2] = if key["prime1"].is_null() {
        let number = |field: &str| BoxedUint::from_be_slice_vartime(&hex(&key[field]));
        let recovered = PrivateKey::from_components(
            number("modulus"),
            number("publicExponent"),
            number("privateExponent"),
            Vec::new(),
        )
        .expect("a valid RSA key");
        let primes = recovered.primes();
        assert_eq!(primes.len(), 2);
        [0, 1].map(|i| primes[i].to_be_bytes().into_vec())
    } else {
        [hex(&key["prime1"]), hex(&key["prime2"])]
    };
    let mut secret = Vec::with_capacity(2 * half);
    for prime in primes {
        let prime: Vec<u8> = prime.into_iter().skip_while(|&b| b == 0).collect();
        assert!(prime.len() <= half);
        secret.resize(secret.len() + half - prime.len(), 0);
        secret.extend_from_slice(&prime);
    }
    assert_eq!(
        rsa_public(kind, &secret).as_deref(),
        Some(&modulus[modulus.len() - bits / 8..])
    );
    Some((kind, secret))
}

/// The DER prefix of a DigestInfo for the hash.
fn digest_info(hash: HashAlg, message: &[u8]) -> Vec<u8> {
    let (prefix, digest): (&[u8], Vec<u8>) = match hash {
        HashAlg::Sha256 => (
            &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            sha2::Sha256::digest(message).to_vec(),
        ),
        HashAlg::Sha384 => (
            &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            sha2::Sha384::digest(message).to_vec(),
        ),
        HashAlg::Sha512 => (
            &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
            sha2::Sha512::digest(message).to_vec(),
        ),
        other => panic!("no DigestInfo for {other:?}"),
    };
    [prefix, &digest].concat()
}

#[test]
fn wycheproof_rsa_pkcs1_signing() {
    let mut ran = Ran::default();
    for name in [
        "wycheproof-rsa_pkcs1_3072_sig_gen_test.json",
        "wycheproof-rsa_pkcs1_4096_sig_gen_test.json",
    ] {
        let Some(file) = load(name) else {
            return;
        };
        for group in groups(&file) {
            let Some((kind, secret)) = rsa_secret(&group["privateKey"]) else {
                continue;
            };
            let hash = hash_alg(text(&group["sha"]));
            for test in tests(group) {
                let id = number(&test["tcId"]);
                let data = digest_info(hash, &hex(&test["msg"]));
                let expected = hex(&test["sig"]);
                for engine in ENGINES {
                    let mut rng = TestRng::with_engine(b"pkcs1", engine);
                    let signature =
                        rsa_pkcs1_sign(kind, &secret, &data, &mut rng, &mut Blinding::default());
                    let at = std::format!("{name} {id} ({engine:?})");
                    if text(&test["result"]) == "invalid" {
                        assert_ne!(signature.as_deref(), Ok(&expected[..]), "{at}");
                    } else {
                        assert_eq!(signature.as_deref(), Ok(&expected[..]), "{at}");
                    }
                }
                if text(&test["result"]) == "invalid" {
                    ran.invalid += 1;
                } else {
                    ran.valid += 1;
                }
            }
        }
    }
    ran.check("RSA PKCS#1 v1.5 signing");
}

#[test]
fn wycheproof_rsa_oaep_decryption() {
    let mut ran = Ran::default();
    for name in [
        "wycheproof-rsa_oaep_3072_sha256_mgf1sha256_test.json",
        "wycheproof-rsa_oaep_3072_sha512_mgf1sha512_test.json",
        "wycheproof-rsa_oaep_4096_sha256_mgf1sha256_test.json",
        "wycheproof-rsa_oaep_4096_sha512_mgf1sha512_test.json",
    ] {
        let Some(file) = load(name) else {
            return;
        };
        for group in groups(&file) {
            let Some((kind, secret)) = rsa_secret(&group["privateKey"]) else {
                continue;
            };
            let hash = hash_alg(text(&group["sha"]));
            assert_eq!(text(&group["mgfSha"]), text(&group["sha"]));
            for test in tests(group) {
                let id = number(&test["tcId"]);
                let [msg, ct, label] = ["msg", "ct", "label"].map(|field| hex(&test[field]));
                let valid = text(&test["result"]) != "invalid";
                for engine in ENGINES {
                    let mut rng = TestRng::with_engine(b"oaep", engine);
                    let plain = rsa_oaep_decrypt(
                        kind,
                        &secret,
                        hash,
                        &label,
                        &ct,
                        &mut rng,
                        &mut Blinding::default(),
                    );
                    let at = std::format!("{name} {id} ({engine:?})");
                    if valid {
                        assert_eq!(plain.as_deref(), Ok(&msg[..]), "{at}");
                    } else if text(&test["comment"]) == "First byte is 1" {
                        // The first octet of the encoded message must be
                        // zero (RFC 8017, 7.1.2). The engine path checks
                        // it, with everything else, in constant time. The
                        // rsa crate's software path ignores it, as the
                        // CFRG's RSA guidance (draft-irtf-cfrg-rsa-guidance,
                        // section 7) asks; it changed to do so in RustCrypto
                        // RSA #770. Either way a ciphertext needs the private
                        // key to make, and the answer gives nothing away.
                        match engine {
                            Engine::Absent => assert_eq!(plain.as_deref(), Ok(&msg[..]), "{at}"),
                            _ => assert!(plain.is_err(), "{at}: the engine path took it"),
                        }
                    } else {
                        assert!(plain.is_err(), "{at}: an invalid ciphertext decrypted");
                    }
                }
                if valid {
                    ran.valid += 1;
                } else {
                    ran.invalid += 1;
                }
            }
        }
    }
    ran.check("RSA OAEP decryption");
}

fn ml_dsa_kind(name: &str) -> KeyKind {
    match name {
        "ML-DSA-44" => KeyKind::MlDsa44,
        "ML-DSA-65" => KeyKind::MlDsa65,
        "ML-DSA-87" => KeyKind::MlDsa87,
        other => panic!("parameter set {other}"),
    }
}

/// Key generation from a seed: the public key the token gives out, and the
/// expanded secret key the ml-dsa crate derives from the same seed.
#[test]
fn acvp_ml_dsa_key_generation() {
    let Some(file) = load("acvp-ml-dsa-keygen.json") else {
        return;
    };
    let mut ran = Ran::default();
    for group in groups(&file) {
        let kind = ml_dsa_kind(text(&group["parameterSet"]));
        for test in tests(group) {
            let id = number(&test["tcId"]);
            let [seed, pk, sk] = ["seed", "pk", "sk"].map(|field| hex(&test[field]));
            assert_eq!(
                ml_dsa_public(kind, &seed).as_deref(),
                Some(&pk[..]),
                "keyGen {id}"
            );
            let seed = ml_dsa::Seed::try_from(&seed[..]).unwrap();
            #[allow(deprecated)]
            let expanded = match kind {
                KeyKind::MlDsa44 => ml_dsa::SigningKey::<MlDsa44>::from_seed(&seed)
                    .expanded_key()
                    .to_expanded()
                    .to_vec(),
                KeyKind::MlDsa65 => ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed)
                    .expanded_key()
                    .to_expanded()
                    .to_vec(),
                _ => ml_dsa::SigningKey::<MlDsa87>::from_seed(&seed)
                    .expanded_key()
                    .to_expanded()
                    .to_vec(),
            };
            assert_eq!(expanded, sk, "keyGen {id}: expanded key");
            ran.valid += 1;
        }
    }
    ran.check("ML-DSA key generation");
}

/// An ACVP signing key, from its expanded form, which the token never
/// stores, and the token's wrapper to sign with it.
fn ml_dsa_sign_expanded(
    kind: KeyKind,
    sk: &[u8],
    mu: &[u8; 64],
    rnd: &[u8; 32],
) -> Result<Vec<u8>, ErrorCode> {
    #[allow(deprecated)]
    fn key<P: MlDsaParams>(sk: &[u8]) -> ml_dsa::ExpandedSigningKey<P> {
        ml_dsa::ExpandedSigningKey::<P>::from_expanded(sk.try_into().expect("expanded key length"))
    }
    match kind {
        KeyKind::MlDsa44 => ml_dsa_sign_with(&key::<MlDsa44>(sk), mu, rnd),
        KeyKind::MlDsa65 => ml_dsa_sign_with(&key::<MlDsa65>(sk), mu, rnd),
        _ => ml_dsa_sign_with(&key::<MlDsa87>(sk), mu, rnd),
    }
}

/// Signing, pure, with a context, as `MlDsaSign` and the multipart requests
/// do, and from mu, as `MlDsaSignMu` does; deterministic and hedged.
#[test]
fn acvp_ml_dsa_signing() {
    let Some(file) = load("acvp-ml-dsa-siggen.json") else {
        return;
    };
    let mut ran = Ran::default();
    let mut left_out = 0;
    for group in groups(&file) {
        let kind = ml_dsa_kind(text(&group["parameterSet"]));
        let interface = text(&group["signatureInterface"]);
        let external_mu = group["externalMu"].as_bool() == Some(true);
        let pure = group["preHash"].as_str() == Some("pure");
        let usable = (interface == "external" && pure) || (interface == "internal" && external_mu);
        if !usable {
            left_out += tests(group).len();
            continue;
        }
        for test in tests(group) {
            let id = number(&test["tcId"]);
            let pk = hex(&test["pk"]);
            let sk = hex(&test["sk"]);
            let mu: [u8; 64] = if external_mu {
                hex(&test["mu"]).try_into().expect("64-byte mu")
            } else {
                let mut message = MlDsaMessage::new(&pk, &hex(&test["context"])).unwrap();
                // In two parts, as a multipart signature arrives.
                let whole = hex(&test["message"]);
                let (first, second) = whole.split_at(whole.len() / 2);
                message.update(first);
                message.update(second);
                message.finish()
            };
            let rnd: [u8; 32] = if test["rnd"].is_null() {
                [0; 32]
            } else {
                hex(&test["rnd"]).try_into().expect("32-byte rnd")
            };
            let signature = ml_dsa_sign_expanded(kind, &sk, &mu, &rnd);
            assert_eq!(
                signature.as_deref(),
                Ok(&hex(&test["signature"])[..]),
                "sigGen group {} test {id}",
                number(&group["tgId"])
            );
            ran.valid += 1;
        }
    }
    std::eprintln!("ML-DSA signing: {left_out} pre-hash or internal-message vectors left out");
    ran.check("ML-DSA signing");
}

/// RSA-PSS signatures are randomised, so there are no vectors to match.
/// Each signature the token makes with a Wycheproof key, on either path,
/// must verify with the rsa crate, which made none of them.
#[test]
fn rsa_pss_signatures_verify() {
    let Some(file) = load("wycheproof-rsa_oaep_3072_sha256_mgf1sha256_test.json") else {
        return;
    };
    let Some(other) = load("wycheproof-rsa_oaep_4096_sha512_mgf1sha512_test.json") else {
        return;
    };
    let mut ran = Ran::default();
    for group in [&groups(&file)[0], &groups(&other)[0]] {
        let (kind, secret) = rsa_secret(&group["privateKey"]).expect("a token key");
        let public = rsa_key(kind, &secret).unwrap().to_public_key();
        for (hash, salt_len) in [
            (HashAlg::Sha256, 32),
            (HashAlg::Sha384, 48),
            (HashAlg::Sha512, 64),
            (HashAlg::Sha256, 0),
        ] {
            let digest = std::vec![0x5a; hash.output_len()];
            for engine in ENGINES {
                let mut rng = TestRng::with_engine(b"pss", engine);
                let signature = rsa_pss_sign(
                    kind,
                    &secret,
                    hash,
                    salt_len,
                    &digest,
                    &mut rng,
                    &mut Blinding::default(),
                )
                .unwrap();
                let verified = match hash {
                    HashAlg::Sha256 => public.verify(
                        Pss::<sha2::Sha256>::new_with_salt(salt_len),
                        &digest,
                        &signature,
                    ),
                    HashAlg::Sha384 => public.verify(
                        Pss::<sha2::Sha384>::new_with_salt(salt_len),
                        &digest,
                        &signature,
                    ),
                    _ => public.verify(
                        Pss::<sha2::Sha512>::new_with_salt(salt_len),
                        &digest,
                        &signature,
                    ),
                };
                assert!(
                    verified.is_ok(),
                    "{kind:?} {hash:?} salt {salt_len} ({engine:?})"
                );
                ran.valid += 1;
            }
        }
    }
    ran.check("RSA-PSS signatures");
}

/// An RFC's text without its page breaks: the lines that end and start a
/// page are dropped.
fn rfc_lines(name: &str) -> Option<Vec<String>> {
    let path = vectors_dir().join(name);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(_) if std::env::var_os("BAOHSM_VECTORS_REQUIRED").is_none() => {
            std::eprintln!(
                "{} is missing: run scripts/fetch-vectors.sh",
                path.display()
            );
            return None;
        }
        Err(error) => panic!("{}: {error}", path.display()),
    };
    Some(
        text.lines()
            .map(|line| line.trim_start_matches('\u{c}'))
            .filter(|line| !line.contains("[Page ") && !line.starts_with("RFC "))
            .map(String::from)
            .collect(),
    )
}

fn is_hex_line(line: &str) -> bool {
    let line = line.trim();
    !line.is_empty() && line.chars().all(|c| c.is_ascii_hexdigit())
}

/// The hex that starts after `prefix` on `lines[at]` and goes on over the
/// lines of hex after it, blank lines skipped. Returns it and the index of
/// the first line that is not part of it.
fn rfc_hex(lines: &[String], at: usize, prefix: &str) -> (Vec<u8>, usize) {
    let mut text: String = lines[at]
        .trim()
        .strip_prefix(prefix)
        .unwrap_or("")
        .trim()
        .into();
    let mut next = at + 1;
    while next < lines.len() && (lines[next].trim().is_empty() || is_hex_line(&lines[next])) {
        text.push_str(lines[next].trim());
        next += 1;
    }
    // RFC 6979 writes P-521 numbers without their leading zero digit.
    if text.len() % 2 == 1 {
        text.insert(0, '0');
    }
    (hex(&Value::String(text)), next)
}

/// RFC 6979's ECDSA examples on P-384 and P-521 (A.2.6 and A.2.7): the
/// public key the token works out from the private key, and each signature,
/// deterministic by RFC 6979, made in software and through the engine glue.
#[test]
fn rfc6979_ecdsa() {
    use sha2::{Sha224, Sha256, Sha384, Sha512};
    let Some(lines) = rfc_lines("rfc6979.txt") else {
        return;
    };
    let mut ran = Ran::default();
    let mut verified = 0;
    for (heading, kind, field, own_hash) in [
        ("A.2.6.  ECDSA, 384 Bits", KeyKind::EcP384, 48, "SHA-384"),
        ("A.2.7.  ECDSA, 521 Bits", KeyKind::EcP521, 66, "SHA-512"),
    ] {
        let start = lines
            .iter()
            .position(|line| line.starts_with(heading))
            .expect(heading);
        let end = start
            + 1
            + lines[start + 1..]
                .iter()
                .position(|line| line.starts_with("A."))
                .expect("a next section");
        let section = &lines[start..end];
        let find = |prefix: &str, from: usize| {
            from + section[from..]
                .iter()
                .position(|line| line.trim().starts_with(prefix))
                .unwrap_or_else(|| panic!("{heading}: {prefix}"))
        };
        let pad = |mut bytes: Vec<u8>| {
            while bytes.len() > field && bytes[0] == 0 {
                bytes.remove(0);
            }
            let mut padded = std::vec![0; field - bytes.len()];
            padded.extend(bytes);
            padded
        };
        let (x, _) = rfc_hex(section, find("x = ", 0), "x = ");
        let (ux, _) = rfc_hex(section, find("Ux = ", 0), "Ux = ");
        let (uy, _) = rfc_hex(section, find("Uy = ", 0), "Uy = ");
        let key = pad(x);
        let mut public = std::vec![4];
        public.extend(pad(ux));
        public.extend(pad(uy));
        assert_eq!(
            crate::objects::public_part(kind, &key).as_deref(),
            Some(&public[..]),
            "{heading}: public key"
        );
        for engine in ENGINES {
            let mut rng = TestRng::with_engine(b"rfc6979 public", engine);
            assert_eq!(
                crate::objects::public_part_on(kind, &key, &mut rng).as_deref(),
                Some(&public[..]),
                "{heading}: public key ({engine:?})"
            );
        }
        let mut at = find("Signatures:", 0);
        while let Some(found) = section[at..]
            .iter()
            .position(|line| line.trim().starts_with("With SHA-"))
        {
            let header = section[at + found].trim();
            let (hash, message) = header
                .strip_prefix("With ")
                .and_then(|rest| rest.split_once(", message = \""))
                .expect("a signature header");
            let message = message.trim_end_matches("\":").as_bytes();
            let digest = match hash {
                "SHA-1" => sha1::Sha1::digest(message).to_vec(),
                "SHA-224" => Sha224::digest(message).to_vec(),
                "SHA-256" => Sha256::digest(message).to_vec(),
                "SHA-384" => Sha384::digest(message).to_vec(),
                "SHA-512" => Sha512::digest(message).to_vec(),
                other => panic!("hash {other}"),
            };
            let (r, next) = rfc_hex(section, find("r = ", at + found), "r = ");
            let (s, next) = rfc_hex(section, next, "s = ");
            let expected = [pad(r), pad(s)].concat();
            for engine in ENGINES {
                let mut rng = TestRng::with_engine(b"rfc6979", engine);
                let signature = ecdsa_sign(kind, &key, &public, &digest, &mut rng);
                if hash == own_hash {
                    assert_eq!(
                        signature.as_deref(),
                        Ok(&expected[..]),
                        "{heading}: {header} ({engine:?})"
                    );
                } else {
                    // RFC 6979 draws k with the message's hash; the token,
                    // as the ecdsa crate does, with the curve's. So k
                    // differs, and the signature must only verify.
                    let signature = signature.expect("a signature");
                    assert!(
                        super::tests::verifies(kind, &public, &digest, &signature),
                        "{heading}: {header} ({engine:?})"
                    );
                }
            }
            if hash == own_hash {
                ran.valid += 1;
            } else {
                verified += 1;
            }
            at = next;
        }
    }
    std::eprintln!("RFC 6979 ECDSA: {verified} with another hash, verified");
    ran.check("RFC 6979 ECDSA");
}

/// RFC 8032's Ed25519 test vectors (7.1): public keys and signatures.
#[test]
fn rfc8032_ed25519() {
    let Some(lines) = rfc_lines("rfc8032.txt") else {
        return;
    };
    let start = lines
        .iter()
        .position(|line| line.starts_with("7.1.  Test Vectors for Ed25519"))
        .expect("section 7.1");
    let end = lines
        .iter()
        .position(|line| line.starts_with("7.2.  "))
        .expect("section 7.2");
    let section = &lines[start..end];
    let mut ran = Ran::default();
    let tests = section
        .iter()
        .enumerate()
        .filter(|(_, line)| line.trim().starts_with("-----TEST"))
        .map(|(at, _)| at);
    for at in tests {
        let name = section[at].trim();
        let field = |label: &str| {
            let found = at
                + section[at..]
                    .iter()
                    .position(|line| line.trim().starts_with(label))
                    .unwrap_or_else(|| panic!("{name}: {label}"));
            rfc_hex(section, found, section[found].trim()).0
        };
        let secret = field("SECRET KEY:");
        let public = field("PUBLIC KEY:");
        let message = field("MESSAGE (length");
        let signature = field("SIGNATURE:");
        let stated: usize = section[at..]
            .iter()
            .find_map(|line| line.trim().strip_prefix("MESSAGE (length "))
            .and_then(|rest| rest.split_once(' '))
            .and_then(|(len, _)| len.parse().ok())
            .expect("a message length");
        assert_eq!(message.len(), stated, "{name}: message length");
        assert_eq!(
            ed25519_public(&secret).as_deref(),
            Some(&public[..]),
            "{name}"
        );
        assert_eq!(
            ed25519_sign(&secret, &message).as_deref(),
            Ok(&signature[..]),
            "{name}"
        );
        ran.valid += 1;
    }
    ran.check("RFC 8032 Ed25519");
}
