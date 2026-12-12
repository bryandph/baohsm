# SECURITY

## SCOPE

The device is meant to stop a compromised host from copying keys. It makes no claim
against an attacker with physical access and lab equipment.

No warranty or guarantee of security is given for this project. Consider it
research-grade, and unsuitable for any use outside a lab. The limits that are known
are listed under SECURITY CONSIDERATIONS in [docs/token.md](docs/token.md).

## CRYPTOGRAPHY

The cryptography is in `device/core/src/crypto.rs`, built on these crates, all but
one from the [RustCrypto](https://github.com/RustCrypto) project. None of them has
been audited for this use, and their timing and power behaviour on the chip has not
been measured.

* [aes-gcm](https://crates.io/crates/aes-gcm), with [aes](https://crates.io/crates/aes):
  AES-256-GCM for `CKM_AES_GCM`, for wrapping key records under the token key, and for
  sealing backups.
* [p384](https://crates.io/crates/p384) and [p521](https://crates.io/crates/p521),
  with [ecdsa](https://crates.io/crates/ecdsa): EC key generation and ECDSA signatures
  on P-384 and P-521.
* [rsa](https://crates.io/crates/rsa), with
  [crypto-bigint](https://crates.io/crates/crypto-bigint): RSA-3072 and 4096 key
  generation, PKCS#1 v1.5 and PSS signatures, and OAEP decryption.
* [ed25519-dalek](https://crates.io/crates/ed25519-dalek): Ed25519 key generation
  and signatures. It is from the dalek-cryptography project, not RustCrypto.
* [ml-dsa](https://crates.io/crates/ml-dsa): ML-DSA-44, 65 and 87 (FIPS 204) key
  generation and signatures, including signing a mu the host computed.
* [ghash](https://crates.io/crates/ghash): GHASH, for AES-GCM whose counter mode runs
  on the AES engine.
* [sha2](https://crates.io/crates/sha2): SHA-224 to SHA-512 for the hashing ECDSA and
  RSA mechanisms, PSS and OAEP, and SHA-256 under HKDF.
* [sha1](https://crates.io/crates/sha1): SHA-1, only for OAEP, where some
  applications still ask for it.
* [shake](https://crates.io/crates/shake): SHAKE256, which the PKCS#11 module uses
  to compute ML-DSA's mu from the public key, context and message.
* [hkdf](https://crates.io/crates/hkdf): HKDF-SHA256, deriving the key a PIN opens
  from the PIN and the device secret.
* [argon2](https://crates.io/crates/argon2): Argon2id, deriving the backup key from
  the officer's passphrase.

On the chip, the Xous `keystore` service wraps the token's own record under its
master key (AES key wrap, and the collateral keys in OEM mode), and random numbers
come from the chip's TRNG through Xous. Both are in
[xous-core](https://github.com/betrusted-io/xous-core), used from our fork.

## THE CHIP'S ENGINES

Parts of RSA, ECDSA and AES-GCM run on the engines of the chip's security engine
(SCE). Each engine must give known answers at start-up, or the operations it would
do stay in software; an engine that fails an operation is not used for it. Secrets
pass through the engines, whose power behaviour and what they keep inside between
operations are not known. Their RAM is zeroed after each operation.

### RSA

The modular exponentiation of a private operation runs on the public-key engine,
with this project's own padding and blinding around it
(`device/core/src/rsa_engine.rs`).

- The base and the exponent are blinded. The exponent's blinding is fresh each
  time. The base's is squared from one operation to the next and made afresh every
  32, as OpenSSL does, and is forgotten at logout.
- Every result is checked before it is used.
- The engine's time follows the exponent's length and, at 1 ms resolution, nothing
  else.

Key generation uses the engine to turn down composite candidates, with a Fermat
test to base 2. Every candidate it lets through is then tested in software, as the
rsa crate tests its primes, so a faulty engine can slow key generation down but
cannot pass a composite. The candidate primes, which are secret, pass through the
engine.

### ECDSA

Signing on P-384 and P-521 multiplies the base point by the nonce on the engine
(`device/core/src/ecdsa_engine.rs`). The nonce (RFC 6979) and the rest of the
signature are worked out in software with the ecdsa crate's own arithmetic, so the
signature is the one software makes.

- The engine is given k + n or k + 2n, whichever is one bit longer than the group
  order n, so its time is the same for every nonce. The nonce, which is secret,
  passes through the engine.
- The point it returns must lie on the curve, or the signature is made in software.
- A point on the curve can still be the wrong one, and two signatures of one digest
  with the same nonce but different r give away the key. So every signature is
  verified against the key's stored public key before it is returned: u1·G and u2·Q
  are worked out on the engine too, with scalars unrelated to the nonce, and added
  in software. A signature that does not verify is made again in software, and the
  engine is not used for curves until the device restarts. This costs two more
  multiplications per signature.

An EC key's public key, when the key is made and when the stored keys are read
after power comes up, is worked out the same way, with the secret key on the
engine. It is checked only to lie on the curve.

### AES-GCM

The counter mode runs on the AES engine (`device/xous/src/aes_engine.rs`), which
masks its intermediate values with a seed software sets. GHASH, the tag and its
check are software (`device/core/src/crypto.rs`).

- Unlike the public-key engine's results, the keystream is not checked: a fault
  while encrypting would give a wrong ciphertext with a valid tag.
- While decrypting, the tag is checked before the plaintext is returned.
- Key records and backups are sealed in software.

## SEE ALSO

[README.md](README.md), [docs/token.md](docs/token.md),
[BENCHMARK.md](BENCHMARK.md), [LICENSE.md](LICENSE.md).
