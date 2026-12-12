# SECURITY

## SCOPE

The device is meant to stop a compromised host from copying keys. It makes no claim
against an attacker with physical access and lab equipment.

No warranty or guarantee of security is given for this project. Consider it
research-grade, and unsuitable for any use outside a lab. The limits that are known
are listed under SECURITY CONSIDERATIONS in [token.md](token.md).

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

Each engine is also checked against software on random inputs
(`device/core/src/engine_check.rs`). The check compares the engine's own answers
and the glue built on them, called so that its fallback to software cannot hide a
wrong answer:

- modular exponentiation at 3072 and 4096 bits, with exponents of 17 bits, of the
  modulus's length and 128 bits longer as in a blinded private operation, then RSA
  signing (PKCS#1 v1.5 and PSS) and OAEP decryption with fixed test keys, blinding
  included;
- multiplication of the base point by scalars in the form the signing glue sends
  them, and of other points, on P-384 and P-521, then ECDSA signing;
- the AES counter mode at every length from 1 to 80 bytes and on each side of
  longer block boundaries up to the longest request, at odd offsets in memory and
  with counters about to wrap, then whole AES-256-GCM messages, which must also open
  and refuse a changed tag.

CI runs the check against a software model of the engine interface, faithful and
faulty.

On the development board everything agreed except the base point times 1 and times
n - 1, sent as n + 1 and 2n - 1: their ladders pass through n·G, the point at
infinity, which the engine's formulas do not handle, and it returns a wrong point.
The check reports these as a known limit. A scalar from a random k meets this with
a chance near 2^-380, and a signature made with a wrong point does not verify and is
made again in software. The `engine-check` board image runs it on the chip; its result for the
development board is kept with the project's plan.

The driver resets the security engine's cores before each new modulus and each
point multiplication. In the published RTL that reset reaches the public-key,
AES, hash and ALU cores, but not the random number generator, which only the
chip's own reset clears.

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

A new EC key's public key is worked out in software. That is the public key
the world is told, and the engine's answer could only be checked to lie on the
curve: a wrong one would be the base point times a number close to the key.

When the stored keys are read after power comes up, each EC key's public key is
worked out on the engine, with the secret key as the scalar, and checked only to
lie on the curve. A wrong one there is not stored; it would be reported to the
host until the next power-up, and signatures would be made in software, since
none would verify against it.

### AES-GCM

The counter mode over the data runs on the AES engine
(`device/xous/src/aes_engine.rs`). The hash key H and the block that masks the
tag are encrypted in software, and GHASH, the tag and its check are software too
(`device/core/src/crypto.rs`), so no tag rests on what the engine answered.

- Unlike the public-key engine's results, the keystream is not checked: a fault
  while encrypting would give a wrong ciphertext with a valid tag.
- While decrypting, the tag is checked, in software, before the plaintext is
  returned.
- At start-up the engine must give GCM's known answers, and the same keystream
  for a message of several 256-byte pieces as for each of its blocks asked for
  alone. A counter that started again with each piece would repeat keystream
  inside a message.
- The engine can mask its intermediate values with a seed software sets
  (`SFR_MASKSEED`). This firmware does not set one, and neither does Xous, so
  no masking should be assumed. The core is not in the published RTL, and how
  the seed is loaded has not been tried on the chip.
- Key records and backups are sealed in software.

## SEE ALSO

[README.md](../README.md), [token.md](token.md),
[benchmark.md](benchmark.md), [LICENSE.md](../LICENSE.md).
