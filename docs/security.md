# SECURITY

## SCOPE

The device is meant to stop a compromised host from copying keys. It makes no claim
against an attacker with physical access and lab equipment.

The board protects nothing yet: its A0 silicon lets boot0 be rewritten, and its
images are signed with public test keys (see [README.md](../README.md) and
[oem-signing.md](oem-signing.md)). No warranty or guarantee of security is given.
Treat the project as research-grade and unsuitable for use outside a lab. The known
limits are listed under SECURITY CONSIDERATIONS in [token.md](token.md).

## CRYPTOGRAPHY

The cryptography is in `device/core/src/crypto.rs` and the modules beside it, built
on these crates, all but one from the [RustCrypto](https://github.com/RustCrypto)
project. None has been audited for this use, and their power behaviour on the chip
has not been measured.

* [aes-gcm](https://crates.io/crates/aes-gcm), with [aes](https://crates.io/crates/aes):
  AES-256-GCM for `CKM_AES_GCM`, and for sealing PIN records, key records and
  backups.
* [p384](https://crates.io/crates/p384) and [p521](https://crates.io/crates/p521),
  with [ecdsa](https://crates.io/crates/ecdsa) and
  [rfc6979](https://crates.io/crates/rfc6979): EC key generation and ECDSA
  signatures on P-384 and P-521, with deterministic nonces.
* [rsa](https://crates.io/crates/rsa), with
  [crypto-bigint](https://crates.io/crates/crypto-bigint) and
  [crypto-primes](https://crates.io/crates/crypto-primes): RSA-3072 and 4096 key
  generation, PKCS#1 v1.5 and PSS signatures, and OAEP decryption.
* [ed25519-dalek](https://crates.io/crates/ed25519-dalek): Ed25519 key generation
  and signatures. It is from the dalek-cryptography project, not RustCrypto.
* [ml-dsa](https://crates.io/crates/ml-dsa): ML-DSA-44, 65 and 87 (FIPS 204) key
  generation and signatures.
* [shake](https://crates.io/crates/shake): SHAKE256, to compute ML-DSA's mu from the
  public key, context and message, on the device or in the PKCS#11 module.
* [ghash](https://crates.io/crates/ghash): GHASH, for AES-GCM whose counter mode runs
  on the AES engine.
* [sha2](https://crates.io/crates/sha2): SHA-224 to SHA-512 for PSS, OAEP and RFC 6979
  nonces, and SHA-256 under HKDF. The PKCS#11 module hashes the message itself for
  the hashing ECDSA and RSA mechanisms.
* [sha1](https://crates.io/crates/sha1): SHA-1, only for OAEP, where some
  applications still ask for it.
* [hkdf](https://crates.io/crates/hkdf): HKDF-SHA256, deriving from a PIN and the
  device secret the key that seals the token key under that PIN.
* [argon2](https://crates.io/crates/argon2): Argon2id, deriving the backup key from
  the officer's passphrase.

On the chip, the Xous `keystore` service wraps the token state under its master key
(AES key wrap), into which OEM mode mixes the collateral keys. PIN attempts are
counted on the chip's one-way counters (`device/core/src/tries.rs`), and random
numbers come from the fork's in-process Dabao Trng. Two Xous server IDs seed
ChaCha8 with 256 bits. It mixes in fresh seed material by XOR every 128 draws.
The kernel enables the chip's parity filter and leaves HEALTHEST_EN off. A seed
failure panics. The generator's state can remain in process memory.

## THE CHIP'S ENGINES

Parts of RSA, ECDSA and AES-GCM run on the engines of the chip's security engine
(SCE). Each engine must give known answers at start-up, or its operations stay in
software. An operation the engine fails, or answers wrongly where the answer is
checked, is done again in software. Secrets pass through the engines, whose power
behaviour and what they keep inside between operations are not known. The engines'
RAM is zeroed after each operation.

Each engine is also checked against software on random inputs
(`device/core/src/engine_check.rs`). The check compares the engine's own answers and
the glue built on them, called directly so that the glue's fallback to software
cannot hide a wrong answer:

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
faulty. On the board it runs in the image from `nix build
.#uf2-oem-test-engine-check`; its result for the development board is kept with the
project's plan.

On the development board everything agreed except the base point times 1 and times
n - 1, sent as n + 1 or 2n + 1 and as 2n - 1: their ladders pass through n·G, the
point at infinity, which the engine's formulas do not handle, and it returns a wrong
point. The check reports these as a known limit. A random scalar meets this with a
chance near 2^-380, and a signature made with a wrong point does not verify and is
made again in software.

The driver resets the SCE's cores before each new modulus and each point
multiplication. In the published RTL that reset reaches the public-key, AES, hash and
ALU cores, but not the random number generator, which only the chip's own reset
clears.

### RSA

The modular exponentiation of a private operation runs on the public-key engine,
with this project's own padding and blinding around it
(`device/core/src/rsa_engine.rs`).

- The base and the exponent are blinded. The exponent's blinding, a random 128-bit
  multiple of the totient, is fresh each time. The base's is squared from one
  operation to the next and made afresh every 32, as OpenSSL does, and is forgotten
  at logout.
- Every result is raised to e on the engine and compared with the input before it is
  used.
- The engine's time follows the exponent's length and, at 1 ms resolution, nothing
  else.

Key generation uses the engine to turn down composite candidates, with a Fermat
test to base 2. Every candidate it lets through is then tested in software with
crypto-primes, as the rsa crate tests its primes, so a faulty engine can slow key
generation down but cannot pass a composite. The candidate primes, which are secret,
pass through the engine.

### ECDSA

Signing on P-384 and P-521 multiplies the base point by the nonce on the engine
(`device/core/src/ecdsa_engine.rs`). The nonce (RFC 6979) and the rest of the
signature are worked out in software with the ecdsa crate's arithmetic, so the
signature is the one software makes.

- The engine never sees the nonce k. For each signature a random k1 is drawn from
  the chip's generator, and k·G is worked out as k1·G + (k − k1)·G: each share is
  multiplied on the engine and the two points are added in software. Each share
  alone is uniform and unrelated to k, so the engine's time, which depends on its
  scalar (see TIMING), says nothing of the nonce. If no random share can be drawn,
  the signature is made in software.
- Each share is sent as s + n or s + 2n, whichever is one bit longer than the group
  order n, so its length does not show either.
- The points the engine returns must lie on the curve, or the signature is made in
  software.
- A point on the curve can still be the wrong one, and two signatures of one digest
  with the same nonce but different r give away the key. So every signature is
  verified against the key's stored public key before it is returned: u1·G and u2·Q
  are worked out on the engine, with scalars unrelated to the nonce, and added in
  software. A signature that does not verify is made again in software, and the
  engine is not used for curves until the device restarts. That makes four
  multiplications on the engine per signature.

A new EC key's public key is worked out in software. That is the public key the world
is told, and the engine's answer could only be checked to lie on the curve: a wrong
one would be the base point times a number close to the key.

When the stored keys are first read after power-up, at the first user login or
backup, each EC key's public key is worked out on the engine as d1·G + (d - d1)·G,
for a d1 drawn at random, as a nonce is split for signing (see TIMING), and checked
only to lie on the curve. A wrong one is kept only in memory: it would be reported
to the host until the next power-up, and signatures would be made in software, since
none would verify against it.

### AES-GCM

The counter mode over the data runs on the AES engine
(`device/xous/src/aes_engine.rs`). The hash key H and the block that masks the tag
are encrypted in software, and GHASH, the tag and its check are software too
(`device/core/src/crypto.rs`), so no tag rests on what the engine answered.

- The driver checks SFR_FRERR on completion. Software recomputes the first
  keystream block of every 256-byte transfer, including partial tails. An error
  or mismatch discards the result and triggers software fallback. A fault confined
  to an unchecked block can still expose plaintext or corrupt authenticated data.
- While decrypting, the tag is checked, in software, before the plaintext is
  returned.
- At start-up the engine must give GCM's known answers, and the same keystream for
  a message of several 256-byte pieces as for each of its blocks asked for alone. A
  counter that started again with each piece would repeat keystream inside a
  message.
- The engine can mask its intermediate values with a seed software sets
  (`SFR_MASKSEED`). Neither this firmware nor Xous sets one, so no masking should be
  assumed. The core is not in the published RTL, and how the seed is loaded has not
  been tried on the chip.
- PIN records, key records and backups are sealed in software.

## TIMING

A compromised host can time every answer, so timing over USB is in scope. It was
measured on a Dabao (RAH94S) on 2026-12-12 as dudect does: two classes of input in
random order, compared with Welch's t-test over every time and below several
percentiles, |t| over 4.5 counting as a difference. On the chip,
`device/core/src/timing.rs` timed each operation with the RISC-V `cycle` counter
(350 MHz), in the image from `nix build .#uf2-oem-test-timing`; its PIN check is the
record's check alone, without the one-way counter. Through the link,
`nix run .#timing` (`scripts/timing.py`) timed `C_Login`, `C_Sign` and `C_Decrypt`
with the host's clock. See [development.md](development.md).

On the chip, in cycles (means of each class, then t):

| Operation | Classes | Means | t |
| --- | --- | --- | --- |
| PIN check | wrong in the first byte, in the last | 127,756, 127,664 | -2.02 |
| PIN check | random wrong, right but for the last byte | 127,739, 127,824 | -2.88 |
| AES-GCM decryption, engine | tag wrong in the first byte, in the last | 103,612, 103,559 | 1.82 |
| AES-GCM decryption, software | tag wrong in the first byte, in the last | 44,757, 44,750 | 1.88 |
| ECDSA P-384, engine | key A, key B, random digests | 16,525,151, 16,524,386 | -0.71 |
| ECDSA P-521, engine | key A, key B, random digests | 32,836,915, 32,838,403 | -1.29 |
| ECDSA P-384, software | key A, key B, random digests | 106,918,357, 106,917,991 | 2.20 |
| ECDSA P-521, software | key A, key B, random digests | 223,605,733, 223,603,756 | -1.20 |
| RSA-3072 PKCS#1 v1.5, engine, blinded | key A, keys B and C, random messages | 29,255,771, 29,187,884 | 1.16 |
| P-384 nonce times G, engine | fixed nonce A, fixed nonce B | 3,962,155, 3,957,273 | 87.65 |
| P-384 nonce times G, engine | few bits set, many | 3,960,604, 3,960,703 | -0.98 |
| P-384 nonce times G, engine | top byte zero, random | 3,959,944, 3,960,171 | -2.32 |
| P-521 nonce times G, engine | fixed nonce A, fixed nonce B | 8,685,261, 8,691,106 | -121.59 |
| P-521 nonce times G, engine | few bits set, many | 8,688,492, 8,688,230 | 2.10 |
| P-521 nonce times G, engine | top byte zero, random | 8,688,525, 8,688,058 | 3.74 |
| P-384 nonce, split into random shares | fixed nonce A, fixed nonce B | 9,003,870, 9,004,025 | -2.16 |
| P-521 nonce, split into random shares | fixed nonce A, fixed nonce B | 19,200,951, 19,201,189 | -0.86 |

The "nonce times G" rows time the engine's own multiplication by an unsplit nonce.
The last two rows time what signing does (see ECDSA); they come from a second run of
the whole set on the same board, in which nothing else differed either.

The right PIN takes 18,000 cycles longer than a wrong one, since it unseals the
token key; the answer says which it was anyway.

Through the link, in microseconds:

| Call | Classes | Means | t |
| --- | --- | --- | --- |
| `C_Login` | wrong in the first byte, in the last | 1,008.9, 1,013.3 | -1.65 |
| `C_Login` | random wrong, right but for the last byte | 1,005.1, 1,013.3 | -3.51 |
| `C_Decrypt`, AES-GCM | tag wrong in the first byte, in the last | 1,724.9, 1,725.8 | -1.09 |
| `C_Sign`, ECDSA P-384 | key A, key B, random digests | 48,667.8, 48,663.4 | 1.16 |
| `C_Sign`, ECDSA P-521 | key A, key B, random digests | 95,383.8, 95,403.8 | -3.46 |
| `C_Sign`, RSA-3072 | key A, key B, random messages | 86,356.8, 86,309.0 | 4.59 |

A right login takes 3.4 ms against 1.0 ms for a wrong one, as it also writes the
token state. One `C_Sign` with ECDSA P-384 varies by about 85 µs from call to call.

RSA through the link came out at t 4.59, just over the threshold, for 48 µs in
86 ms; on the chip, with the modulus reloaded and blinding kept for each key, it did
not differ. Comparing a fixed key and message with random ones through the link also
gave differences, for ECDSA (49 µs, t -17.9 on P-384) and for RSA (1 ms, t -11.2),
but those classes differ in public inputs too: the engine path verifies each
signature, and the token keeps blinding pairs and the engine's modulus from one call
to the next.

The engine's own multiplication of the base point takes a time that depends on its
scalar. Two fixed nonces differ by about 4,900 cycles (14 µs) on P-384 and 5,800
(17 µs) on P-521, about 0.1% of the multiplication. The difference follows neither
how many bits are set nor whether the nonce is short, the properties that published
lattice attacks on ECDSA nonces (Minerva, TPM-Fail) use and that the one-bit-longer
form s + n or s + 2n is there to hide. What it does follow is not known: the engine
is not in the published RTL. So signing never gives the engine the nonce, only two
random shares of it, and with the nonce split two fixed nonces take the same time.
The split costs one more multiplication: `C_Sign` takes 63.4 ms on P-384 and
125.6 ms on P-521, against 49.3 ms and 95.9 ms unsplit (see
[benchmark.md](benchmark.md)). The software path, used when the engine is absent or
fails, showed no difference.

Working out a stored EC key's public key (see ECDSA) splits the secret key the same
way, so the engine never gets a secret key or a nonce whole.

## SEE ALSO

[README.md](../README.md), [token.md](token.md), [oem-signing.md](oem-signing.md),
[benchmark.md](benchmark.md), [LICENSE.md](../LICENSE.md).
