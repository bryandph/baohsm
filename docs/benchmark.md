# BENCHMARK

Times measured on a Baochip-1x Dabao board on 2026-12-11, with the CPU clock at
350 MHz (`fclk` 700 MHz, `hclk` 175 MHz, VCO 2.1 GHz). [development.md](development.md)
says how to run the benchmarks.

## TOKEN

`nix run .#bench -- --device PATH --rsa 3072,4096` (`scripts/bench.py`): 10 timed
rounds of each operation after one untimed warm-up, and 3 key generations of each
kind, at commit `619ef1f`, on `RAH94S` in OEM mode with collateral in its key
derivation. Each time is the wall-clock time on the host of one PKCS#11 call (two for
logout and login), USB link included. ECDSA signs with `CKM_ECDSA_SHA384` on P-384
and `CKM_ECDSA_SHA512` on P-521, RSA with SHA-256 and MGF1-SHA-256, and the PKCS#11
module hashes each message on the host.

RSA private operations, the primality screening in RSA key generation, and the point
multiplications in ECDSA signing and its check use the chip's public-key engine;
AES-GCM's counter mode uses its AES engine. Everything else is software, including
the public key of a new EC key.

The ECDSA signing rows are from a second run on 2026-12-12, of 20 rounds, with the
nonce split into two random shares, each multiplied on the engine (see ECDSA in
[security.md](security.md)). The split adds one multiplication: unsplit, signing
took 49.3 ms on P-384 and 95.9 ms on P-521.

| operation | n | min | median | max | throughput |
|---|---|---|---|---|---|
| random, 32 bytes | 10 | 412 µs | 433 µs | 503 µs | 72.2 KiB/s |
| random, 1 KiB | 10 | 5.6 ms | 5.6 ms | 5.6 ms | 179.0 KiB/s |
| logout and login | 10 | 3.7 ms | 3.9 ms | 4.0 ms |  |
| find all objects | 10 | 379 µs | 401 µs | 413 µs |  |
| AES-256 key generation | 3 | 4.8 ms | 4.9 ms | 4.9 ms |  |
| AES-GCM encrypt, 64 bytes | 10 | 2.3 ms | 2.3 ms | 2.3 ms | 27.3 KiB/s |
| AES-GCM encrypt, 1 KiB | 10 | 3.9 ms | 4.0 ms | 4.0 ms | 252.9 KiB/s |
| AES-GCM encrypt, 12 KiB | 10 | 24.6 ms | 24.6 ms | 24.7 ms | 487.8 KiB/s |
| P-384 key generation | 3 | 153.7 ms | 153.8 ms | 153.8 ms |  |
| P-384 ECDSA sign, 1 KiB | 20 | 63.3 ms | 63.4 ms | 67.8 ms |  |
| P-521 key generation | 3 | 319.1 ms | 319.2 ms | 323.4 ms |  |
| P-521 ECDSA sign, 1 KiB | 20 | 125.5 ms | 125.6 ms | 130.1 ms |  |
| RSA-3072 key generation | 3 | 4.70 s | 5.72 s | 5.82 s |  |
| RSA-3072 PKCS#1 v1.5 sign, SHA-256 | 10 | 83.0 ms | 83.1 ms | 83.2 ms |  |
| RSA-3072 PSS sign, SHA-256 | 10 | 83.5 ms | 83.5 ms | 83.6 ms |  |
| RSA-3072 OAEP decrypt, SHA-256 | 10 | 77.8 ms | 83.7 ms | 150.0 ms |  |
| RSA-4096 key generation | 3 | 11.70 s | 14.34 s | 16.24 s |  |
| RSA-4096 PKCS#1 v1.5 sign, SHA-256 | 10 | 166.8 ms | 166.8 ms | 166.9 ms |  |
| RSA-4096 PSS sign, SHA-256 | 10 | 167.2 ms | 167.3 ms | 167.4 ms |  |
| RSA-4096 OAEP decrypt, SHA-256 | 10 | 158.0 ms | 167.4 ms | 283.6 ms |  |
| Ed25519 key generation | 3 | 21.8 ms | 21.8 ms | 21.9 ms |  |
| Ed25519 sign, 64 bytes | 10 | 36.2 ms | 36.3 ms | 36.3 ms |  |
| Ed25519 sign, 1 KiB | 10 | 39.4 ms | 39.4 ms | 39.5 ms |  |
| ML-DSA-44 key generation | 3 | 52.1 ms | 52.2 ms | 56.6 ms |  |
| ML-DSA-44 sign, 1 KiB | 10 | 25.3 ms | 82.4 ms | 204.7 ms |  |
| ML-DSA-65 key generation | 3 | 82.9 ms | 83.0 ms | 83.0 ms |  |
| ML-DSA-65 sign, 1 KiB | 10 | 34.1 ms | 100.2 ms | 363.4 ms |  |
| ML-DSA-87 key generation | 3 | 131.6 ms | 131.7 ms | 131.7 ms |  |
| ML-DSA-87 sign, 1 KiB | 10 | 46.9 ms | 124.8 ms | 327.3 ms |  |

AES-GCM decryption takes the same time as encryption, and destroying a key takes
2.4 to 6.5 ms. The token held no objects when the run began, so finding all objects
is the cost of an empty list; with 10 objects, at commit `f40f2fc`, it took 3.4 ms.

RSA key generation varies with how long the search for primes runs, and ML-DSA
signing with how many attempts a signature takes, so their medians move from run to
run: at commit `f40f2fc` they were 5.64 s and 11.96 s for RSA-3072 and 4096 keys,
and 58 ms, 78 ms and 109 ms for ML-DSA-44, 65 and 87 signatures. The first ML-DSA
signature with a key includes expanding it; the token keeps expanded keys between
signatures. Every other median is within 0.5 ms of that run's, and P-384 and P-521
key generation within 1 ms of the run at commit `756b96d`, where the public key of a
new EC key was worked out in software (16.9 ms and 30.8 ms on the engine before it).

Each RSA key keeps a blinding pair, and one operation in 32 makes a fresh one: in a
run of 40 at commit `1501486`, those took 150 ms at 3072 bits and 280 ms at 4096.
The slowest OAEP decryptions in the table, 150.0 ms and 283.6 ms, are such
operations.

Earlier times with the same operations in software, or on the engine in another way:

- RSA key generation in software, at commit `1501486`: 28 s to 73 s at 3072 bits,
  20 s to 4 minutes at 4096.
- ECDSA signing in software, at commit `664aa29`: 306 ms on P-384 and 637 ms on
  P-521. On the engine without verifying each signature, at commit `8a0257b`:
  21.3 ms and 37.3 ms.
- EC key generation, at commit `7e74d97`: 154 ms and 320 ms.
- ML-DSA signing, expanding the key for every signature, at commit `9d47d79`:
  medians of 80 ms, 187 ms and 216 ms.

With RSA in software, at commit `d6baced`, a private operation took 1.51 s with a
3072-bit key and 3.15 s with a 4096-bit one: the engine makes them 18 and 19 times
faster. Of the 83 ms for RSA-3072, about 65 ms is the engine's long
exponentiation; the rest is the link, a short exponentiation that checks the
result and a few multiplications. Making a blinding pair adds an inversion in
software, about 65 ms at 3072 bits and 115 ms at 4096. With a fresh pair for
every operation, at commit `147cf8e`, the medians were 143 ms and 276 ms.

## PUBLIC-KEY ENGINE

`nix build .#uf2-oem-test-pke-bench`, flashed and run once, before the token used
the engine. It times x^e mod n on the chip's public-key engine (PKE) and in software
with crypto-bigint 0.7, on the same board, for a random odd modulus and random base
and exponent. Times are measured on the chip around each operation, operand copies
included, at 1 ms resolution. Every result that was also computed in software
matched it.

The PKE ran at 174 MHz: PLL1 at VCO/12 (`IPCPLLQ` 0x2320) and the clock gate at
0xff. See the note on `bao1x-pke-clock` in [development.md](development.md).

| modulus bits | exponent bits | PKE median (n) | crypto-bigint median (n) | speedup |
|---|---|---|---|---|
| 1536 | 1536 | 11 ms (5) | 435 ms (3) | 39.5 |
| 1536 | 1664 | 12 ms (5) | 471 ms (3) | 39.2 |
| 1792 | 1664 | 15 ms (5) | 636 ms (3) | 42.4 |
| 2048 | 2048 | 22 ms (5) | 1.015 s (3) | 46.1 |
| 2048 | 2176 | 23 ms (5) | 1.077 s (3) | 46.8 |
| 2304 | 2176 | 28 ms (5) | 1.357 s (3) | 48.5 |
| 3072 | 3072 | 62 ms (3) | 3.367 s (1) | 54.3 |
| 4096 | 4096 | 134 ms (3) | 7.918 s (1) | 59.1 |

- The spread of the PKE's times was 1 ms or less in every row.
- In software a 3072-bit modular inverse takes 64 ms, x^65537 33 ms and a
  multiplication 3 ms; at 4096 bits, 114 ms, 58 ms and 5 ms.
- Loading a modulus takes 1 to 7 ms, including the 6144-bit dummy multiply the
  engine needs before each new modulus.
- An RSA-1024 known answer, m^d mod n, passed three times out of three at 5 ms
  each, each after loading a different 256-bit modulus.
- The rows with a 1664-bit and a 2176-bit exponent are what one half of a private
  operation costs as the `rsa` crate runs it with blinding: the exponent is 128
  bits longer than the prime, and the modulus is the prime times a random factor,
  which the PKE pads to the next multiple of 256 bits. An RSA private operation
  done that way is two such halves. The token does not split the operation: it
  runs one exponentiation over the whole modulus, with an exponent 128 bits longer
  than the modulus, which the last two rows come closest to.

A later build of the same bench multiplies points on P-256, P-384 and P-521: the
engine's point multiplication (k times a point, affine in and out) against the
p256, p384 and p521 crates' `ProjectivePoint` multiplication. Every result matched.

| curve | PKE median | software median | speedup |
|---|---|---|---|
| P-256 | 5 ms | 44 ms | 8.8 |
| P-384 | 11 ms | 148 ms | 13.5 |
| P-521 | 25 ms | 314 ms | 12.6 |

- At 1 ms resolution the engine's time follows the length of the scalar and nothing
  else: scalars of the same length with few or many bits set take the same time.
  Finer timing in [security.md](security.md), TIMING, does find a dependence.
- The engine converts the curve's `a` in place when it converts a point, so the
  curve is loaded again before every multiplication, and the MIMMCR register must
  be 0. Loading a modulus after a longer one, or after another of the same length,
  gives wrong answers unless the cores are reset first, which takes under 1 ms.
- A scalar of 2n + 1, n the group order, gives a wrong point: the ladder passes
  through n·G, the point at infinity, which the engine's formulas do not handle.
- With a 1536-bit modulus and one base, a 1664-bit exponent took 12 ms whether it
  was random, had two bits set or had all bits set, and a 1109-bit exponent took
  8 ms. At this resolution the time follows the exponent's length and not its
  bits. Nothing finer was measured.

## SOFTWARE ON THE CHIP

`nix build .#uf2-oem-test-soft-bench`, flashed and run once. It times, on the chip
and without the USB link, the software the token runs for AES-GCM and ML-DSA, split
into the parts an engine or a change of approach could take over. Each time is the
mean of the runs shown.

| operation | time | runs |
|---|---|---|
| AES-256-GCM key schedule | 60 µs | 200 |
| GCM, nothing to encrypt | 35 µs | 200 |
| GCM encrypt, 64 bytes | 150 µs | 20 |
| GCM encrypt, 1 KiB | 1.3 ms | 20 |
| GCM encrypt, 12 KiB | 14.6 ms | 20 |
| GHASH over 12 KiB (associated data only) | 4.7 ms | 20 |
| SHAKE256, absorb 16 KiB | 26.9 ms | 10 |
| SHAKE128, squeeze 16 KiB | 21.9 ms | 10 |

| | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| key expansion from the seed | 38.6 ms | 64.4 ms | 106.8 ms |
| public key from the expanded key | 8.2 ms | 12.8 ms | 18.8 ms |
| sign with an expanded key, min | 21 ms | 28 ms | 40 ms |
| sign with an expanded key, median | 54 ms | 73 ms | 72 ms |
| sign with an expanded key, mean | 70 ms | 134 ms | 93 ms |
| sign with an expanded key, max | 183 ms | 489 ms | 196 ms |

- Of 12 KiB of AES-GCM, 9.9 ms is AES in counter mode and 4.7 ms is GHASH. The
  token's 28.4 ms for the same call, all in software, leaves about 14 ms for the
  link. The chip's AES engine does ECB, CBC, CTR, CFB and OFB but not GCM, so it
  can take over at most the counter mode; AES ENGINE measures it.
- Key expansion is mostly SHAKE128 making the matrix A. The token keeps the
  expanded keys it last signed with, so a signature costs the expansion only the
  first time. Signing takes a varying number of attempts; the signing rows are from
  20 signatures of one message with fresh randomness.
- The hash engine has one fixed SHA-3 setting and the public-key engine works on
  big numbers, so neither fits ML-DSA's SHAKE or its arithmetic.

## AES ENGINE

The same image first checks the SCE's AES engine against the aes crate and times
it, through a driver after `aes.c` in Crossbar's SDK
(`device/xous/src/aes_engine.rs`). The token's AES-GCM uses the same driver.

- ECB with AES-256 gave the FIPS-197 appendix C.3 answer, and 12 KiB matched the
  aes crate.
- Counter mode with the `CTR_ZERO` flag in `SFR_OPTLTX` is GCM's: the low 32 bits
  of the counter block count up big-endian and wrap without carrying. Over 12 KiB in
  256-byte pieces it matched GCM's keystream, from a counter of 2 and across a wrap
  of the low word, where a 128-bit counter would differ. Without the flag, every
  block after the first is wrong.
- The engine takes its key, input and output through 256-byte segments of SCE RAM
  and can mask its intermediate values with a seed software sets
  (`SFR_MASKSEED`). Neither this firmware nor Xous sets one. The core itself is
  not in the published RTL.

| operation | engine | software |
|---|---|---|
| AES-256 key schedule | 20 µs | 60 µs |
| ECB, 12 KiB | 2.5 ms | 17 ms |
| CTR, 12 KiB | 2.5 ms | 9.75 ms |

Engine times include copying to and from SCE RAM. Software ECB encrypts one block
at a time; software CTR is its share of `Aes256Gcm`, which works on several blocks
at once. With the engine's counter mode and GHASH in software, 12 KiB of AES-GCM
was estimated at about 7.3 ms on the chip instead of 14.6 ms.

Through the token (`--only aes --rounds 10`), the engine took a call from the host,
at commit `8a0257b`, from 28.4 ms to 22.3 ms for 12 KiB and from 4.2 ms to 3.7 ms
for 1 KiB; 64 bytes went from 2.1 ms to 2.2 ms. The token table, measured after the
device began zeroing the buffers a request passes through (`4e62b7a`), has 24.6 ms
and 4.0 ms.
