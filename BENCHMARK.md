# BENCHMARK

Times measured on a Baochip-1x Dabao board, on 2026-12-11. The CPU clock was
350 MHz (`fclk` 700 MHz, `hclk` 175 MHz, VCO 2.1 GHz). `DEVELOPMENT.md` says how to
run both benchmarks.

## TOKEN

`nix run .#bench -- --device PATH --rounds 5 --keygen-rounds 2 --rsa 3072,4096`
against the firmware of commit `d6baced`. Each time is the wall-clock time of one
PKCS#11 call on the host, USB link included. All arithmetic is in software on the
chip.

| operation | n | min | median | max | throughput |
|---|---|---|---|---|---|
| random, 32 bytes | 5 | 416 µs | 419 µs | 464 µs | 74.5 KiB/s |
| random, 1 KiB | 5 | 5.5 ms | 5.5 ms | 5.5 ms | 181.4 KiB/s |
| logout and login | 5 | 4.1 ms | 4.1 ms | 4.1 ms | |
| find all objects | 5 | 786 µs | 846 µs | 850 µs | |
| AES-256 key generation | 2 | 4.9 ms | 5.0 ms | 5.0 ms | |
| AES-GCM encrypt, 64 bytes | 5 | 2.1 ms | 2.1 ms | 2.1 ms | 29.3 KiB/s |
| AES-GCM encrypt, 1 KiB | 5 | 4.1 ms | 4.1 ms | 4.2 ms | 242.2 KiB/s |
| AES-GCM encrypt, 12 KiB | 5 | 28.5 ms | 28.6 ms | 28.6 ms | 420.1 KiB/s |
| P-384 key generation | 2 | 153.6 ms | 155.8 ms | 158.1 ms | |
| P-384 ECDSA sign, 1 KiB | 5 | 306.9 ms | 307.0 ms | 307.0 ms | |
| P-521 key generation | 2 | 319.1 ms | 319.2 ms | 319.3 ms | |
| P-521 ECDSA sign, 1 KiB | 5 | 639.8 ms | 640.0 ms | 640.2 ms | |
| RSA-3072 key generation | 2 | 40.42 s | 61.37 s | 82.32 s | |
| RSA-3072 PKCS#1 v1.5 sign, SHA-256 | 5 | 1.51 s | 1.51 s | 1.51 s | |
| RSA-3072 PSS sign, SHA-256 | 5 | 1.51 s | 1.51 s | 1.51 s | |
| RSA-3072 OAEP decrypt, SHA-256 | 5 | 1.51 s | 1.51 s | 1.51 s | |
| RSA-4096 key generation | 2 | 139.73 s | 139.76 s | 139.78 s | |
| RSA-4096 PKCS#1 v1.5 sign, SHA-256 | 5 | 3.15 s | 3.15 s | 3.15 s | |
| RSA-4096 PSS sign, SHA-256 | 5 | 3.15 s | 3.15 s | 3.15 s | |
| RSA-4096 OAEP decrypt, SHA-256 | 5 | 3.15 s | 3.15 s | 3.16 s | |
| Ed25519 key generation | 2 | 21.9 ms | 22.0 ms | 22.0 ms | |
| Ed25519 sign, 64 bytes | 5 | 36.2 ms | 36.2 ms | 36.3 ms | |
| Ed25519 sign, 1 KiB | 5 | 39.2 ms | 39.3 ms | 39.3 ms | |
| ML-DSA-44 key generation | 2 | 52.1 ms | 54.5 ms | 56.8 ms | |
| ML-DSA-44 sign, 1 KiB | 5 | 63.6 ms | 144.7 ms | 177.2 ms | |
| ML-DSA-65 key generation | 2 | 83.1 ms | 83.1 ms | 83.1 ms | |
| ML-DSA-65 sign, 1 KiB | 5 | 251.2 ms | 273.6 ms | 601.5 ms | |
| ML-DSA-87 key generation | 2 | 131.6 ms | 131.7 ms | 131.8 ms | |
| ML-DSA-87 sign, 1 KiB | 5 | 153.0 ms | 188.5 ms | 338.7 ms | |

AES-GCM decryption takes the same time as encryption, and destroying a key takes
2.3 to 6.4 ms. RSA key generation varies with how long the search for primes runs,
and ML-DSA signing with how many attempts a signature takes.

## PUBLIC-KEY ENGINE

`nix build .#uf2-oem-test-pke-bench`, flashed and run once. It times x^e mod n on
the chip's public-key engine (PKE) and in software with crypto-bigint 0.7, on the
same board, for a random odd modulus and random base and exponent. Times are
measured on the chip around each operation, operand copies included, at 1 ms
resolution. Every result that was also computed in software matched it.

The PKE ran at 174 MHz: PLL1 at VCO/12 (`IPCPLLQ` 0x2320) and the clock gate at
0xff. See the note on `bao1x-pke-clock` in `DEVELOPMENT.md`.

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
- Loading a modulus takes 1 to 7 ms. It includes the 6144-bit dummy multiply the
  engine needs before each new modulus.
- An RSA-1024 known answer, m^d mod n, passed three times out of three at 5 ms
  each, each after loading a different 256-bit modulus.
- The rows with a 1664-bit and a 2176-bit exponent are what one half of a private
  operation costs as the `rsa` crate runs it with blinding: the exponent is 128
  bits longer than the prime, and the modulus is the prime times a random factor,
  which the PKE pads to the next multiple of 256 bits. An RSA private operation is
  two such halves.
- With a 1536-bit modulus and one base, a 1664-bit exponent took 12 ms whether it
  was random, had two bits set or had all bits set, and a 1109-bit exponent took
  8 ms. At this resolution the time follows the exponent's length and not its
  bits. Nothing finer was measured.
