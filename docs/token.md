# TOKEN

## NAME

token - the baohsm token: roles, PINs, key hierarchy, storage and backup

## DESCRIPTION

The device holds one token. This document describes what the token keeps, how it
protects it, and how its keys are backed up. The requests named here are defined in
[protocol.md](protocol.md).

## ROLES

The token has two roles: the security officer, who sets the token up, manages the
user PIN and takes backups, and the user, who creates and uses keys. The officer is
refused every key operation. There is one login per link; it lasts until `Logout`,
`Reset`, or the link closing.

- `InitToken` on a fresh token sets the officer PIN and the label. On an initialised
  token it needs the officer PIN, then destroys every key, the user PIN and the
  backup passphrase. On a token whose storage cannot be read it needs no PIN, since
  none can be checked, and starts again from nothing; the host module reports such a
  token as uninitialised.
- `InitPin` sets or replaces the user PIN, which also clears a locked user PIN.
- `SetPin` changes the PIN of the role logged in, or the user PIN if nobody is.
- The user PIN locks after 5 wrong attempts in a row and the officer PIN after 10.
  Nothing clears a locked officer PIN: re-initialising needs it too.
- Attempts are counted on the chip's one-way counters (see PIN ATTEMPTS), so neither
  cutting power nor putting back an older copy of storage buys a free guess.

## PIN ATTEMPTS

- Each role has a bank of 16 one-way counters: application counters 0 to 15 for the
  user, 16 to 31 for the officer. A PIN record names one counter and a baseline,
  the counter's value when the PIN was set or last worked. Attempts used are the
  counter less the baseline.
- An attempt raises the counter before the PIN is tried. A PIN that works sets the
  baseline to the counter and writes the token state once.
- Setting a PIN first raises the counter to meet the record being replaced, in case
  power failed before that record's counter was raised. It then sets the new
  baseline 5 (user) or 10 (officer) past the counter, writes the token state, and
  raises the counter to meet it. Every older record of the role, including those
  holding the PINs replaced, then reads as locked. If power fails before the counter
  is raised, the next attempt, or the next PIN set for the role, raises it first.
  Initialising a token whose storage cannot be read first raises both roles'
  counters once more, since the records it cannot read may include such a one.
- A counter wears out at 10,000. When a PIN works and its counter is at 9,000 or more,
  the role moves to the next counter in its bank, set up as for a new PIN. A record
  whose counter's successor has moved reads as locked, so the move retires the old
  counter. The bank lasts about 144,000 attempts per role.
- Counter values are not secret and are readable by other firmware on the chip, which
  can also raise them. That can lock a PIN, never unlock one.

## KEY HIERARCHY

- Every key record is encrypted with AES-256-GCM under one random 32-byte token key.
  The token key is never stored in the clear and is held in memory only while
  someone is logged in.
- Each PIN has a record holding the token key encrypted under a key derived from that
  PIN: HKDF-SHA-256 with a 32-byte device secret as salt, the PIN as input, and
  `baohsm.pin.v2`, a role byte (1 user, 2 officer) and a 16-byte random salt as info.
  Checking a PIN means opening its record; there is no stored hash to compare.
- The device secret is part of the token state, which the platform wraps under its
  root key. Guessing a PIN offline therefore needs the chip's root key as well as a
  copy of its storage.
- The officer's record also holds the token key, which is what lets the officer
  replace a lost user PIN without losing keys. The two roles are separated by
  firmware policy, not by cryptography.
- The backup key (see BACKUP) opens every backup, and a backup holds every key, so
  the token state keeps it encrypted under the token key, with AES-256-GCM and
  `baohsm.backup-key.v1` as additional data: reading it takes a PIN, as the keys do.
  A state that holds it in the clear, as earlier firmware wrote it, is read, and the
  key is sealed at the next login.
- Changing a PIN re-encrypts one record. Initialising the token draws a new token key
  and device secret, forgets the backup passphrase and raises both roles' counters,
  so old storage is useless afterwards.
- On a Dabao the root key is the Xous keystore's master key. On a chip in OEM mode the
  patched keystore mixes the chip's collateral keys into it, and boot0 erases those
  keys when a boot1 not signed by the third party is loaded. On a chip in developer
  mode, in OEM mode without intact secret collateral, and in the emulator, the root
  key cannot be relied on for secrecy.
- The Nix image build applies `flake-parts/xous-wrap-domain.patch` to the Xous
  keystore. It derives an AES-KWP key per domain with HKDF-SHA-256, using the
  master key as input, `baohsm.xous.aes-kwp.v1` as salt and the domain as info.
  Domain names separate keys. Any process allowed to call the service can still
  request the same domain.
- Earlier images used the master key directly. Only the token-state domain can
  read that format. Each save replaces one copy with the new format. Older images
  cannot read new copies and may see stale state after a downgrade. Keep a sealed
  backup before upgrading and avoid downgrading in place.

## STORAGE

The device stores everything in fixed 32-byte slots; a Dabao has 1,536.

- Slots 0 to 31 hold the token state as two copies of 16 slots. Each copy is a 2-byte
  length followed by the wrapped `sequence (u32, LE) | state`, in the domain
  `baohsm.token-state.v3`. A save overwrites the older copy, so a write cut short
  leaves the previous state readable. If the slots hold data but neither copy can be
  read, the token reports `StorageCorrupt`; it never falls back to looking fresh.
- Keys are stored in blocks of 8 slots after the token state. Each key takes the
  first free run of as many blocks as it needs: a 2-byte length, a 12-byte random
  nonce, and the AES-256-GCM ciphertext and tag of the serialised record, with
  `baohsm.object.v2` as additional data. The length says how many blocks the record
  spans. Most keys take one block; an RSA-3072 key takes two, or three with a long
  label and id, and an RSA-4096 key three. A Dabao has 188 blocks.
- A key record is written once and destroyed by overwriting all its blocks; it is
  never changed in place. A block that starts a record that does not decrypt is
  treated as free, and the blocks after it are read on their own, since a damaged
  length could claim the next key's blocks. Room is checked before a key is made, so
  an RSA key is not generated for nothing.
- The device never writes two records with one handle. If storage holds them, as it
  would if a record were copied, the first is listed and the others are cleared when
  the index is built, so the key shows once and goes when it is destroyed.
- ML-DSA keys are stored as their 32-byte seed, Ed25519 keys as their 32-byte secret,
  EC keys as their scalar and RSA keys as their two primes, each half the length of
  the modulus. The rest of an RSA key is computed from the primes when it is used.
- The index of keys is built at the first user login after power-up (or the first
  backup or restore, for the officer), by decrypting every record and recomputing
  each public key, and kept until power is lost.
- Handles count up and are not reused until the token is initialised again.

## BACKUP

A backup holds every key on the token with its label, id and usage, and the last
handle given out. It holds no PIN, token label or device secret, so it can be
restored onto any baohsm token, which keeps its own PINs.

- The officer sets the passphrase with `SetBackupPassphrase`. Replacing one needs
  the current one in `old`; while none is set, `old` is ignored. The token keeps the
  key derived from the passphrase, not the passphrase, so taking a backup needs only
  the officer's login, but once a passphrase is set the officer cannot change what
  backups are sealed under without knowing it. Until one is set, whoever has the
  officer PIN can set one and take a backup.
- The key is Argon2id (version 0x13, one lane) over the passphrase with a 16-byte
  random salt, 256 KiB of memory and 64 passes, about 2 s on a Dabao. Cost and salt
  are kept with the key and written into every backup.
- `BackupRead` at offset 0 seals a new backup and returns its first 12 KiB; later
  offsets read on in the same backup. An answer shorter than 12 KiB is the last.
- `RestoreWrite` sends a backup in pieces of up to 12 KiB, each at the offset where
  the last ended; offset 0 starts afresh. A backup is at most 64 KiB.
  `RestoreFinish` opens it and stores its keys under their original handles.
- Only a token on which no key has been made since initialisation takes a restore.
  If power cuts a restore short, running it again finishes it; a key made in
  between takes a handle past those of the restored keys, and the token then
  refuses the restore. A token with no backup passphrase takes on the one that
  opened the backup, with a key it derives itself: a new salt and its own cost,
  whatever cost the backup names.
- A backup or restore in progress ends with the login.

The file, integers little-endian:

| Field | Size |
|---|---|
| magic `BAOHSMBK` | 8 |
| format, `1` | 1 |
| Argon2id memory, KiB | 4 |
| Argon2id passes | 4 |
| salt | 16 |
| nonce | 12 |
| AES-256-GCM ciphertext and tag | rest |

The header is the additional data. The plaintext is the `postcard` encoding of
`last_handle: u32` and a list of keys, each `handle: u32`, `kind: KeyKind`,
`label: string`, `key_id: bytes`, `usage: Usage` and `secret: bytes`, the secret as
stored (see STORAGE). A device refuses a backup that asks for more than 512 KiB,
more than 256 passes, or more than twice the work of its own setting (memory times
passes), and one holding a key it could not have made itself or two keys with one
handle.

The `baohsm` command (`host/tool`) drives these requests:

```sh
baohsm backup-passphrase     # officer PIN, current passphrase, new one twice
baohsm backup FILE           # officer PIN; never overwrites FILE
baohsm restore FILE          # officer PIN, passphrase
```

It reads PINs and passphrases from the terminal without echo (on Windows, the
console), or a line each from standard input, and finds the device as the PKCS#11
module does.

## SECURITY CONSIDERATIONS

- The chip's engine multiplies by a scalar in a time that depends on the scalar.
  ECDSA signing therefore never gives it the nonce, only two random shares of it;
  see ECDSA and TIMING in [security.md](security.md).
- The PIN key is one HKDF step with no work factor. A short PIN falls quickly to
  anyone who has the device secret.
- Each login attempt raises a one-way counter and each successful one writes the
  token state, which spends the chip's write endurance. See PIN ATTEMPTS for the
  counters' lifetime.
- Putting back an older copy of storage never gives back attempts, but it can bring
  back destroyed keys for anyone who knows the PIN. If power fails between storing a
  new PIN and raising its counter, the record it replaced keeps its remaining
  attempts until the new PIN is next tried or another PIN is set for the role.
- A backup is only as strong as its passphrase. Argon2id at 256 KiB is a modest cost
  for a determined attacker with a copy of the file; use a long random passphrase.
- The backup passphrase crosses the link in the clear, as PINs do. Someone with the
  officer PIN can take a backup, and test guesses at the passphrase on the device at
  the speed of one Argon2id run each, no faster than offline.
- Damaged key records are reused silently. PINs, passphrases and the token state
  are zeroed once used, and so is every buffer of this firmware that a request
  passes through on its way in, including the USB service's in Xous (on the fork's
  `baohsm-dabao` branch). The usbd-serial crate's own packet buffer and the USB
  controller keep the last bytes received until they are overwritten.
- The cryptography is from RustCrypto; [security.md](security.md) lists the crates.
  None of it has been audited for this use, and its timing and power behaviour on the
  chip have not been measured.
- RSA private operations, and the base point times shares of the nonce in ECDSA
  signing, run on the chip's public-key engine, with padding, blinding and checks
  written for this project and reviewed by no one else. The engine's power
  behaviour is not known, nor what it keeps inside between operations; the operands
  it is given are zeroed after each one.
- AES-GCM's counter mode runs on the chip's AES engine, whose keystream is not
  checked: a fault while encrypting would give a wrong ciphertext with a valid tag,
  and the data would be lost.

## SEE ALSO

[protocol.md](protocol.md), [pkcs11.md](pkcs11.md),
[README.md](../README.md), [development.md](development.md).
