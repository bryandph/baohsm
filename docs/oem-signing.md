# OEM SIGNING

## NAME

oem-signing - showing Baochip the six tests before it signs a third-party boot1

## SYNOPSIS

```sh
nix run .#oem-check -- manifest IMAGE
nix run .#oem-check -- audit [--require-next-stage] [--console PORT] [--seconds N] [--log FILE]
nix run .#oem-check -- evidence [--save FILE] [--compare FILE]
nix run .#oem-check -- seal FILE
nix run .#oem-check -- unseal FILE
baohsm collateral
```

Without Nix, `python3 scripts/oem-check.py [--module PATH] [--tool PATH] COMMAND`
takes the same commands. `--module` names the PKCS#11 module (default
`BAOHSM_MODULE`) and `--tool` the `baohsm` command (default `BAOHSM_TOOL`, then
`PATH`). `audit` reads boot1's console, `BAOHSM_CONSOLE` unless `--console` is given;
`evidence`, `seal` and `unseal` reach the token through `BAOHSM_DEVICE`, and the
last two take the user PIN from `BAOHSM_PIN` or ask for it. Each command prints PASS or FAIL
for the tests it covers and exits non-zero if any failed.

## DESCRIPTION

A Baochip-1x chip ships with four boot keys in boot0: two Baochip release keys, a
beta key and a developer key. Third-party firmware runs in production only behind a
boot1 that Baochip signed and the third party then counter-signed with a key of its
own. `README-baochip.md` in xous-core says Baochip signs a third-party boot1 only
after the firmware passes six tests. This page says how baohsm shows each one, and
walks through a run on a board.

The tests rest on the collateral: four 32-byte data slots (RRAM data slots 261 to
264, here numbered 0 to 3) that boot0 erases whenever the boot1 after it carries any
of Baochip's keys, lacks a valid counter-signature, or has a manifest different from
the one recorded in the receipt slots. Slots 0 to 2 are secret, readable only by the
keystore service. Slot 3 is public. Erasure runs from slot 0 to slot 3, so a written
slot 3 means the whole range was written, and a slot 3 that changes means the range
was erased and written again.

baohsm relies on the collateral this way:

- The third-party boot1, built with the `thirdparty` feature, sets the OEM_MODE
  one-way counter, and fills all four slots from the TRNG whenever it finds slot 3
  erased or blank.
- The fork's keystore (branch `keystore-oem-collateral`) mixes slots 0 to 2 into the
  master key whenever OEM_MODE is set. Every object on the token is wrapped under keys
  derived from that master key, so erased collateral leaves every object unreadable.
- The fork's keystore also answers `CollateralAudit` with OEM_MODE, the state of
  slots 0 to 2 and the value of slot 3. Slots 0 to 2 are only classified, never read
  out. The application passes the answer on as the protocol's `Collateral` request,
  which needs no login, and `baohsm collateral` prints it:

```text
serial RAH94S
developer yes
oem-mode 1
secret-slots keyed
public-slot 1ffce8d49db3589ee05ec3c81be05db7627c576dc1ef49a0409628040d4a2b62
```

`secret-slots` is `keyed` when each of slots 0 to 2 holds something other than all
zeros or all erase value, `erased` when all three are erased, and `mixed` otherwise.

## THE SIX TESTS

1. **The boot1 manifest shares no key with Baochip's reference keys.** `oem-check
   manifest` reads the signature block at the start of a boot1 image, `.img` or
   `.uf2`, and compares its four Ed25519 and four SLH-DSA keys with Baochip's, which
   the script carries from `libs/bao1x-api/src/pubkeys/`. boot1's own `audit` is no
   substitute: it prints `BOOT1 FAILED PUBKEY CHECK` when any one key differs from
   the reference, so the line does not show that none is shared.
2. **The collateral has been written.** `baohsm collateral` and boot1's `audit`
   (`Collateral evidence`) reveal slot 3; `secret-slots keyed` shows that slots 0 to
   2 are neither all zeros nor all erase value. `oem-check evidence` checks both, and
   `oem-check audit` checks that boot1 reports `Collateral is set`.
3. **Data is lost for good when a Baochip boot1 is swapped in and then reverted.**
   `oem-check seal` makes an AES key on the token and encrypts a random message with
   it. After the swap and back, `oem-check unseal` passes only if that message can no
   longer be decrypted: the token reads as uninitialised, the key is gone, or
   decryption fails.
4. **After the swap, the introspection gives a different slot 3.** `oem-check
   evidence --compare` checks that the board is the same one, by serial number, and
   that slot 3 changed since an earlier `--save`.
5. **OEM_MODE is not zero.** `oem-check evidence` reads the counter through the
   keystore, and `oem-check audit` looks for boot1's `THIRD PARTY MODE ACTIVE`.
6. **The firmware leaves the receipt slots alone.** The receipts are data slots 265
   to 268, which only boot0 and boot1 write. The application reaches RRAM only through
   the keystore's application slots, 384 to 1919. boot1's `audit` prints `Boot1
   receipts OK` when the receipts match the manifest of the running boot1, and
   `oem-check audit` checks for it.

Baochip also wants to see the collateral used in the key derivation. That is the
keystore change in the fork, `derive_master_key` in
`services/keystore/src/platform/baosec/store.rs`.

## PROCEDURE

This is a run on a developer board in OEM mode, with the third-party test boot1 in
its main slot. Test 3 destroys the token on the board. `oem-check` below stands for
`nix run .#oem-check --`. Have ready:

- `loader.uf2` and `xous.uf2` from `nix build .#uf2-oem-test`, or from `xous-xtask
  dabao ... --thirdparty-test` (see FLASHING A BOARD IN OEM MODE in
  [development.md](development.md));
- the third-party boot1, from `xous-xtask bao1x-boot1 --thirdparty-test
  --loader-feature thirdparty`;
- a stock boot1 and a stock alternate boot1 signed by Baochip, from
  `https://ci.betrusted.io/latest-ci/baochip/bootloader/`.

Set the environment, with the board's serial number in place of `<serial>`:

```sh
export BAOHSM_DEVICE=/dev/cu.usbmodem<serial>3 BAOHSM_SERIAL=<serial>
export BAOHSM_CONSOLE=/dev/cu.usbmodem<serial>1
```

1. Check the images:

   ```sh
   oem-check manifest bao1x-boot1.img       # test 1: PASS
   oem-check manifest boot1-stock.uf2       # FAIL, listing bao1, bao2, beta and dev
   ```

2. Press RESET. With the board in boot1, run `oem-check audit --log audit-0.log`
   (tests 2, 5 and 6 as boot1 sees them). Copy `loader.uf2`, then `xous.uf2`, to the
   `BAOCHIP` drive, and type `boot` on the console.

3. Record the evidence and seal a message. The token needs a user PIN; initialise a
   new or unreadable token first with `pkcs11-tool --init-token` and `--init-pin`.

   ```sh
   oem-check evidence --save before.json   # tests 2 and 5
   oem-check seal sealed.json              # test 3, first half
   ```

4. Press RESET, then swap the stock boot1 into the main slot. boot1 cannot overwrite
   itself, so each change goes through the alternate slot. `altboot toggle` and
   `reset` on the console do what the PROG and RESET buttons do:

   1. Copy the stock alternate boot1 to the drive. Type `altboot toggle`, then
      `reset`. The board runs the alternate slot, whose drive is named `ALTCHIP`.
   2. Copy the stock boot1 to the drive. Type `altboot toggle`, then `reset`. The
      board runs the stock boot1 from the main slot, and boot0 erases the collateral.
   3. Run `oem-check audit`. It reports `Collateral erased`, with every byte of the
      evidence `03`, the erase value, and FAILs test 2. Test 5 still passes: OEM_MODE
      is a one-way counter, and the stock boot1 reports it too.

5. Put the third-party boot1 back: `altboot toggle` and `reset`, copy the third-party
   boot1, then `altboot toggle` and `reset` again. The third-party boot1 finds the
   collateral erased and writes new values. Run `oem-check audit` again: all PASS,
   with a different `Collateral evidence`.

   The alternate boot1 **overwrites the Xous loader**. Both start at
   `0x60060000`. Switching back to primary boot1 leaves the alternate image
   there. On RAH94S the OEM checks passed while the audit also reported
   `Next stage did not validate`. The receipt check covers boot1's manifest.

   From primary boot1 on `BAOCHIP`, restore `loader.uf2` and `xous.uf2` from
   one trusted build. Run `oem-check audit --require-next-stage` before
   typing `boot`. This checks the primary partition and next-stage entry
   point. Confirm the running application separately with `baohsm collateral`.

6. Check the result:

   ```sh
   oem-check unseal sealed.json                 # test 3
   oem-check evidence --compare before.json     # tests 2, 4 and 5
   ```

   The token reads as uninitialised, since its master key changed. Initialise it
   again to use the board.

## WHAT A TEST-KEY RUN SHOWS

The procedure above uses the third-party test manifest, whose keys are random with no
private halves, and loader and application images signed with the published
`devkey/testing.key`. It shows the mechanism, not secrecy: the board is a developer
device, and anyone can sign for it. For the request to Baochip the run has to be
repeated on a production (`-WD`) part, with a manifest of the project's own Ed25519
and SLH-DSA keys, and with the boot1 counter-signed by one of them
(`fido-signer --countersign`).

On a board with an old boot0, such as an A0 Dabao from Crowd Supply, two things
differ from the README's account. boot0 does not check the counter-signature, and it
reads the main slot's manifest even when it boots the alternate slot. So step 4 needs
the stock boot1 in the main slot: a stock boot1 that only runs from the alternate
slot leaves the collateral in place.

## FILES

- `scripts/oem-check.py`: the checks. It shares the PKCS#11 wrapper in
  `scripts/bench.py`.
- `host/tool/src/main.rs`: `baohsm collateral`.
- `device/xous/src/platform.rs`: the application's call to the keystore.

## SEE ALSO

[development.md](development.md), [token.md](token.md), [protocol.md](protocol.md),
`README-baochip.md` in [xous-core](https://github.com/betrusted-io/xous-core).
