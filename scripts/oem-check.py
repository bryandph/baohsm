#!/usr/bin/env python3
"""Gathers the evidence Baochip asks for before it signs a third-party boot1.

Run it as `nix run .#oem-check -- COMMAND [options]`, or with Python 3 alone
as `python3 scripts/oem-check.py COMMAND [options]`. It needs no packages.
docs/oem-signing.md walks through the whole procedure; each command prints
PASS or FAIL for the tests it covers and exits non-zero on a failure.

  preflight DIR         check the loader and Xous UF2 layout without a board
  manifest IMAGE        test 1: no key in a boot1 image's manifest is one of
                        Baochip's reference keys
  audit                 run `audit` on the boot1 console and pick out OEM
                        mode, the collateral evidence and the receipts
                        (tests 2, 5 and 6, as boot1 sees them)
  evidence [--save F] [--compare F]
                        ask the running token for its collateral (tests 2
                        and 5); with --compare, check the public slot
                        changed since an earlier --save (test 4)
  seal FILE             make an AES key on the token, encrypt a random
                        message with it and record both in FILE (test 3,
                        before the swap)
  unseal FILE           try to decrypt FILE's message again (test 3, after
                        the swap and back): passes when it cannot

The token is found as the PKCS#11 module finds it, through BAOHSM_DEVICE.
`seal` and `unseal` take the user PIN from BAOHSM_PIN or ask for it.
"""

import argparse
import ctypes as C
import getpass
import json
import os
import secrets
import select
import shutil
import struct
import subprocess
import sys
import termios
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench  # noqa: E402  (the PKCS#11 wrapper is shared with the benchmark)

# Baochip's reference keys: the Ed25519 and SLH-DSA public keys of key slots
# 0 to 3 (bao1, bao2, beta, dev), from libs/bao1x-api/src/pubkeys/ in
# xous-core. boot0 erases the collateral if any of them is in boot1's
# manifest.
REFERENCE = {
    "bao1": ("a87a5f98daabfb512fc3c2e5749b3beb192388d20160a7dd5888fb9da409523a",
             "d68693ed103dd04300234d2e5f3798f32a1b69b752f4155f031c24729a2b99d1"),
    "bao2": ("79135dc667aff4f7d352b90328788ebf92c786782138b377370b15194e312888",
             "975896a4b18ac11b0384068d5c1a709d9ee26eb397bae65665be4c74ff5c4b24"),
    "beta": ("80979929edd04e40124b52cae9ae54b24bdff72a7b8a004c41065bd1402078a7",
             "d76057c8614383f9f87a9f791abf47bd136dc9354431e29566a5f93f85a201fd"),
    "dev ": ("1c9beae32aeac87507c18094387eff1c74614282affd8152d871352edf3f58bb",
             "d7a68fcdc5c478f195d6523708f9c9a55ee4c90537492dce2f8bac8d61839928"),
}

# The signature block at the start of a signed image (SignatureInFlash in
# libs/bao1x-api/src/signatures.rs): a jump, the signature, the AAD, then
# the sealed fields, which hold the manifest.
SEALED = 4 + 64 + 4 + 60
MAGIC = b"yumy"[::-1] + b"Bao3"[::-1]
PUBKEYS = SEALED + 4 + 8 + 4 + 4 + 4 + 16 + 16
PQ_ENABLED = PUBKEYS + 4 * 36 + 20 + 4
PUBKEYS_PQ = PQ_ENABLED + 4
UF2_MAGIC = (0x0A324655, 0x9E5D5157, 0x0AB16F30)
# An erased RRAM slot reads as the erase value, 0x03 (ERASE_VALUE in bao1x-hal).
ERASED, BLANK = "03" * 32, "00" * 32


class Check:
    """Counts the tests a command passed and failed."""

    def __init__(self):
        self.failed = 0

    def __call__(self, ok, test, what):
        print(f"{'PASS' if ok else 'FAIL'}  test {test}: {what}")
        self.failed += not ok

    def exit(self):
        return 1 if self.failed else 0


def check_uf2(path, start, limit):
    """Validate the contiguous 256-byte blocks produced by xtask for Dabao."""
    with open(path, "rb") as image:
        size = os.fstat(image.fileno()).st_size
        count, remainder = divmod(size, 512)
        if not count or remainder or start + count * 256 > limit:
            raise ValueError(f"{path}: invalid size or partition overflow")
        for index in range(count):
            block = image.read(512)
            header = (*UF2_MAGIC[:2], 0x2000, start + 256 * index,
                      256, index, count, 0xA7D76373)
            if (len(block) != 512 or struct.unpack_from("<8I", block) != header
                    or struct.unpack_from("<I", block, 508)[0] != UF2_MAGIC[2]):
                raise ValueError(f"{path}: invalid UF2 block {index}")
        if image.read(1):
            raise ValueError(f"{path}: image grew during validation")
    return count


def cmd_preflight(args):
    try:
        for name, start, end in (("loader", 0x60060000, 0x6009FD00),
                                 ("xous", 0x6009FD00, 0x602FFD00)):
            count = check_uf2(os.path.join(args.directory, name + ".uf2"), start, end)
            print(f"PASS {name}: {count} blocks at {start:#x}")
    except (OSError, ValueError) as err:
        print(f"FAIL {err}", file=sys.stderr)
        return 1
    print("Layout only. Verify image provenance and the boot1 manifest separately.")
    return 0


def image_bytes(path):
    """The image's bytes from its lowest address: a .uf2 is unpacked."""
    data = open(path, "rb").read()
    if len(data) < 512 or struct.unpack_from("<II", data) != UF2_MAGIC[:2]:
        return data
    blocks = {}
    for at in range(0, len(data) - 511, 512):
        m0, m1, _flags, addr, size, _n, _total, _family = struct.unpack_from("<8I", data, at)
        if (m0, m1) == UF2_MAGIC[:2] and struct.unpack_from("<I", data, at + 508)[0] == UF2_MAGIC[2]:
            blocks[addr] = data[at + 32:at + 32 + size]
    base = min(blocks)
    out = bytearray(max(a + len(b) for a, b in blocks.items()) - base)
    for addr, chunk in blocks.items():
        out[addr - base:addr - base + len(chunk)] = chunk
    return bytes(out)


def cmd_manifest(args):
    check = Check()
    data = image_bytes(args.image)
    if data[SEALED + 4:SEALED + 12] != MAGIC:
        print(f"{args.image}: no signature block at the start", file=sys.stderr)
        return 2
    pq = struct.unpack_from("<I", data, PQ_ENABLED)[0] != 0
    refs = {}
    for tag, (ed, slh) in REFERENCE.items():
        refs[ed] = f"{tag.strip()} Ed25519"
        refs[slh] = f"{tag.strip()} SLH-DSA"
    print(f"{args.image}: PQ signature {'present' if pq else 'absent'}")
    clashes = []
    for kind, offset in (("Ed25519", PUBKEYS), ("SLH-DSA", PUBKEYS_PQ)):
        for slot in range(4):
            at = offset + slot * 36
            key, tag = data[at:at + 32].hex(), data[at + 32:at + 36]
            note = "unused" if key == BLANK else refs.get(key, "not a reference key")
            name = tag.decode() if tag.isascii() and tag.decode().isprintable() else tag.hex()
            print(f"  {kind:7} slot {slot} {name:8} {key}  {note}")
            if key in refs:
                clashes.append(f"{kind} slot {slot} is {refs[key]}")
    check(not clashes, 1, "the manifest shares no key with Baochip's reference keys"
          + (f" ({'; '.join(clashes)})" if clashes else ""))
    return check.exit()


def open_port(path):
    fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    attrs = termios.tcgetattr(fd)
    attrs[0] = attrs[1] = attrs[3] = 0
    attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
    attrs[4] = attrs[5] = termios.B115200
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    return fd


def console(path, command, seconds):
    fd = open_port(path)
    try:
        os.write(fd, command.encode() + b"\r")
        out, end = b"", time.time() + seconds
        while time.time() < end:
            ready, _, _ = select.select([fd], [], [], 0.2)
            if ready:
                try:
                    out += os.read(fd, 4096)
                except BlockingIOError:
                    pass
        return out.decode("utf-8", "replace").replace("\r", "")
    finally:
        os.close(fd)


def next_stage_ready(text):
    """Primary boot1 must validate the image at the shared loader address."""
    lines = text.splitlines()
    stages = [line for line in lines if line.startswith("Next stage")]
    return ('Program counter is in: "boot1"' in lines
            and "First-try boot partition is: Ok(PrimaryPartition)" in lines
            and len(stages) == 1 and stages[0].startswith("Next stage: ")
            and stages[0].endswith(" -> 60060400"))


def cmd_audit(args):
    check = Check()
    if not args.console:
        print("no console: pass --console or set BAOHSM_CONSOLE (the board's first port, in boot1)",
              file=sys.stderr)
        return 2
    text = console(args.console, "audit", args.seconds)
    if args.log:
        open(args.log, "w").write(text)
    if "Public serial number" not in text:
        print(text or "(no answer)")
        print("the console did not answer `audit`; is the board in boot1?", file=sys.stderr)
        return 2
    keep = ("Public serial number", "Stepping", "Program counter", "Boot1", "== ",
            "Collateral", "In-system", "First-try boot partition", "Next stage")
    for line in text.splitlines():
        if line.startswith(keep):
            print(f"  {line}")
    evidence = next((ln for ln in text.splitlines() if ln.startswith("Collateral evidence")), "")
    check("== THIRD PARTY MODE ACTIVE ==" in text, 5, "boot1 reports OEM mode")
    check("Collateral is set" in text and evidence, 2, "boot1 discloses a set public collateral slot")
    check("Boot1 receipts OK" in text, 6, "the receipt slots match boot1's manifest")
    if args.require_next_stage:
        if not next_stage_ready(text):
            print("FAIL check the primary boot partition and restore the matching loader before boot")
            return 1
        print("PASS primary boot1 validated the next stage at 0x60060400")
    return check.exit()


def collateral(tool):
    out = subprocess.run([tool, "collateral"], capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit(out.stderr.strip() or f"{tool} collateral failed")
    return dict(line.split(" ", 1) for line in out.stdout.splitlines() if " " in line)


def cmd_evidence(args):
    check = Check()
    now = collateral(args.tool)
    for name in ("serial", "developer", "oem-mode", "secret-slots", "public-slot"):
        print(f"  {name:13} {now.get(name, '?')}")
    public = now.get("public-slot", "")
    check(int(now.get("oem-mode", "0")) != 0, 5, "the OEM_MODE counter is not zero")
    check(now.get("secret-slots") == "keyed", 2, "secret slots 0-2 are neither all zeros nor all erase value")
    check(public not in ("", ERASED, BLANK), 2, "public slot 3 is written")
    if args.compare:
        before = json.load(open(args.compare))
        same_board = before.get("serial") == now.get("serial")
        check(same_board, 4, f"the same board as in {args.compare} ({before.get('serial')})")
        check(public != before.get("public-slot"), 4,
              f"public slot 3 differs from {args.compare}: {before.get('public-slot')}")
    if args.save:
        now["time"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        json.dump(now, open(args.save, "w"), indent=2)
        print(f"saved to {args.save}")
    return check.exit()


def user_session(module):
    token = bench.Token(module)
    token.open()
    token.login((os.environ.get("BAOHSM_PIN") or getpass.getpass("user PIN: ")).encode())
    return token


CKF_TOKEN_INITIALIZED = 0x400


def token_initialized(token):
    """Whether the token in slot 0 says it is initialised, from C_GetTokenInfo.
    Its flags follow four text fields of 32, 32, 16 and 16 bytes."""
    info = C.create_string_buffer(512)
    token.check(token.lib.C_GetTokenInfo(bench.UL(0), info), "C_GetTokenInfo")
    flags = int.from_bytes(info.raw[96:96 + bench.ULEN], sys.byteorder)
    return bool(flags & CKF_TOKEN_INITIALIZED)


def gcm(token, nonce, aad):
    keep = (C.create_string_buffer(nonce, len(nonce)), C.create_string_buffer(aad, len(aad)))
    params = bench.GcmParams(C.cast(keep[0], C.c_void_p), len(nonce), 8 * len(nonce),
                             C.cast(keep[1], C.c_void_p), len(aad), 128)
    return token.mech(bench.CKM_AES_GCM, params), keep, params


def cmd_seal(args):
    check = Check()
    if os.path.exists(args.file):
        print(f"{args.file} exists; use another name", file=sys.stderr)
        return 2
    token = user_session(args.module)
    try:
        label = f"oem-check-{secrets.token_hex(3)}".encode()
        key = token.generate_key(bench.CKM_AES_KEY_GEN, [
            (bench.CKA_TOKEN, b"\1"), (bench.CKA_VALUE_LEN, bench.ul(32)), (bench.CKA_LABEL, label),
            (bench.CKA_ENCRYPT, b"\1"), (bench.CKA_DECRYPT, b"\1"),
        ])
        plaintext, nonce, aad = secrets.token_bytes(32), secrets.token_bytes(12), b"oem-check"
        mech, _keep, _params = gcm(token, nonce, aad)
        sealed = token.encrypt(mech, key, plaintext)
        opened = token.decrypt(mech, key, sealed)
    finally:
        token.close()
    check(opened == plaintext, 3, f"the token decrypts what it sealed under {label.decode()}")
    json.dump({"label": label.decode(), "nonce": nonce.hex(), "aad": aad.hex(),
               "ciphertext": sealed.hex(), "plaintext": plaintext.hex(),
               "time": time.strftime("%Y-%m-%dT%H:%M:%S")}, open(args.file, "w"), indent=2)
    print(f"saved to {args.file}")
    return check.exit()


def cmd_unseal(args):
    check = Check()
    record = json.load(open(args.file))
    label, plaintext = record["label"].encode(), bytes.fromhex(record["plaintext"])
    token = bench.Token(args.module)
    token.open()
    if not token_initialized(token):
        # The device could not read its state under the new master key, or
        # it was set up again since: either way the sealed key is gone.
        token.close()
        print("  the token reads as uninitialised")
        check(True, 3, f"nothing sealed under {record['label']} can be reached")
        return check.exit()
    try:
        token.login((os.environ.get("BAOHSM_PIN") or getpass.getpass("user PIN: ")).encode())
        found = token.find([(bench.CKA_LABEL, label)])
        if not found:
            print(f"  no key labelled {record['label']} on the token")
            opened = None
        else:
            mech, _keep, _params = gcm(token, bytes.fromhex(record["nonce"]), bytes.fromhex(record["aad"]))
            try:
                opened = token.decrypt(mech, found[0], bytes.fromhex(record["ciphertext"]))
            except bench.Failure as err:
                print(f"  decryption refused: {err}")
                opened = None
    finally:
        token.close()
    check(opened != plaintext, 3, f"the message sealed under {record['label']} can no longer be decrypted")
    return check.exit()


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="\n\n".join(__doc__.split("\n\n")[2:]))
    p.add_argument("--module", default=os.environ.get("BAOHSM_MODULE"),
                   help="the PKCS#11 module, for seal and unseal (default: BAOHSM_MODULE)")
    p.add_argument("--tool", default=os.environ.get("BAOHSM_TOOL") or shutil.which("baohsm") or "baohsm",
                   help="the baohsm command, for evidence (default: BAOHSM_TOOL, else baohsm on PATH)")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("preflight", help="validate a local Dabao loader and Xous UF2 pair")
    s.add_argument("directory")
    s = sub.add_parser("manifest", help="test 1, on a boot1 image (.img or .uf2)")
    s.add_argument("image")
    s = sub.add_parser("audit", help="boot1's audit, on its console")
    s.add_argument("--require-next-stage", action="store_true",
                   help="also require primary boot1 and a validated next stage on Dabao")
    s.add_argument("--console", default=os.environ.get("BAOHSM_CONSOLE"),
                   help="the boot1 console, the board's first port (default: BAOHSM_CONSOLE)")
    s.add_argument("--seconds", type=float, default=6, help="how long to read the answer (default 6)")
    s.add_argument("--log", help="also write the whole answer to this file")
    s = sub.add_parser("evidence", help="the running token's collateral")
    s.add_argument("--save", metavar="FILE", help="record the evidence in FILE")
    s.add_argument("--compare", metavar="FILE", help="check slot 3 changed since FILE")
    for name in ("seal", "unseal"):
        s = sub.add_parser(name, help=f"test 3, {'before' if name == 'seal' else 'after'} the swap")
        s.add_argument("file")
    args = p.parse_args()
    if args.command in ("seal", "unseal") and not (args.module and os.path.isfile(args.module)):
        p.error("no module: pass --module or set BAOHSM_MODULE")
    try:
        return {"preflight": cmd_preflight, "manifest": cmd_manifest, "audit": cmd_audit, "evidence": cmd_evidence,
                "seal": cmd_seal, "unseal": cmd_unseal}[args.command](args)
    except bench.Failure as err:
        print(f"oem-check: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
