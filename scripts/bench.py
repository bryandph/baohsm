#!/usr/bin/env python3
"""Times each operation of a baohsm token through its PKCS#11 module.

Run it as `nix run .#bench -- [options]`, or with Python 3 alone as
`python3 scripts/bench.py --module PATH [options]`. It needs no packages:
the module is loaded with ctypes.

Without --device it starts an emulator (`baohsm-emu`, or BAOHSM_EMU) with a
new token. With --device (or BAOHSM_DEVICE set) it uses the board's token,
which must be initialised; the user PIN comes from BAOHSM_PIN or is asked
for. Keys it makes are labelled bench-<run> and destroyed as it goes, and
any left over at the end.

Each time is the wall-clock time of the PKCS#11 call, link included. The
table gives the number of runs and the minimum, median, mean, maximum and
standard deviation, and for random bytes and AES-GCM, the throughput at the
median time.
"""

import argparse
import ctypes as C
import getpass
import hashlib
import json
import os
import secrets
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

UL = C.c_ulong
ULEN = C.sizeof(UL)

CKA_CLASS, CKA_TOKEN, CKA_PRIVATE, CKA_LABEL, CKA_ID = 0x0, 0x1, 0x2, 0x3, 0x102
CKA_SENSITIVE, CKA_ENCRYPT, CKA_DECRYPT, CKA_SIGN, CKA_VERIFY = 0x103, 0x104, 0x105, 0x108, 0x10A
CKA_MODULUS, CKA_MODULUS_BITS, CKA_PUBLIC_EXPONENT = 0x120, 0x121, 0x122
CKA_VALUE_LEN, CKA_EC_PARAMS, CKA_EC_POINT, CKA_PARAMETER_SET = 0x161, 0x180, 0x181, 0x61D

CKM_RSA_PKCS_KEY_PAIR_GEN, CKM_RSA_PKCS_OAEP = 0x0, 0x9
CKM_SHA256_RSA_PKCS, CKM_SHA256_RSA_PKCS_PSS, CKM_SHA256 = 0x40, 0x43, 0x250
CKM_EC_KEY_PAIR_GEN, CKM_ECDSA_SHA384, CKM_ECDSA_SHA512 = 0x1040, 0x1045, 0x1046
CKM_EC_EDWARDS_KEY_PAIR_GEN, CKM_EDDSA = 0x1055, 0x1057
CKM_AES_KEY_GEN, CKM_AES_GCM = 0x1080, 0x1087
CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA = 0x1C, 0x1D
CKG_MGF1_SHA256, CKZ_DATA_SPECIFIED = 0x2, 0x1
CKU_SO, CKU_USER = 0, 1
CKF_RW_SERIAL = 0x6

OID_P384 = bytes.fromhex("06052b81040022")
OID_P521 = bytes.fromhex("06052b81040023")
OID_ED25519 = bytes.fromhex("06032b6570")

GROUPS = ["session", "aes", "ecdsa", "rsa", "ed25519", "mldsa"]


class Attr(C.Structure):
    _fields_ = [("type", UL), ("value", C.c_void_p), ("len", UL)]


class Mech(C.Structure):
    _fields_ = [("mechanism", UL), ("param", C.c_void_p), ("len", UL)]


class GcmParams(C.Structure):
    _fields_ = [
        ("iv", C.c_void_p), ("iv_len", UL), ("iv_bits", UL),
        ("aad", C.c_void_p), ("aad_len", UL), ("tag_bits", UL),
    ]


class PssParams(C.Structure):
    _fields_ = [("hash", UL), ("mgf", UL), ("salt_len", UL)]


class OaepParams(C.Structure):
    _fields_ = [("hash", UL), ("mgf", UL), ("source", UL), ("data", C.c_void_p), ("len", UL)]


class Failure(Exception):
    pass


def ul(value):
    return value.to_bytes(ULEN, sys.byteorder)


class Token:
    """A logged-in session on the module, with the few calls the benchmark makes."""

    def __init__(self, module):
        self.lib = C.CDLL(module)
        self.session = UL()

    def check(self, rv, what):
        if rv != 0:
            raise Failure(f"{what}: CKR 0x{rv:x}")

    def attrs(self, pairs):
        keep = [C.create_string_buffer(v, len(v)) for _, v in pairs]
        array = (Attr * len(pairs))(
            *[Attr(t, C.cast(b, C.c_void_p), len(v)) for (t, v), b in zip(pairs, keep)]
        )
        return array, keep

    def mech(self, mechanism, params=None):
        if params is None:
            return Mech(mechanism, None, 0)
        return Mech(mechanism, C.cast(C.byref(params), C.c_void_p), C.sizeof(params))

    def open(self):
        self.check(self.lib.C_Initialize(None), "C_Initialize")
        self.check(
            self.lib.C_OpenSession(UL(0), UL(CKF_RW_SERIAL), None, None, C.byref(self.session)),
            "C_OpenSession",
        )

    def login(self, pin, user=CKU_USER):
        self.check(self.lib.C_Login(self.session, UL(user), pin, UL(len(pin))), "C_Login")

    def logout(self):
        self.check(self.lib.C_Logout(self.session), "C_Logout")

    def close(self):
        self.lib.C_CloseSession(self.session)
        self.lib.C_Finalize(None)

    def init_token(self, so_pin, user_pin):
        self.check(self.lib.C_Initialize(None), "C_Initialize")
        label = b"bench".ljust(32)
        self.check(self.lib.C_InitToken(UL(0), so_pin, UL(len(so_pin)), label), "C_InitToken")
        session = UL()
        self.check(
            self.lib.C_OpenSession(UL(0), UL(CKF_RW_SERIAL), None, None, C.byref(session)),
            "C_OpenSession",
        )
        self.check(self.lib.C_Login(session, UL(CKU_SO), so_pin, UL(len(so_pin))), "C_Login")
        self.check(self.lib.C_InitPIN(session, user_pin, UL(len(user_pin))), "C_InitPIN")
        self.lib.C_CloseSession(session)
        self.lib.C_Finalize(None)

    def random(self, n):
        buf = C.create_string_buffer(n)
        self.check(self.lib.C_GenerateRandom(self.session, buf, UL(n)), "C_GenerateRandom")

    def find(self, template=()):
        array, keep = self.attrs(list(template))
        self.check(self.lib.C_FindObjectsInit(self.session, array, UL(len(template))), "C_FindObjectsInit")
        found = []
        while True:
            batch, n = (UL * 16)(), UL()
            self.check(self.lib.C_FindObjects(self.session, batch, UL(16), C.byref(n)), "C_FindObjects")
            if n.value == 0:
                break
            found += batch[: n.value]
        self.lib.C_FindObjectsFinal(self.session)
        return found

    def get(self, handle, kind):
        attr = Attr(kind, None, 0)
        self.check(self.lib.C_GetAttributeValue(self.session, UL(handle), C.byref(attr), UL(1)), "C_GetAttributeValue")
        buf = C.create_string_buffer(attr.len)
        attr.value = C.cast(buf, C.c_void_p)
        self.check(self.lib.C_GetAttributeValue(self.session, UL(handle), C.byref(attr), UL(1)), "C_GetAttributeValue")
        return buf.raw[: attr.len]

    def label(self, handle):
        try:
            return self.get(handle, CKA_LABEL)
        except Failure:
            return b""

    def destroy(self, handle):
        self.check(self.lib.C_DestroyObject(self.session, UL(handle)), "C_DestroyObject")

    def generate_key(self, mechanism, template):
        array, keep = self.attrs(template)
        handle = UL()
        mech = self.mech(mechanism)
        self.check(
            self.lib.C_GenerateKey(self.session, C.byref(mech), array, UL(len(template)), C.byref(handle)),
            "C_GenerateKey",
        )
        return handle.value

    def generate_pair(self, mechanism, public, private):
        pub_t, k1 = self.attrs(public)
        prv_t, k2 = self.attrs(private)
        pub, prv = UL(), UL()
        mech = self.mech(mechanism)
        self.check(
            self.lib.C_GenerateKeyPair(
                self.session, C.byref(mech), pub_t, UL(len(public)), prv_t, UL(len(private)),
                C.byref(pub), C.byref(prv),
            ),
            "C_GenerateKeyPair",
        )
        return pub.value, prv.value

    def _run(self, init, run, mech, key, data, what):
        self.check(init(self.session, C.byref(mech), UL(key)), f"{what}Init")
        n = UL(0)
        self.check(run(self.session, data, UL(len(data)), None, C.byref(n)), what)
        out = C.create_string_buffer(max(n.value, 1))
        self.check(run(self.session, data, UL(len(data)), out, C.byref(n)), what)
        return out.raw[: n.value]

    def sign(self, mech, key, data):
        return self._run(self.lib.C_SignInit, self.lib.C_Sign, mech, key, data, "C_Sign")

    def encrypt(self, mech, key, data):
        return self._run(self.lib.C_EncryptInit, self.lib.C_Encrypt, mech, key, data, "C_Encrypt")

    def decrypt(self, mech, key, data):
        return self._run(self.lib.C_DecryptInit, self.lib.C_Decrypt, mech, key, data, "C_Decrypt")


def mgf1(seed, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def oaep_encrypt(modulus, message, label=b""):
    """RSAES-OAEP with SHA-256 and MGF1-SHA-256 (RFC 8017, 7.1.1), in
    software, as an application would encrypt to the token's public key."""
    k = len(modulus)
    n = int.from_bytes(modulus, "big")
    h = hashlib.sha256(label).digest()
    db = h + b"\0" * (k - len(message) - 2 * len(h) - 2) + b"\1" + message
    seed = secrets.token_bytes(len(h))
    masked_db = bytes(a ^ b for a, b in zip(db, mgf1(seed, len(db))))
    masked_seed = bytes(a ^ b for a, b in zip(seed, mgf1(masked_db, len(h))))
    m = int.from_bytes(b"\0" + masked_seed + masked_db, "big")
    return pow(m, 65537, n).to_bytes(k, "big")


class Bench:
    def __init__(self, token, prefix, rounds, keygen_rounds):
        self.token = token
        self.prefix = prefix
        self.rounds = rounds
        self.keygen_rounds = keygen_rounds
        self.results = []
        self.count = 0

    def label(self, what):
        self.count += 1
        return f"{self.prefix}-{what}-{self.count}".encode()

    def measure(self, group, name, fn, rounds, size=None):
        """Runs fn rounds times, once more first to warm up when rounds > 1,
        and records the times."""
        print(f"  {name} ...", end="", flush=True, file=sys.stderr)
        times = []
        try:
            if rounds > 1:
                fn()
            for _ in range(rounds):
                start = time.perf_counter()
                fn()
                times.append(time.perf_counter() - start)
        except Failure as e:
            print(f" failed: {e}", file=sys.stderr)
            self.results.append({"group": group, "operation": name, "error": str(e)})
            return
        print(f" {fmt(statistics.median(times))}", file=sys.stderr)
        self.results.append({"group": group, "operation": name, "size": size, "times": times})

    def keygen(self, group, name, make):
        """Times making a key, destroying each one after, and times the
        destruction too."""
        made = []

        def once():
            made.append(make())

        self.measure(group, f"{name} key generation", once, self.keygen_rounds)
        # The warm-up made one more than was timed.
        destroy_times = []
        for handle in made:
            start = time.perf_counter()
            self.token.destroy(handle)
            destroy_times.append(time.perf_counter() - start)
        if destroy_times:
            self.results.append({"group": group, "operation": f"{name} destroy", "size": None, "times": destroy_times})

    # --- the groups ---------------------------------------------------------

    def session(self, pin):
        t = self.token
        self.measure("session", "random, 32 bytes", lambda: t.random(32), self.rounds, 32)
        self.measure("session", "random, 1 KiB", lambda: t.random(1024), self.rounds, 1024)

        def relogin():
            t.logout()
            t.login(pin)

        self.measure("session", "logout and login", relogin, self.rounds)
        self.measure("session", "find all objects", lambda: t.find(), self.rounds)

    def aes(self):
        t = self.token

        def make():
            return t.generate_key(CKM_AES_KEY_GEN, [
                (CKA_TOKEN, b"\1"), (CKA_VALUE_LEN, ul(32)), (CKA_LABEL, self.label("aes")),
                (CKA_ENCRYPT, b"\1"), (CKA_DECRYPT, b"\1"),
            ])

        self.keygen("aes", "AES-256", make)
        key = make()
        iv, aad = C.create_string_buffer(secrets.token_bytes(12), 12), C.create_string_buffer(b"bench", 5)
        params = GcmParams(C.cast(iv, C.c_void_p), 12, 96, C.cast(aad, C.c_void_p), 5, 128)
        mech = t.mech(CKM_AES_GCM, params)
        for size in (64, 1024, 12 * 1024):
            data = secrets.token_bytes(size)
            name = f"{size} bytes" if size < 1024 else f"{size // 1024} KiB"
            self.measure("aes", f"AES-GCM encrypt, {name}", lambda: t.encrypt(mech, key, data), self.rounds, size)
            sealed = t.encrypt(mech, key, data)
            self.measure("aes", f"AES-GCM decrypt, {name}", lambda: t.decrypt(mech, key, sealed), self.rounds, size)
        t.destroy(key)

    def ecdsa(self):
        t = self.token
        for name, oid, mechanism in (("P-384", OID_P384, CKM_ECDSA_SHA384), ("P-521", OID_P521, CKM_ECDSA_SHA512)):
            def make(oid=oid, name=name):
                label = self.label(name)
                return t.generate_pair(
                    CKM_EC_KEY_PAIR_GEN,
                    [(CKA_TOKEN, b"\1"), (CKA_EC_PARAMS, oid), (CKA_VERIFY, b"\1"), (CKA_LABEL, label)],
                    [(CKA_TOKEN, b"\1"), (CKA_SIGN, b"\1"), (CKA_LABEL, label)],
                )[1]

            self.keygen("ecdsa", name, make)
            key = make()
            mech = t.mech(mechanism)
            msg = secrets.token_bytes(1024)
            self.measure("ecdsa", f"{name} ECDSA sign, 1 KiB", lambda: t.sign(mech, key, msg), self.rounds)
            t.destroy(key)

    def rsa(self, sizes):
        t = self.token
        for bits in sizes:
            name = f"RSA-{bits}"

            def make(bits=bits, name=name):
                label = self.label(name)
                return t.generate_pair(
                    CKM_RSA_PKCS_KEY_PAIR_GEN,
                    [(CKA_TOKEN, b"\1"), (CKA_MODULUS_BITS, ul(bits)), (CKA_PUBLIC_EXPONENT, b"\1\0\1"),
                     (CKA_VERIFY, b"\1"), (CKA_ENCRYPT, b"\1"), (CKA_LABEL, label)],
                    [(CKA_TOKEN, b"\1"), (CKA_SIGN, b"\1"), (CKA_DECRYPT, b"\1"), (CKA_LABEL, label)],
                )

            made = []
            # Key generation is slow on the chip, so it runs keygen_rounds
            # times with no warm-up, and the last pair made is the one used.
            def once():
                made.append(make())

            self.measure("rsa", f"{name} key generation", once, self.keygen_rounds)
            if not made:
                continue
            public, private = made.pop()
            for _, handle in made:
                t.destroy(handle)
            msg = secrets.token_bytes(1024)
            pkcs1 = t.mech(CKM_SHA256_RSA_PKCS)
            self.measure("rsa", f"{name} PKCS#1 v1.5 sign, SHA-256", lambda: t.sign(pkcs1, private, msg), self.rounds)
            pss_params = PssParams(CKM_SHA256, CKG_MGF1_SHA256, 32)
            pss = t.mech(CKM_SHA256_RSA_PKCS_PSS, pss_params)
            self.measure("rsa", f"{name} PSS sign, SHA-256", lambda: t.sign(pss, private, msg), self.rounds)
            modulus = t.get(public, CKA_MODULUS)
            secret = secrets.token_bytes(32)
            sealed = oaep_encrypt(modulus, secret)
            oaep_params = OaepParams(CKM_SHA256, CKG_MGF1_SHA256, CKZ_DATA_SPECIFIED, None, 0)
            oaep = t.mech(CKM_RSA_PKCS_OAEP, oaep_params)

            def decrypt():
                if t.decrypt(oaep, private, sealed) != secret:
                    raise Failure("OAEP decryption returned the wrong message")

            self.measure("rsa", f"{name} OAEP decrypt, SHA-256", decrypt, self.rounds)
            start = time.perf_counter()
            t.destroy(private)
            self.results.append({"group": "rsa", "operation": f"{name} destroy", "size": None,
                                 "times": [time.perf_counter() - start]})

    def ed25519(self):
        t = self.token

        def make():
            label = self.label("ed25519")
            return t.generate_pair(
                CKM_EC_EDWARDS_KEY_PAIR_GEN,
                [(CKA_TOKEN, b"\1"), (CKA_EC_PARAMS, OID_ED25519), (CKA_VERIFY, b"\1"), (CKA_LABEL, label)],
                [(CKA_TOKEN, b"\1"), (CKA_SIGN, b"\1"), (CKA_LABEL, label)],
            )[1]

        self.keygen("ed25519", "Ed25519", make)
        key = make()
        mech = t.mech(CKM_EDDSA)
        for size in (64, 1024):
            msg = secrets.token_bytes(size)
            name = f"{size} bytes" if size < 1024 else "1 KiB"
            self.measure("ed25519", f"Ed25519 sign, {name}", lambda: t.sign(mech, key, msg), self.rounds)
        t.destroy(key)

    def mldsa(self):
        t = self.token
        for pset, name in ((1, "ML-DSA-44"), (2, "ML-DSA-65"), (3, "ML-DSA-87")):
            def make(pset=pset, name=name):
                label = self.label(name)
                return t.generate_pair(
                    CKM_ML_DSA_KEY_PAIR_GEN,
                    [(CKA_TOKEN, b"\1"), (CKA_PARAMETER_SET, ul(pset)), (CKA_VERIFY, b"\1"), (CKA_LABEL, label)],
                    [(CKA_TOKEN, b"\1"), (CKA_SIGN, b"\1"), (CKA_LABEL, label)],
                )[1]

            self.keygen("mldsa", name, make)
            key = make()
            mech = t.mech(CKM_ML_DSA)
            msg = secrets.token_bytes(1024)
            self.measure("mldsa", f"{name} sign, 1 KiB", lambda: t.sign(mech, key, msg), self.rounds)
            t.destroy(key)

    def cleanup(self):
        gone = 0
        for handle in self.token.find():
            if self.token.label(handle).startswith(self.prefix.encode()):
                try:
                    self.token.destroy(handle)
                    gone += 1
                except Failure:
                    pass  # The public half of a pair goes with the private one.
        return gone


def fmt(seconds):
    if seconds >= 1:
        return f"{seconds:.2f} s"
    if seconds >= 1e-3:
        return f"{seconds * 1e3:.1f} ms"
    return f"{seconds * 1e6:.0f} µs"


def table(results):
    head = ["operation", "n", "min", "median", "mean", "max", "stdev", "throughput"]
    rows = []
    for r in results:
        if "error" in r:
            rows.append([r["operation"], "-", "failed: " + r["error"], "", "", "", "", ""])
            continue
        times = r["times"]
        med = statistics.median(times)
        rate = ""
        if r.get("size") and med > 0:
            rate = f"{r['size'] / med / 1024:.1f} KiB/s"
        rows.append([
            r["operation"], str(len(times)), fmt(min(times)), fmt(med), fmt(statistics.fmean(times)),
            fmt(max(times)), fmt(statistics.stdev(times)) if len(times) > 1 else "-", rate,
        ])
    widths = [max(len(row[i]) for row in rows + [head]) for i in range(len(head))]
    line = lambda row: "  ".join(
        cell.ljust(w) if i == 0 else cell.rjust(w) for i, (cell, w) in enumerate(zip(row, widths))
    ).rstrip()
    print(line(head))
    print("  ".join("-" * w for w in widths))
    for row in rows:
        print(line(row))


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--module", default=os.environ.get("BAOHSM_MODULE") or os.environ.get("BAOHSM_BENCH_MODULE"),
                   help="the PKCS#11 module (default: BAOHSM_MODULE)")
    p.add_argument("--device", default=os.environ.get("BAOHSM_DEVICE"),
                   help="the board's serial port; without it an emulator is started")
    p.add_argument("--emulator", default=os.environ.get("BAOHSM_EMU") or shutil.which("baohsm-emu"),
                   help="the emulator to start (default: BAOHSM_EMU, else baohsm-emu on PATH)")
    p.add_argument("--rounds", type=int, default=10, help="timed runs of each operation (default 10)")
    p.add_argument("--keygen-rounds", type=int, default=3,
                   help="timed key generations of each kind (default 3; RSA has no warm-up)")
    p.add_argument("--rsa", default="3072", help="RSA sizes, comma-separated, from 3072 and 4096 (default 3072)")
    p.add_argument("--only", default=",".join(GROUPS), help=f"comma-separated groups: {', '.join(GROUPS)}")
    p.add_argument("--json", metavar="FILE", help="also write every time to FILE as JSON")
    args = p.parse_args()

    if not args.module or not os.path.isfile(args.module):
        p.error("no module: pass --module or set BAOHSM_MODULE")
    groups = [g for g in args.only.split(",") if g]
    unknown = set(groups) - set(GROUPS)
    if unknown:
        p.error(f"unknown group: {', '.join(sorted(unknown))}")
    rsa_sizes = [int(b) for b in args.rsa.split(",") if b]
    if any(b not in (3072, 4096) for b in rsa_sizes):
        p.error("RSA sizes are 3072 and 4096")

    work = tempfile.mkdtemp(prefix="baohsm-bench.")
    emulator = None
    try:
        if args.device:
            os.environ["BAOHSM_DEVICE"] = args.device
            os.environ.pop("BAOHSM_SOCKET", None)
            pin = (os.environ.get("BAOHSM_PIN") or getpass.getpass("user PIN for the board's token: ")).encode()
            where = f"the board at {args.device}"
        else:
            if not args.emulator:
                p.error("no emulator: pass --emulator, set BAOHSM_EMU or put baohsm-emu on PATH")
            os.environ.pop("BAOHSM_DEVICE", None)
            sock = os.path.join(work, "emu.sock")
            os.environ["BAOHSM_SOCKET"] = sock
            log = open(os.path.join(work, "emu.log"), "wb")
            emulator = subprocess.Popen([args.emulator, sock], stdout=log, stderr=log)
            for _ in range(100):
                if os.path.exists(sock):
                    break
                time.sleep(0.05)
            pin = b"123456"
            where = "the emulator"

        token = Token(args.module)
        if emulator:
            token.init_token(b"so-secret-pin", pin)
        token.open()
        token.login(pin)
        run = secrets.token_hex(3)
        bench = Bench(token, f"bench-{run}", args.rounds, args.keygen_rounds)
        print(f"timing {args.module} against {where}, run {run}", file=sys.stderr)
        try:
            for group in GROUPS:
                if group not in groups:
                    continue
                print(f"{group}:", file=sys.stderr)
                if group == "session":
                    bench.session(pin)
                elif group == "rsa":
                    bench.rsa(rsa_sizes)
                else:
                    getattr(bench, group)()
        except KeyboardInterrupt:
            print("\ninterrupted; results so far:", file=sys.stderr)
        finally:
            left = bench.cleanup()
            if left:
                print(f"destroyed {left} keys left over", file=sys.stderr)
            token.close()

        print()
        print(f"baohsm benchmark: {where}, {time.strftime('%Y-%m-%d %H:%M')}")
        print(f"{args.rounds} rounds, {args.keygen_rounds} key generations of each kind")
        print()
        table(bench.results)
        if args.json:
            with open(args.json, "w") as f:
                json.dump({"where": where, "run": run, "results": bench.results}, f, indent=2)
        return 1 if any("error" in r for r in bench.results) else 0
    finally:
        if emulator:
            emulator.terminate()
            emulator.wait()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
