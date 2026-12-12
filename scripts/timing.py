"""Timing through the link: whether the time the token takes to answer
depends on its secrets, measured as dudect does.

Each test times one call many times on two classes of input, in random
order, and compares the classes with Welch's t-test, over all the times and
over those below several percentiles. |t| above 4.5 says the classes take
different times. The tests:

  pin    C_Login with a PIN wrong in its first byte against one wrong in its
         last, and a random wrong PIN against one right but for its last
         byte; the right PIN against a wrong one is reported too, and
         differs by design. At most three wrong PINs come in a row, each
         followed by the right one, so the PIN never locks.
  ecdsa  C_Sign with CKM_ECDSA on P-384 and P-521: key A against key B,
         each with random digests, so that only the private key differs.
  rsa    C_Sign with CKM_RSA_PKCS on RSA-3072: key A against key B, each
         with random messages.
  aes    C_Decrypt with CKM_AES_GCM: a tag wrong in its first byte against
         one wrong in its last.

Every login attempt raises one of the device's one-way counters, which last
about 144,000 attempts per role, and every right one writes the token
state, so --pin-rounds is kept small.

Run it as `nix run .#timing -- [options]`. Without --device it starts an
emulator with a new token, which tests the script, not the board: the
emulator's times say nothing about the chip.
"""

import argparse
import atexit
import ctypes as C
import json
import os
import random
import subprocess
import sys
import tempfile
import time

UL = C.c_ulong
CKA_CLASS, CKA_TOKEN, CKA_PRIVATE, CKA_LABEL, CKA_VALUE = 0, 1, 2, 3, 0x11
CKA_ID, CKA_SENSITIVE, CKA_ENCRYPT, CKA_DECRYPT = 0x102, 0x103, 0x104, 0x105
CKA_SIGN, CKA_VERIFY, CKA_MODULUS_BITS = 0x108, 0x10A, 0x121
CKA_VALUE_LEN, CKA_EC_PARAMS = 0x161, 0x180
CKM_RSA_PKCS_KEY_PAIR_GEN, CKM_RSA_PKCS = 0, 1
CKM_EC_KEY_PAIR_GEN, CKM_ECDSA = 0x1040, 0x1041
CKM_AES_KEY_GEN, CKM_AES_GCM = 0x1080, 0x1087
CKU_SO, CKU_USER = 0, 1
CKR_OK, CKR_PIN_INCORRECT = 0, 0xA0
CURVES = {
    "P-384": (bytes.fromhex("06052b81040022"), 48),
    "P-521": (bytes.fromhex("06052b81040023"), 64),
}
THRESHOLD = 4.5
CROPS = (1.0, 0.99, 0.95, 0.9, 0.75, 0.5)
WARM_UP = 8


class Attr(C.Structure):
    _fields_ = [("t", UL), ("p", C.c_void_p), ("n", UL)]


class Mech(C.Structure):
    _fields_ = [("m", UL), ("p", C.c_void_p), ("n", UL)]


class Gcm(C.Structure):
    _fields_ = [
        ("iv", C.c_void_p),
        ("iv_len", UL),
        ("iv_bits", UL),
        ("aad", C.c_void_p),
        ("aad_len", UL),
        ("tag_bits", UL),
    ]


def ok(rv, what):
    if rv != CKR_OK:
        sys.exit(f"{what}: CKR 0x{rv:x}")


def ulong(value):
    return value.to_bytes(C.sizeof(UL), sys.byteorder)


def attrs(pairs):
    keep = [C.create_string_buffer(v, len(v)) for _, v in pairs]
    arr = (Attr * len(pairs))(
        *[Attr(t, C.cast(b, C.c_void_p), len(v)) for (t, v), b in zip(pairs, keep)]
    )
    return arr, keep


def welch(samples, limit):
    n, mean, m2 = [0, 0], [0.0, 0.0], [0.0, 0.0]
    for cls, took in samples:
        if took > limit:
            continue
        n[cls] += 1
        delta = took - mean[cls]
        mean[cls] += delta / n[cls]
        m2[cls] += delta * (took - mean[cls])
    if min(n) < 2:
        return n, mean, [0.0, 0.0], 0.0
    sd = [(m2[c] / (n[c] - 1)) ** 0.5 for c in (0, 1)]
    se = (sd[0] ** 2 / n[0] + sd[1] ** 2 / n[1]) ** 0.5
    if se == 0:
        return n, mean, sd, 0.0 if mean[0] == mean[1] else float("inf")
    return n, mean, sd, (mean[0] - mean[1]) / se


def analyse(name, samples, expected=None):
    times = sorted(took for _, took in samples)
    counts, means, sd, _ = welch(samples, float("inf"))
    worst = 0.0
    for crop in CROPS:
        _, _, _, t = welch(samples, times[int((len(times) - 1) * crop)])
        if abs(t) > abs(worst):
            worst = t
    result = {
        "name": name,
        "counts": counts,
        "means_us": [m / 1000 for m in means],
        "sd_us": [v / 1000 for v in sd],
        "t": worst,
        "expected": expected,
        "leaks": expected is None and abs(worst) > THRESHOLD,
    }
    note = " LEAK" if result["leaks"] else (" (differs by design)" if expected else "")
    print(
        f"{name}: {counts[0]} and {counts[1]} runs, means {means[0] / 1000:.1f} "
        f"and {means[1] / 1000:.1f} us (sd {sd[0] / 1000:.1f} and {sd[1] / 1000:.1f}), t {worst:.2f}{note}",
        flush=True,
    )
    return result


class Token:
    def __init__(self, module, pin, so_pin=None):
        self.lib = C.CDLL(module)
        self.pin = pin
        ok(self.lib.C_Initialize(None), "C_Initialize")
        if so_pin is not None:
            # A new token on the emulator, before any session is open.
            label = b"timing".ljust(32)
            ok(self.lib.C_InitToken(UL(0), so_pin, UL(len(so_pin)), label), "C_InitToken")
        self.s = UL()
        ok(self.lib.C_OpenSession(UL(0), UL(6), None, None, C.byref(self.s)), "C_OpenSession")

    def login(self, pin, who=CKU_USER):
        return self.lib.C_Login(self.s, UL(who), pin, UL(len(pin)))

    def logout(self):
        self.lib.C_Logout(self.s)

    def timed_login(self, pin):
        start = time.perf_counter_ns()
        rv = self.login(pin)
        took = time.perf_counter_ns() - start
        if rv == CKR_OK:
            self.logout()
        return rv, took

    def keypair(self, mech, label, public, private):
        pub_t, k1 = attrs([(CKA_TOKEN, b"\1"), (CKA_LABEL, label)] + public)
        prv_t, k2 = attrs(
            [(CKA_TOKEN, b"\1"), (CKA_PRIVATE, b"\1"), (CKA_SENSITIVE, b"\1"), (CKA_LABEL, label)]
            + private
        )
        pub, prv = UL(), UL()
        ok(
            self.lib.C_GenerateKeyPair(
                self.s, C.byref(Mech(mech, None, 0)), pub_t, UL(len(pub_t)),
                prv_t, UL(len(prv_t)), C.byref(pub), C.byref(prv),
            ),
            "C_GenerateKeyPair",
        )
        return pub.value, prv.value

    def aes_key(self, label):
        t, keep = attrs(
            [(CKA_TOKEN, b"\1"), (CKA_LABEL, label), (CKA_VALUE_LEN, ulong(32)),
             (CKA_ENCRYPT, b"\1"), (CKA_DECRYPT, b"\1")]
        )
        h = UL()
        ok(self.lib.C_GenerateKey(self.s, C.byref(Mech(CKM_AES_KEY_GEN, None, 0)), t, UL(len(t)), C.byref(h)), "C_GenerateKey")
        return h.value

    def sign(self, mech, key, data, room=1024):
        ok(self.lib.C_SignInit(self.s, C.byref(Mech(mech, None, 0)), UL(key)), "C_SignInit")
        out, n = C.create_string_buffer(room), UL(room)
        start = time.perf_counter_ns()
        rv = self.lib.C_Sign(self.s, data, UL(len(data)), out, C.byref(n))
        took = time.perf_counter_ns() - start
        ok(rv, "C_Sign")
        return took

    def gcm(self, iv):
        ivb = C.create_string_buffer(iv, len(iv))
        params = Gcm(C.cast(ivb, C.c_void_p), len(iv), len(iv) * 8, None, 0, 128)
        return Mech(CKM_AES_GCM, C.cast(C.byref(params), C.c_void_p), C.sizeof(params)), (ivb, params)

    def encrypt(self, key, iv, data):
        mech, keep = self.gcm(iv)
        ok(self.lib.C_EncryptInit(self.s, C.byref(mech), UL(key)), "C_EncryptInit")
        out, n = C.create_string_buffer(len(data) + 16), UL(len(data) + 16)
        ok(self.lib.C_Encrypt(self.s, data, UL(len(data)), out, C.byref(n)), "C_Encrypt")
        return out.raw[: n.value]

    def timed_decrypt(self, key, iv, data):
        mech, keep = self.gcm(iv)
        ok(self.lib.C_DecryptInit(self.s, C.byref(mech), UL(key)), "C_DecryptInit")
        out, n = C.create_string_buffer(len(data)), UL(len(data))
        start = time.perf_counter_ns()
        rv = self.lib.C_Decrypt(self.s, data, UL(len(data)), out, C.byref(n))
        took = time.perf_counter_ns() - start
        if rv == CKR_OK:
            sys.exit("C_Decrypt accepted a forged tag")
        return took

    def destroy(self, handles):
        for h in handles:
            self.lib.C_DestroyObject(self.s, UL(h))


def measure(rounds, run):
    samples = []
    for i in range(rounds + WARM_UP):
        cls = random.randrange(2)
        took = run(cls)
        if i >= WARM_UP:
            samples.append((cls, took))
    return samples


def pin_tests(token, rounds):
    """Wrong PINs in random order, never more than three in a row."""
    pin = token.pin
    last = len(pin) - 1

    def altered(at):
        wrong = bytearray(pin)
        wrong[at] ^= random.randrange(1, 256)
        while not (0x21 <= wrong[at] < 0x7F):
            wrong[at] = pin[at] ^ random.randrange(1, 256)
        return bytes(wrong)

    def random_wrong():
        while True:
            wrong = bytes(random.choice(b"0123456789abcdef") for _ in pin)
            if wrong != pin:
                return wrong

    kinds = ["first", "last", "random"]
    times = {"first": [], "last": [], "random": [], "right": []}
    for i in range(rounds + WARM_UP):
        kind = random.choice(kinds)
        candidate = {"first": lambda: altered(0), "last": lambda: altered(last), "random": random_wrong}[kind]()
        rv, took = token.timed_login(candidate)
        if rv != CKR_PIN_INCORRECT:
            sys.exit(f"a wrong PIN got CKR 0x{rv:x}")
        if i >= WARM_UP:
            times[kind].append(took)
        if i % 3 == 2:
            rv, took = token.timed_login(pin)
            ok(rv, "C_Login with the right PIN")
            if i >= WARM_UP:
                times["right"].append(took)
    rv, _ = token.timed_login(pin)
    ok(rv, "C_Login with the right PIN")

    def pair(a, b):
        return [(0, t) for t in times[a]] + [(1, t) for t in times[b]]

    return [
        analyse("C_Login, wrong in the first byte against wrong in the last", pair("first", "last")),
        analyse("C_Login, a random wrong PIN against one right but for its last byte", pair("random", "last")),
        analyse(
            "C_Login, the right PIN against a wrong one",
            pair("right", "first"),
            "a right PIN unseals the token key and writes the token state; the answer says which it was",
        ),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--device", default=os.environ.get("BAOHSM_DEVICE"))
    parser.add_argument("--module", default=os.environ.get("BAOHSM_MODULE") or os.environ.get("BAOHSM_TIMING_MODULE"))
    parser.add_argument("--only", default="pin,ecdsa,rsa,aes")
    parser.add_argument("--rounds", type=int, default=2000, help="timed runs of each signing and decryption test")
    parser.add_argument("--pin-rounds", type=int, default=750, help="wrong PINs tried, a quarter as many right ones")
    parser.add_argument("--json", help="write the results here")
    args = parser.parse_args()
    if not args.module:
        sys.exit("no module: pass --module")
    only = set(args.only.split(","))

    emulator = None
    work = tempfile.mkdtemp(prefix="baohsm-timing.")
    run = os.urandom(3).hex()
    if args.device:
        os.environ["BAOHSM_DEVICE"] = args.device
        os.environ.pop("BAOHSM_SOCKET", None)
        pin = os.environ.get("BAOHSM_PIN", "").encode()
        if not pin:
            import getpass

            pin = getpass.getpass("user PIN for the board's token: ").encode()
        where = f"the board at {args.device}"
    else:
        os.environ.pop("BAOHSM_DEVICE", None)
        socket = os.path.join(work, "emu.sock")
        os.environ["BAOHSM_SOCKET"] = socket
        emulator = subprocess.Popen(["baohsm-emu", socket], stderr=open(os.path.join(work, "emu.log"), "w"))
        atexit.register(emulator.kill)
        for _ in range(50):
            if os.path.exists(socket):
                break
            time.sleep(0.1)
        pin, so_pin = f"user-{run}".encode(), f"officer-{run}".encode()
        where = "the emulator (this checks the script, not the chip)"

    token = Token(args.module, pin, so_pin if emulator else None)
    if emulator:
        ok(token.login(so_pin, CKU_SO), "C_Login as officer")
        ok(token.lib.C_InitPIN(token.s, pin, UL(len(pin))), "C_InitPIN")
        token.logout()
    print(f"timing {args.module} against {where}, run {run}", flush=True)

    results = []
    made = []
    prefix = f"timing-{run}".encode()
    try:
        if "pin" in only:
            results += pin_tests(token, args.pin_rounds)
        ok(token.login(pin), "C_Login")
        if "ecdsa" in only:
            for curve, (oid, digest_len) in CURVES.items():
                keys = []
                for _ in range(2):
                    pub, prv = token.keypair(CKM_EC_KEY_PAIR_GEN, prefix, [(CKA_EC_PARAMS, oid), (CKA_VERIFY, b"\1")], [(CKA_SIGN, b"\1")])
                    made += [prv]
                    keys.append(prv)
                samples = measure(args.rounds, lambda cls: token.sign(CKM_ECDSA, keys[cls], os.urandom(digest_len)))
                results.append(analyse(f"ECDSA {curve}, key A against key B, random digests", samples))
        if "rsa" in only:
            keys = []
            for _ in range(2):
                pub, prv = token.keypair(CKM_RSA_PKCS_KEY_PAIR_GEN, prefix, [(CKA_MODULUS_BITS, ulong(3072)), (CKA_VERIFY, b"\1")], [(CKA_SIGN, b"\1")])
                made += [prv]
                keys.append(prv)
            samples = measure(args.rounds, lambda cls: token.sign(CKM_RSA_PKCS, keys[cls], os.urandom(51)))
            results.append(analyse("RSA-3072 PKCS#1 v1.5, key A against key B, random messages", samples))
        if "aes" in only:
            key = token.aes_key(prefix)
            made.append(key)
            iv = os.urandom(12)
            sealed = token.encrypt(key, iv, os.urandom(64))

            def forged(cls):
                data = bytearray(sealed)
                data[len(sealed) - 16 if cls == 0 else len(sealed) - 1] ^= random.randrange(1, 256)
                return bytes(data)

            samples = measure(args.rounds, lambda cls: token.timed_decrypt(key, iv, forged(cls)))
            results.append(analyse("AES-GCM C_Decrypt, tag wrong in the first byte against the last", samples))
    finally:
        token.destroy(made)
        token.logout()
        token.lib.C_Finalize(None)

    leaks = [r for r in results if r["leaks"]]
    print(f"{len(results)} measured, {len(leaks)} over |t| {THRESHOLD}")
    if args.json:
        with open(args.json, "w") as out:
            json.dump({"where": where, "results": results}, out, indent=2)
    sys.exit(1 if leaks else 0)


if __name__ == "__main__":
    main()
