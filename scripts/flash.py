"""Install the bundled OEM test loader and Xous on a development Dabao."""

import argparse
import base64
import os
from pathlib import Path
import re
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dabao import next_stage_ready, read_images  # noqa: E402

BOOT1, APPLICATION = 0x6196, 0x6197


def find_port(ports, device, product):
    matches = [p for p in ports if p.vid == 0x1D50 and p.pid in (BOOT1, APPLICATION)
               and p.serial_number == device]
    if len(matches) > 1:
        raise ValueError(f"multiple ports for {device}, disconnect duplicate boards")
    if matches and matches[0].pid == product:
        return matches[0].device
    return None


def check_board(text, device):
    lines = text.splitlines()
    required = ("Board type reads as: Dabao", "First-try boot partition is: Ok(PrimaryPartition)",
                'Program counter is in: "boot1"', "== THIRD PARTY MODE ACTIVE ==",
                "== IN DEVELOPER MODE ==", "Collateral is set", "Boot1 receipts OK",
                "Boot1 anti-rollback OK")
    for line in required:
        if lines.count(line) != 1:
            raise ValueError(f"boot1 audit missing or ambiguous: {line}")
    if [s for s in lines if s.startswith("Public serial number:")] != [f"Public serial number: {device}"]:
        raise ValueError("boot1 serial does not match --device")
    evidence = [s for s in lines if s.startswith("Collateral evidence: Ok([")]
    if len(evidence) != 1 or not evidence[0].endswith("])"):
        raise ValueError("missing public collateral")
    values = evidence[0].split("[", 1)[1][:-2].split(", ")
    if len(values) != 32 or not all(re.fullmatch("[0-9a-f]{1,2}", v) for v in values):
        raise ValueError("invalid public collateral")
    public = bytes(int(v, 16) for v in values)
    if public in (bytes(32), bytes([3]) * 32):
        raise ValueError("empty public collateral")
    return public.hex()


def audit(port):
    port.reset_input_buffer()
    port.write(b"audit\r")
    # The console emits a multi-line report with no dedicated end marker.
    result = bytearray()
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline and len(result) < 16384:
        chunk = port.read(1024)
        result.extend(chunk)
        if b"Boot1 anti-rollback OK" in result and len(chunk) < 1024:
            return result.decode("utf-8", "replace")
    raise ValueError("incomplete boot1 audit, check the console and boot partition")


def transfer(port, name, start, data):
    total = len(data) // 512
    for index in range(total):
        address = start + index * 256
        block = data[index * 512:(index + 1) * 512]
        command = b"uf2 " + base64.b64encode(block) + b"\r"
        if port.write(command) != len(command):
            raise OSError(f"{name}: short serial write at {address:#x}")
        expected = f"Wrote 256 to {address:#x}".encode()
        reply = port.read_until(b"\n", size=256)
        if reply and not reply.strip():
            reply = port.read_until(b"\n", size=256)
        if not reply.endswith(b"\n") or reply.strip() != expected:
            raise OSError(f"{name} block {index + 1}/{total}: expected {expected!r}, got {reply!r}")
        if (index + 1) % 1000 == 0 or index + 1 == total:
            print(f"{name}: {index + 1}/{total} blocks acknowledged", flush=True)


def install(port, device, images):
    # An invalid old next stage is expected after installing alternate boot1.
    public = check_board(audit(port), device)
    print(f"Verified {device} on primary boot1, writing OEM test firmware", flush=True)
    try:
        port.write(b"localecho off\r")
        time.sleep(0.2)
        port.reset_input_buffer()
        for image in images:
            transfer(port, *image)
    finally:
        port.write(b"localecho on\r")
    time.sleep(0.2)
    report = audit(port)
    if check_board(report, device) != public or not next_stage_ready(report):
        raise ValueError("collateral changed or boot1 did not validate the new next stage")
    print("Next stage validated, booting Xous", flush=True)
    port.write(b"boot\r")
    time.sleep(0.3)
    return public


def verify_application(tool, path, device, public):
    env = dict(os.environ, BAOHSM_DEVICE=path, BAOHSM_SERIAL=device)
    env.pop("BAOHSM_SOCKET", None)
    result = subprocess.run([tool, "collateral"], env=env, capture_output=True,
                            text=True, timeout=30, check=True)
    fields = dict(s.split(" ", 1) for s in result.stdout.splitlines() if " " in s)
    if (fields.get("serial") != device or fields.get("developer") != "yes"
            or int(fields.get("oem-mode", "0")) <= 0 or fields.get("secret-slots") != "keyed"
            or fields.get("public-slot") != public):
        raise ValueError("application identity, OEM mode or collateral check failed")


def flash(device, images):
    import serial
    from serial.tools.list_ports import comports

    path = find_port(comports(), device, BOOT1)
    if not path:
        raise ValueError(f"no boot1 console for {device}. Press RESET once and leave the board at boot1")
    with serial.Serial(path, 115200, timeout=1, write_timeout=3, exclusive=True) as port:
        public = install(port, device, images)
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        path = find_port(comports(), device, APPLICATION)
        if path:
            time.sleep(1)
            verify_application(os.environ["BAOHSM_TOOL"], path, device, public)
            print(f"PASS {device} on {path}: baohsm responded, OEM collateral unchanged")
            return
        time.sleep(0.25)
    raise TimeoutError(f"{device} did not return as a Dabao application within 45 seconds")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device", required=True, metavar="SERIAL", help="exact USB serial, e.g. RAH94S")
    parser.add_argument("--image", choices=["oem-test"], required=True, help="public test keys only")
    parser.add_argument("--dry-run", action="store_true", help="validate images offline without opening USB")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9]+", args.device):
        parser.error("--device requires the board serial number, not a port path")
    if not os.environ.get("BAOHSM_FLASH_IMAGES") or not os.environ.get("BAOHSM_TOOL"):
        parser.error("run through nix run .#flash")
    try:
        images = read_images(os.environ["BAOHSM_FLASH_IMAGES"])
        for name, start, data in images:
            print(f"Checked {name}: {len(data) // 512} blocks at {start:#x}")
        if args.dry_run:
            print("Dry run complete. No board accessed.")
            return 0
        flash(args.device, images)
        return 0
    except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as err:
        print(f"flash: {err or 'interrupted'}", file=sys.stderr)
        if not args.dry_run:
            print("If writing started, press RESET, return to primary boot1 and rerun the full command. "
                  "Do not boot a partial update.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
