"""Exercise the updater without USB, including partial transfers and failed boots."""

import base64
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import dabao
import flash

SERIAL = "TEST01"
PUBLIC = bytes(range(32))
REPORT = f"""Board type reads as: Dabao
First-try boot partition is: Ok(PrimaryPartition)
Program counter is in: "boot1"
Public serial number: {SERIAL}
Next stage: arb 1|1, key 0/0 (tpk0), pq "tpk0" -> 60060400
== IN DEVELOPER MODE ==
== THIRD PARTY MODE ACTIVE ==
Collateral evidence: Ok([{', '.join(f'{v:x}' for v in PUBLIC)}])
Collateral is set
Boot1 receipts OK
Boot1 anti-rollback OK
"""


def block(start):
    a, b, end = dabao.UF2_MAGIC
    return struct.pack("<8I476xI", a, b, 0x2000, start, 256, 0, 1, 0xA7D76373, end)


class Console:
    def __init__(self, before=REPORT, after=REPORT):
        self.reports = iter([before, after])
        self.commands = []
        self.reply = b""

    def reset_input_buffer(self):
        self.reply = b""

    def write(self, command):
        self.commands.append(command)
        if command == b"audit\r":
            self.reply = next(self.reports).encode()
        elif command.startswith(b"uf2 "):
            data = base64.b64decode(command[4:-1], validate=True)
            address, = struct.unpack_from("<I", data, 12)
            self.reply = f"Wrote 256 to {address:#x}\r\n".encode()
        return len(command)

    def read(self, size):
        result, self.reply = self.reply[:size], self.reply[size:]
        return result

    def read_until(self, expected, size):
        return self.read(size)


class FlashTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)
        for name, start, _ in dabao.PARTITIONS:
            (self.path / (name + ".uf2")).write_bytes(block(start))
        self.images = dabao.read_images(self.path)
        sleep = patch("flash.time.sleep")
        sleep.start()
        self.addCleanup(sleep.stop)

    def test_matching_usb_identity_and_stage(self):
        port = SimpleNamespace(vid=0x1D50, pid=flash.BOOT1, serial_number=SERIAL, device="test")
        self.assertEqual(flash.find_port([port], SERIAL, flash.BOOT1), "test")
        self.assertIsNone(flash.find_port([port], "OTHER", flash.BOOT1))
        self.assertIsNone(flash.find_port([port], SERIAL, flash.APPLICATION))
        with self.assertRaises(ValueError):
            flash.find_port([port, port], SERIAL, flash.BOOT1)

    def test_reject_corrupt_second_image_before_opening_usb(self):
        path = self.path / "xous.uf2"
        data = path.read_bytes()
        for offset in [0, 4, 8, 12, 16, 20, 24, 28, 508]:
            damaged = bytearray(data)
            damaged[offset] ^= 1
            path.write_bytes(damaged)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                dabao.read_images(self.path)
        for bad in [b"", data[:-1], data + data, block(0x60020000)]:
            path.write_bytes(bad)
            with self.assertRaises(ValueError):
                dabao.read_images(self.path)

    def test_recover_invalid_old_stage_and_boot_only_after_validation(self):
        old = REPORT.replace("Next stage:", "Next stage did not validate:")
        console = Console(before=old)
        self.assertEqual(flash.install(console, SERIAL, self.images), PUBLIC.hex())
        self.assertEqual(console.commands, [
            b"audit\r", b"localecho off\r",
            *(b"uf2 " + base64.b64encode(data) + b"\r" for _, _, data in self.images),
            b"localecho on\r", b"audit\r", b"boot\r",
        ])

    def test_refuse_wrong_board_or_state_without_writes(self):
        for marker in (SERIAL, "Dabao", "PrimaryPartition", '"boot1"', "IN DEVELOPER MODE",
                       "THIRD PARTY MODE ACTIVE", "Boot1 receipts OK", "Collateral is set"):
            console = Console(before=REPORT.replace(marker, "other"))
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                flash.install(console, SERIAL, self.images)
            self.assertEqual(console.commands, [b"audit\r"])

    def test_stop_on_missing_wrong_or_truncated_ack(self):
        for reply in (b"", b"Wrote 256 to 0x60060000", b"Wrote 256 to 0x60060001\n",
                      b"Wrote 256 to 0x600600000\n", b"Write error\n"):
            console = Console()
            console.read_until = lambda *args, **kwargs: reply
            with self.subTest(reply=reply), self.assertRaises(OSError):
                flash.install(console, SERIAL, self.images)
            self.assertEqual(len(console.commands), 4)
            self.assertEqual(console.commands[-1], b"localecho on\r")

    def test_no_boot_on_bad_next_stage_or_changed_collateral(self):
        for after in [REPORT.replace("Next stage:", "Next stage did not validate:"),
                      REPORT.replace("0, 1, 2,", "a, 1, 2,")]:
            console = Console(after=after)
            with self.assertRaises(ValueError):
                flash.install(console, SERIAL, self.images)
            self.assertNotIn(b"boot\r", console.commands)

    @patch("flash.subprocess.run")
    def test_application_must_match(self, run):
        report = (f"serial {SERIAL}\ndeveloper yes\noem-mode 1\nsecret-slots keyed\n"
                  f"public-slot {PUBLIC.hex()}\n")
        run.return_value.stdout = report
        flash.verify_application("tool", "port", SERIAL, PUBLIC.hex())
        self.assertEqual(run.call_args.kwargs["env"]["BAOHSM_SERIAL"], SERIAL)
        for field in (SERIAL, "keyed", "yes", PUBLIC.hex(), "oem-mode 1"):
            run.return_value.stdout = report.replace(field, "other")
            with self.assertRaises(ValueError):
                flash.verify_application("tool", "port", SERIAL, PUBLIC.hex())


if __name__ == "__main__":
    unittest.main()
