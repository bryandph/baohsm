"""Dabao image layout and boot1 checks shared by flash and oem-check."""

import struct
from pathlib import Path

UF2_MAGIC = (0x0A324655, 0x9E5D5157, 0x0AB16F30)
PARTITIONS = (("loader", 0x60060000, 0x6009FD00),
              ("xous", 0x6009FD00, 0x602FFD00))


def read_images(directory):
    """Validate both files before returning the exact bytes to transmit."""
    images = []
    for name, start, limit in PARTITIONS:
        path = Path(directory) / (name + ".uf2")
        maximum = (limit - start) * 2
        with path.open("rb") as image:
            data = image.read(maximum + 1)
        count, remainder = divmod(len(data), 512)
        if not count or remainder or len(data) > maximum:
            raise ValueError(f"{path}: invalid size or partition overflow")
        for index in range(count):
            offset = index * 512
            header = (*UF2_MAGIC[:2], 0x2000, start + 256 * index,
                      256, index, count, 0xA7D76373)
            if (struct.unpack_from("<8I", data, offset) != header
                    or struct.unpack_from("<I", data, offset + 508)[0] != UF2_MAGIC[2]):
                raise ValueError(f"{path}: invalid UF2 block {index}")
        images.append((name, start, data))
    return images


def next_stage_ready(text):
    """Primary boot1 must validate the image at the shared loader address."""
    lines = text.splitlines()
    stages = [line for line in lines if line.startswith("Next stage")]
    return ('Program counter is in: "boot1"' in lines
            and "First-try boot partition is: Ok(PrimaryPartition)" in lines
            and len(stages) == 1 and stages[0].startswith("Next stage: ")
            and stages[0].endswith(" -> 60060400"))
