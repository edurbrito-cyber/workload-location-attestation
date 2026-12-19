"""Construct an in-memory test image and check that reserved regions are excluded."""

from image_format import parse_hex


def recovery_hex(flash):
    if len(flash) != 512 * 1024:
        raise ValueError("Expected complete nRF52833 flash backup")

    def record(kind, address, data):
        value = bytes([len(data)]) + address.to_bytes(2, "big") + bytes([kind]) + data
        return ":" + (value + bytes([-sum(value) & 255])).hex().upper()

    lines = []
    for high in range(8):
        lines.append(record(4, 0, high.to_bytes(2, "big")))
        for offset in range(0, min(65536, 0x7E000 - (high << 16)), 16):
            address = (high << 16) + offset
            lines.append(record(0, offset, flash[address : address + 16]))
    lines.append(":00000001FF")
    text = "\n".join(lines) + "\n"
    if parse_hex(text) != [(0, flash[:0x7E000])]:
        raise ValueError("Recovery image mismatch")
    return text
