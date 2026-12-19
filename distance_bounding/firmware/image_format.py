"""Strict Intel HEX inspection for the nRF52833 UART firmware profile."""

import hashlib
import struct


def parse_hex(text):
    memory, base, ended = {}, 0, False
    for line_number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if ended or not line.startswith(":"):
            raise ValueError(f"Unexpected HEX record at line {line_number}")
        record = bytes.fromhex(line[1:])
        if len(record) < 5 or len(record) != record[0] + 5 or sum(record) % 256:
            raise ValueError(f"Invalid HEX length/checksum at line {line_number}")
        count, address, kind = record[0], int.from_bytes(record[1:3], "big"), record[3]
        payload = record[4:-1]
        if kind == 0:
            for offset, value in enumerate(payload):
                absolute = base + address + offset
                if not 0 <= absolute < 0x7E000 or absolute in memory:
                    raise ValueError("HEX overlaps itself or writes outside code flash")
                memory[absolute] = value
        elif kind == 1 and count == 0 and address == 0:
            ended = True
        elif kind == 4 and count == 2 and address == 0:
            base = int.from_bytes(payload, "big") << 16
        elif kind == 2 and count == 2 and address == 0:
            base = int.from_bytes(payload, "big") << 4
        elif kind in (3, 5) and count == 4 and address == 0:
            pass  # Entry-point metadata, no programmed bytes.
        else:
            raise ValueError(f"Unsupported HEX record {kind}")
    if not ended or not memory or any(index not in memory for index in range(8)):
        raise ValueError("Missing image, end record or initial vectors")
    vectors = bytes(memory[index] for index in range(8))
    stack, reset = struct.unpack("<II", vectors)
    if not (
        0x20000000 < stack <= 0x20020000 and stack % 4 == 0 and reset & 1 and reset & ~1 in memory
    ):
        raise ValueError("Invalid nRF52833 initial vectors")
    segments = []
    for address in sorted(memory):
        if not segments or address != segments[-1][0] + len(segments[-1][1]):
            segments.append((address, bytearray()))
        segments[-1][1].append(memory[address])
    return [(address, bytes(data)) for address, data in segments]


def image_metadata(text):
    segments = parse_hex(text)
    return {
        "hex_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "programmed_bytes": sum(len(data) for _, data in segments),
        "segments": [
            {"address": address, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for address, data in segments
        ],
        "calibration_region_excluded": True,
        "uicr_excluded": True,
    }


def padded_code_hex(text):
    """Replace an existing application completely, retaining the two calibration pages."""
    code = bytearray(b"\xff" * 0x7E000)
    for address, data in parse_hex(text):
        code[address : address + len(data)] = data

    def record(kind, address, data):
        value = bytes([len(data)]) + address.to_bytes(2, "big") + bytes([kind]) + data
        return ":" + (value + bytes([-sum(value) & 255])).hex().upper()

    records, previous_high = [], None
    for address in range(0, len(code), 16):
        high = address >> 16
        if high != previous_high:
            records.append(record(4, 0, high.to_bytes(2, "big")))
            previous_high = high
        records.append(record(0, address & 65535, code[address : address + 16]))
    records.append(":00000001FF")
    return "\n".join(records) + "\n"
