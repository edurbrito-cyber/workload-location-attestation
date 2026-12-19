"""Check all files named in a local replay manifest."""

import hashlib


def verify_manifest(root):
    root = root.resolve()
    lines = (root / "SHA256SUMS").read_text().splitlines()
    if not lines:
        raise ValueError("Empty evidence manifest")
    for line in lines:
        expected, relative = line.split("  ", 1)
        path = (root / relative).resolve()
        if (
            not path.is_relative_to(root)
            or not path.is_file()
            or hashlib.sha256(path.read_bytes()).hexdigest() != expected
        ):
            raise ValueError("Evidence manifest mismatch: " + relative)
    return len(lines)
