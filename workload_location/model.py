"""Registered deterministic integer MLP artifacts and an independent CPU oracle."""

import hashlib
import struct

MAGIC = b"ERAMLP1\0"
INPUTS, HIDDEN, OUTPUTS, BATCH = 32, 64, 8, 128
MODEL_FORMAT = "era-int32-mlp-v1"


def model_bytes():
    w1 = [(i * 13 + 7) % 9 - 4 for i in range(INPUTS * HIDDEN)]
    b1 = [(i * 3) % 7 - 3 for i in range(HIDDEN)]
    w2 = [(i * 5 + 3) % 7 - 3 for i in range(HIDDEN * OUTPUTS)]
    b2 = [(i * 7) % 5 - 2 for i in range(OUTPUTS)]
    values = w1 + b1 + w2 + b2
    return (
        MAGIC
        + struct.pack("<III", INPUTS, HIDDEN, OUTPUTS)
        + struct.pack("<" + str(len(values)) + "i", *values)
    )


def input_values(challenge, counter):
    if len(bytes.fromhex(challenge)) != 32 or type(counter) is not int or not 0 <= counter < 2**32:
        raise ValueError("Invalid workload challenge/counter")
    seed = int.from_bytes(bytes.fromhex(challenge)[:4], "little") ^ (
        (counter * 0x9E3779B9) & 0xFFFFFFFF
    )
    return [
        ((((i * 17 + seed) & 0xFFFFFFFF) ^ (seed >> (i % 13))) % 17) - 8
        for i in range(BATCH * INPUTS)
    ]


def infer(challenge, counter, artifact=None):
    blob = model_bytes() if artifact is None else artifact
    if blob[:8] != MAGIC or struct.unpack_from("<III", blob, 8) != (INPUTS, HIDDEN, OUTPUTS):
        raise ValueError("Unknown MLP model layout")
    n = INPUTS * HIDDEN + HIDDEN + HIDDEN * OUTPUTS + OUTPUTS
    if len(blob) != 20 + n * 4:
        raise ValueError("Wrong model dimensions")
    v = struct.unpack_from("<" + str(n) + "i", blob, 20)
    p = INPUTS * HIDDEN
    w1 = v[:p]
    b1 = v[p : p + HIDDEN]
    p += HIDDEN
    w2 = v[p : p + HIDDEN * OUTPUTS]
    b2 = v[-OUTPUTS:]
    # This exact test model has bounded weights/activations and no int32 overflow.
    if any(abs(x) > 8 for x in v):
        raise ValueError("Model outside registered arithmetic profile")
    x = input_values(challenge, counter)
    out = []
    for sample in range(BATCH):
        row = x[sample * INPUTS : (sample + 1) * INPUTS]
        hidden = [
            max(0, b1[h] + sum(row[k] * w1[h * INPUTS + k] for k in range(INPUTS)))
            for h in range(HIDDEN)
        ]
        out.extend(
            b2[j] + sum(hidden[h] * w2[j * HIDDEN + h] for h in range(HIDDEN))
            for j in range(OUTPUTS)
        )
    pack = lambda a: struct.pack("<" + str(len(a)) + "i", *a)
    return dict(
        input_sha256=hashlib.sha256(pack(x)).hexdigest(),
        output_sha256=hashlib.sha256(pack(out)).hexdigest(),
        outputs=out,
    )
