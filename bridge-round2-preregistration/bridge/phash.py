"""Full-pipeline hash (bridge protocol v1.18, section 12, step 2).

JSON text: json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) in UTF-8;
floats in repr form (Python's json already writes repr); NaN written as the string "NaN" (+/-inf as "Infinity" /
"-Infinity"). Arrays: raw bytes in C order, little-endian; float64 for values, int64 for ids and indices, uint8 (0/1)
for masks; every NaN rewritten as the canonical quiet NaN 0x7FF8000000000000. Array part framing: 8-byte little-endian
unsigned length of the header, the JSON header {name, dtype, shape[, features]}, 8-byte little-endian unsigned length of
the payload, the payload. A JSON part is framed the same way with an empty payload: header = {"name", "json": obj}.
Part hash = SHA-256 of the framed bytes. Pipeline hash = SHA-256 of the concatenated raw 32-byte part digests, in the
listed order; reported as 64 lowercase hexadecimal characters."""
import hashlib, json, struct
import numpy as np

CANON_NAN = np.frombuffer(struct.pack("<Q", 0x7FF8000000000000), dtype="<f8")[0]


def _clean(o):
    if isinstance(o, dict):
        return {str(k): _clean(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_clean(v) for v in o]
    if isinstance(o, (np.bool_,)):
        return bool(o)
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (float, np.floating)):
        f = float(o)
        if f != f: return "NaN"
        if f == float("inf"): return "Infinity"
        if f == float("-inf"): return "-Infinity"
        return f
    if isinstance(o, np.ndarray):
        return _clean(o.tolist())
    return o


def jtext(obj):
    return json.dumps(_clean(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _frame(header, payload=b""):
    h = jtext(header)
    return struct.pack("<Q", len(h)) + h + struct.pack("<Q", len(payload)) + payload


def array_bytes(a, kind):
    a = np.asarray(a)
    if kind == "float":
        b = np.ascontiguousarray(a, dtype="<f8").copy(); b[np.isnan(b)] = CANON_NAN; dt = "float64"
    elif kind == "int":
        b = np.ascontiguousarray(a, dtype="<i8"); dt = "int64"
    elif kind == "mask":
        b = np.ascontiguousarray(np.asarray(a, bool), dtype="u1"); dt = "uint8"
    else:
        raise ValueError(kind)
    return b, dt


class PipelineHash:
    def __init__(self):
        self.parts = []          # (name, hex digest)

    def add_json(self, name, obj):
        d = hashlib.sha256(_frame({"name": name, "json": obj})).digest(); self.parts.append((name, d)); return d.hex()

    def add_array(self, name, a, kind, features=None):
        b, dt = array_bytes(a, kind)
        hdr = {"name": name, "dtype": dt, "shape": list(b.shape)}
        if features is not None: hdr["features"] = list(features)
        d = hashlib.sha256(_frame(hdr, b.tobytes(order="C"))).digest(); self.parts.append((name, d)); return d.hex()

    def digest(self):
        return hashlib.sha256(b"".join(d for _, d in self.parts)).hexdigest()

    def table(self):
        return [dict(order=i, part=n, sha256=d.hex()) for i, (n, d) in enumerate(self.parts)]
