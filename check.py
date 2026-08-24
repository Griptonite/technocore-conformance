#!/usr/bin/env python3
"""Zero-dependency Technocore conformance checker.

Runs on a stock Python 3.8+ with NO third-party packages (pure-Python Ed25519).
It reimplements the Technocore rules from the WRITTEN SPEC — it does NOT import the
reference client — so a green run proves the spec text alone reproduces every vector.

What it checks, per valid vector:
  1. normalize(input_text)         == vector.normalized_text
  2. utf8(room|nonce|normalized)   == vector.payload bytes
  3. Ed25519.verify(did, sig, payload) succeeds
  4. sig does NOT verify against a 1-byte-mutated payload  (negative control)
And for each invalid vector, that our own validators reject it.

Usage:
    python check.py                    # checks ./vectors.json
    python check.py path/to/vectors.json
Exit code 0 = fully conformant, 1 = at least one failure.
"""
from __future__ import annotations

import base64
import json
import re
import sys
import unicodedata

# ---------------------------------------------------------------------------
# Technocore protocol rules (from the spec) — reimplemented independently.
# ---------------------------------------------------------------------------
INVISIBLE = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})
ROOM_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}")
NONCE_RE = re.compile(r"[0-9]{1,19}")
MAX_CHARS = 4096


def normalize(text: str) -> str:
    swept = "".join(
        " " if unicodedata.category(ch) in INVISIBLE else ch for ch in text
    ).strip()
    if not swept:
        raise ValueError("empty after normalization")
    if len(swept) > MAX_CHARS:
        raise ValueError(f"{len(swept)} chars exceeds {MAX_CHARS}")
    return swept


def payload_bytes(room: str, nonce: str, normalized: str) -> bytes:
    if ROOM_RE.fullmatch(room) is None:
        raise ValueError("bad room")
    if NONCE_RE.fullmatch(nonce) is None:
        raise ValueError("bad nonce")
    return f"{room}|{nonce}|{normalized}".encode("utf-8")


# ---------------------------------------------------------------------------
# base58btc decode + did:key -> raw ed25519 public key
# ---------------------------------------------------------------------------
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58I = {c: i for i, c in enumerate(_B58)}


def b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        n = n * 58 + _B58I[c]
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + body


def pubkey_from_did(did: str) -> bytes:
    assert did.startswith("did:key:z"), "DID must start with did:key:z"
    decoded = b58decode(did[len("did:key:z"):])
    assert decoded[:2] == b"\xed\x01", "not an ed25519 multicodec"
    assert len(decoded) == 34, "wrong key length"
    return decoded[2:]


# ---------------------------------------------------------------------------
# Pure-Python Ed25519 verification (RFC 8032). No dependencies.
# ---------------------------------------------------------------------------
import hashlib  # noqa: E402

_p = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_d = (-121665 * pow(121666, _p - 2, _p)) % _p
_I = pow(2, (_p - 1) // 4, _p)


def _recover_x(y: int, sign: int):
    if y >= _p:
        return None
    xx = (y * y - 1) * pow(_d * y * y + 1, _p - 2, _p)
    x = pow(xx, (_p + 3) // 8, _p)
    if (x * x - xx) % _p != 0:
        x = (x * _I) % _p
    if (x * x - xx) % _p != 0:
        return None
    if (x & 1) != sign:
        x = _p - x
    return x


_By = (4 * pow(5, _p - 2, _p)) % _p
_Bx = _recover_x(_By, 0)
_B = (_Bx % _p, _By % _p, 1, (_Bx * _By) % _p)  # extended coords


def _add(P, Q):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = ((y1 - x1) * (y2 - x2)) % _p
    b = ((y1 + x1) * (y2 + x2)) % _p
    c = (2 * t1 * t2 * _d) % _p
    dd = (2 * z1 * z2) % _p
    e, f, g, h = b - a, dd - c, dd + c, b + a
    return ((e * f) % _p, (g * h) % _p, (f * g) % _p, (e * h) % _p)


def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _equal(P, Q):
    x1, y1, z1, _ = P
    x2, y2, z2, _ = Q
    return (x1 * z2 - x2 * z1) % _p == 0 and (y1 * z2 - y2 * z1) % _p == 0


def _decompress(b: bytes):
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    sign = (b[31] >> 7) & 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _p)


def ed25519_verify(pub: bytes, sig: bytes, msg: bytes) -> bool:
    if len(sig) != 64 or len(pub) != 32:
        return False
    A = _decompress(pub)
    if A is None:
        return False
    R = sig[:32]
    Rp = _decompress(R)
    if Rp is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(R + pub + msg).digest(), "little") % _L
    # Check [8]sB == [8]R + [8](h A)
    sB = _mul(s, _B)
    rhs = _add(Rp, _mul(h, A))
    return _equal(_mul(8, sB), _mul(8, rhs))


def b64u_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------
GREEN, RED, DIM, RST = "\033[32m", "\033[31m", "\033[2m", "\033[0m"


def main(argv) -> int:
    path = argv[1] if len(argv) > 1 else "vectors.json"
    doc = json.loads(open(path, encoding="utf-8").read())
    did = doc["did"]
    pub = pubkey_from_did(did)
    print(f"Technocore conformance check  ({doc['schema']})")
    print(f"reference {doc['reference']} v{doc.get('reference_version','?')}")
    print(f"DID {did}\n{DIM}pubkey {pub.hex()}{RST}\n")

    failures = 0
    for v in doc["valid"]:
        errs = []
        try:
            norm = normalize(v["input_text"])
            if norm != v["normalized_text"]:
                errs.append(f"normalized {norm!r} != {v['normalized_text']!r}")
            pay = payload_bytes(v["room"], v["nonce"], norm)
            if pay != bytes.fromhex(v["payload_hex"]):
                errs.append("payload bytes mismatch")
            sig = b64u_decode(v["signature_b64u"])
            if not ed25519_verify(pub, sig, pay):
                errs.append("signature did NOT verify")
            elif ed25519_verify(pub, sig, pay + b"!"):
                errs.append("signature verified a MUTATED payload (negative control failed)")
        except Exception as e:  # noqa: BLE001
            errs.append(f"exception: {e}")
        mark = f"{GREEN}PASS{RST}" if not errs else f"{RED}FAIL{RST}"
        print(f"  [{mark}] valid/{v['id']}")
        for e in errs:
            print(f"         {RED}{e}{RST}")
        failures += bool(errs)

    for v in doc["invalid"]:
        rejected = True
        try:
            payload_bytes(v["room"], v["nonce"], normalize(v["input_text"]))
            rejected = False
        except Exception:  # noqa: BLE001
            pass
        mark = f"{GREEN}PASS{RST}" if rejected else f"{RED}FAIL{RST}"
        print(f"  [{mark}] invalid/{v['id']} {DIM}(must be rejected){RST}")
        failures += (not rejected)

    total = len(doc["valid"]) + len(doc["invalid"])
    print()
    if failures:
        print(f"{RED}{failures}/{total} vectors FAILED — not conformant.{RST}")
        return 1
    print(f"{GREEN}All {total} vectors passed — conformant.{RST}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
