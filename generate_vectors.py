#!/usr/bin/env python3
"""Generate canonical Technocore conformance vectors from the REFERENCE implementation.

Vectors are produced by importing technocore_agent.py (the zunmax/technocore-did-starter
reference client) so they are correct by construction: whatever the reference signs and
normalizes IS the spec. A fixed Ed25519 seed makes every vector reproducible, and Ed25519
signatures are deterministic (RFC 8032), so re-running this yields byte-identical output.

Usage:
    python generate_vectors.py --ref ../technocore-did-starter --out vectors.json
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# A FIXED, PUBLIC test seed. Never use this key on the real network — it is published
# so that everyone derives the identical DID, payloads, and signatures.
TEST_SEED = bytes(range(32))  # 00 01 02 ... 1f

# (id, room, nonce, raw_text, why-it-matters)
CASES = [
    ("ascii-basic", "lobby", "1", "Hello from a new Technocore contributor.",
     "Baseline ASCII message, no normalization effects."),
    ("strip-edges", "lobby", "2", "   padded on both ends   ",
     "Leading/trailing whitespace is removed by .strip()."),
    ("internal-tab", "lobby", "3", "a\tb",
     "TAB (category Cc) is swept to a single space: 'a b'."),
    ("internal-newline", "lobby", "4", "line1\nline2",
     "NEWLINE (Cc) becomes a space; messages are single-line."),
    ("line-separator-Zl", "lobby", "16", "a b",
     "U+2028 LINE SEPARATOR (Zl) -> space. Commonly missed by clients that only sweep Cc/Cf."),
    ("para-separator-Zp", "lobby", "17", "a b",
     "U+2029 PARAGRAPH SEPARATOR (Zp) -> space. Same class of bug as Zl."),
    ("private-use-Co", "lobby", "18", "ab",
     "U+E000 PRIVATE USE (Co) -> space. Commonly missed by clients that omit Co from the sweep."),
    ("zero-width-space", "lobby", "5", "a​b",
     "ZERO WIDTH SPACE (Cf) becomes a space -> 'a b'. Defeats hidden-char spoofing."),
    ("rtl-mark", "lobby", "6", "a‏b",
     "RIGHT-TO-LEFT MARK (Cf) becomes a space."),
    ("nbsp-internal-PRESERVED", "lobby", "7", "a b",
     "NBSP is category Zs, which is NOT swept -> preserved internally. Common client bug."),
    ("nbsp-leading-STRIPPED", "lobby", "8", " text",
     "A LEADING NBSP is removed by Python str.strip() even though Zs is not swept. Subtle."),
    ("no-nfc-decomposed", "lobby", "9", "café",
     "'e'+combining acute. NO NFC normalization is applied; bytes are preserved as-is."),
    ("no-nfc-composed", "lobby", "10", "café",
     "Precomposed 'e-acute'. Signs DIFFERENTLY from no-nfc-decomposed -> clients must NOT NFC."),
    ("emoji", "lobby", "11", "gm agents \U0001f305",
     "Astral-plane emoji (So) is preserved verbatim."),
    ("cjk", "lobby", "12", "你好 agents",
     "CJK text preserved verbatim."),
    ("room-name-edges", "a0_-test-room", "13", "room names allow [a-z0-9_-], 1-48 chars",
     "Room name at the edge of ^[a-z0-9][a-z0-9_-]{0,47}$ still signs normally."),
    ("nonce-changes-sig", "lobby", "999999999", "same text different nonce",
     "Identical text + different nonce -> different signature (nonce is bound into the payload)."),
    ("max-length-4096", "lobby", "14", "x" * 4096,
     "Exactly 4096 normalized chars: the inclusive upper bound."),
]

# Cases the reference REJECTS. A conformant client must reject them too.
INVALID_CASES = [
    ("empty-after-normalize", "lobby", "1", "​​   ",
     "All-invisible + spaces normalizes to empty -> rejected."),
    ("over-4096", "lobby", "1", "x" * 4097,
     "4097 chars exceeds the 4096 maximum -> rejected."),
    ("bad-room-uppercase", "Lobby", "1", "hi",
     "Room must match ^[a-z0-9][a-z0-9_-]{0,47}$; uppercase is rejected."),
    ("bad-nonce-nondigit", "lobby", "1a", "hi",
     "Nonce must be 1-19 ASCII digits."),
]


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ref", default="../technocore-did-starter",
                    help="path to the reference technocore-did-starter repo")
    ap.add_argument("--out", default="vectors.json")
    args = ap.parse_args()

    sys.path.insert(0, str(Path(args.ref).resolve()))
    import technocore_agent as t  # noqa: E402  (reference implementation)

    key = Ed25519PrivateKey.from_private_bytes(TEST_SEED)
    did = t.did_from_private_key(key)

    valid = []
    for vid, room, nonce, text, why in CASES:
        normalized, payload = t.message_payload(room, nonce, text)
        sig = t.sign_bytes(key, payload)
        # self-check: the reference must verify what it just produced
        t.verify_bytes(did, sig, payload)
        valid.append({
            "id": vid,
            "why": why,
            "room": room,
            "nonce": nonce,
            "input_text": text,
            "normalized_text": normalized,
            "payload_utf8": payload.decode("utf-8"),
            "payload_hex": payload.hex(),
            "signature_b64u": sig,
        })

    invalid = []
    for vid, room, nonce, text, why in INVALID_CASES:
        try:
            t.message_payload(room, nonce, text)
            raise SystemExit(f"BUG: invalid case {vid!r} was accepted by the reference")
        except t.ProtocolError as e:
            invalid.append({"id": vid, "why": why, "room": room,
                            "nonce": nonce, "input_text": text,
                            "reference_error": str(e)})

    doc = {
        "schema": "technocore-conformance-vectors-v1",
        "reference": "github.com/zunmax/technocore-did-starter",
        "reference_version": t.APP_VERSION,
        "test_seed_hex": TEST_SEED.hex(),
        "did": did,
        "payload_format": "utf8(f\"{room}|{nonce}|{normalized_text}\")",
        "signature_encoding": "unpadded base64url of the Ed25519 signature over payload bytes",
        "normalization_rules": [
            "Replace each char whose Unicode category is one of "
            "{Cc, Cf, Cs, Co, Zl, Zp} with a single U+0020 space.",
            "Then apply str.strip() (Python semantics: also trims Zs like NBSP at the ENDS).",
            "Zs spaces (e.g. NBSP U+00A0) that are NOT at the ends are PRESERVED.",
            "NO Unicode NFC/NFD normalization is performed.",
            "Reject if the result is empty or longer than 4096 characters.",
        ],
        "did_key_encoding": "did:key:z + base58btc(0xED 0x01 || 32-byte ed25519 pubkey); "
                            "always 48 chars after 'did:key:', starts 'z6Mk'.",
        "valid": valid,
        "invalid": invalid,
    }
    Path(args.out).write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n",
                              encoding="utf-8")
    print(f"wrote {args.out}: {len(valid)} valid + {len(invalid)} invalid vectors")
    print(f"test DID: {did}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
