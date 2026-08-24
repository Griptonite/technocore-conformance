#!/usr/bin/env python3
"""Show the conformance vectors catching a plausible-but-WRONG client.

Zero dependencies. A naive implementer typically reaches for `unicodedata.normalize("NFC", ...)`
and treats every kind of space (including NBSP) as a plain space. Both are wrong for
Technocore. This script applies that naive normalization to each vector's input and shows
where it diverges from the canonical `normalized_text` — every divergence is a payload the
naive client would sign, producing a signature the server (and check.py) would REJECT.

    python demo_naive.py            # uses ./vectors.json
"""
from __future__ import annotations

import json
import sys
import unicodedata

GREEN, RED, DIM, RST = "\033[32m", "\033[31m", "\033[2m", "\033[0m"

# Same invisible categories as the spec, BUT with two common bugs bolted on:
INVISIBLE = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})


def naive_normalize(text: str) -> str:
    # BUG 1: NFC-normalize (spec does NOT).
    text = unicodedata.normalize("NFC", text)
    # BUG 2: sweep Zs too, so NBSP becomes a plain space (spec preserves internal Zs).
    swept = "".join(
        " " if unicodedata.category(ch) in (INVISIBLE | {"Zs"}) else ch
        for ch in text
    ).strip()
    return swept


def main(argv) -> int:
    path = argv[1] if len(argv) > 1 else "vectors.json"
    doc = json.loads(open(path, encoding="utf-8").read())
    print(f"{DIM}Naive client = NFC-normalize + treat NBSP as a plain space{RST}\n")
    wrong = 0
    for v in doc["valid"]:
        got = naive_normalize(v["input_text"])
        canon = v["normalized_text"]
        if got == canon:
            print(f"  [{GREEN}ok  {RST}] {v['id']}")
        else:
            wrong += 1
            print(f"  [{RED}WRONG{RST}] {v['id']}")
            print(f"          canonical -> {canon!r}")
            print(f"          naive     -> {got!r}  {RED}(signature would be rejected){RST}")
    print()
    print(f"{RED if wrong else GREEN}{wrong}/{len(doc['valid'])} messages would be signed WRONG "
          f"by the naive client.{RST}")
    print(f"{DIM}This is exactly what publishing conformance vectors prevents.{RST}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
