"""Build the two reputation snapshots the browser checks against.

Both are Bloom filters over registrable domains, shipped as base64 bitsets:

  * blocklist - 144,801 domains from the phishing.army snapshot (2026-12-19).
                Bloom has no false negatives, so "not in the filter" really
                means "not on the list"; a hit is trustworthy enough to raise.
  * popular   - the top 50,000 domains of the Tranco list (2026-12-18), used
                only as a weak "this is a well-known domain" signal.

Parameters are chosen for a 1% false-positive rate and recorded in the output
so the UI can state the error rate instead of pretending the lookup is exact.

Usage: python research/build_reputation.py
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DATA = os.path.join(HERE, "data")
PUBLIC = os.path.join(ROOT, "public", "model")
sys.path.insert(0, HERE)
import features as F  # noqa: E402

TARGET_FPR = 0.01


def params(n: int) -> tuple[int, int]:
    m = int(math.ceil(-n * math.log(TARGET_FPR) / (math.log(2) ** 2)))
    k = max(1, int(round((m / n) * math.log(2))))
    return m, k


def hashes(value: str, m: int, k: int):
    # Double hashing from one SHA-256 digest: enough for a static filter.
    digest = hashlib.sha256(value.encode("utf-8")).digest()
    h1 = int.from_bytes(digest[:8], "big")
    h2 = int.from_bytes(digest[8:16], "big") | 1
    return [(h1 + i * h2) % m for i in range(k)]


def build(values: set[str]):
    m, k = params(len(values))
    bits = bytearray((m + 7) // 8)
    for value in values:
        for idx in hashes(value, m, k):
            bits[idx >> 3] |= 1 << (idx & 7)
    return {
        "m": m,
        "k": k,
        "n": len(values),
        "fpr": TARGET_FPR,
        "bits": base64.b64encode(bytes(bits)).decode("ascii"),
    }


def load_blocklist() -> set[str]:
    domains = set()
    with open(os.path.join(DATA, "phishing_army_2026-12-19.txt"),
              encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("http"):
                host = F.split_url(line)[1]
            else:
                host = line.split("/")[0]
            reg = F.registrable_domain(host)
            if reg and "." in reg:
                domains.add(reg)
    return domains


def load_popular(limit: int = 50000) -> set[str]:
    domains = set()
    with open(os.path.join(DATA, "tranco_top1m_2026-12-18.csv"),
              encoding="utf-8", errors="replace") as fh:
        for line in fh:
            rank, domain = line.strip().split(",", 1)
            if int(rank) > limit:
                break
            domains.add(F.registrable_domain(domain))
    return domains


def main():
    os.makedirs(PUBLIC, exist_ok=True)
    block = load_blocklist()
    popular = load_popular()
    out = {
        "built_at": "2026-12-19",
        "hash": "sha256 double-hashing, k probes per value",
        "blocklist": {**build(block), "source": "phishing.army extended blocklist",
                      "source_url": "https://phishing.army/download/phishing_army_blocklist_extended.txt"},
        "popular": {**build(popular), "source": "Tranco list YZQXG, top 50k",
                    "source_url": "https://tranco-list.eu/list/YZQXG"},
    }
    path = os.path.join(PUBLIC, "reputation.json")
    with open(path, "w") as fh:
        json.dump(out, fh)
    print(f"blocklist {len(block)} domains, popular {len(popular)} domains, "
          f"{os.path.getsize(path)//1024} KB")


if __name__ == "__main__":
    main()
