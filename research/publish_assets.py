"""Assemble the small JSON files the page fetches.

  public/model/research.json - metrics for both datasets, the live probe and
                              the source ledger (hashes + URLs).
  public/model/queue.json    - the sample case queue: real URLs captured on
                              2026-12-19 plus three constructed lookalikes that
                              are labelled as constructed.

Usage: python research/publish_assets.py
"""

from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(HERE, "out")
PUBLIC = os.path.join(ROOT, "public", "model")



def case_id(url: str) -> str:
    """Same FNV-1a id the page computes, so a URL files under one case number."""
    h = 0x811C9DC5
    for ch in url:
        h ^= ord(ch)
        h = (h * 0x01000193) & 0xFFFFFFFF
    return "PG-" + format(h, "08X")[:6]

CONSTRUCTED = [
    {"url": "https://microsoft-login-verify.com/account/security",
     "source": "constructed example", "label": "phishing"},
    {"url": "https://netflix-billing-update.info/payment/confirm",
     "source": "constructed example", "label": "phishing"},
    {"url": "https://bit.ly/3xQ-security-alert",
     "source": "constructed example", "label": "unknown"},
]


def load(name):
    with open(os.path.join(OUT, name)) as fh:
        return json.load(fh)


def main():
    os.makedirs(PUBLIC, exist_ok=True)

    research = {
        "set_a": {
            "label": "Academic benchmark",
            "name": "PhiUSIIL (2024)",
            "rows": 235795,
            "metrics": {k: load(f"metrics_a_{k}.json")
                        for k in ["logreg", "rf", "xgb", "mlp"]},
            "note": ("The benign half of this set is almost entirely bare domain roots "
                     "while the phishing half carries paths, so length and path features "
                     "separate the classes on their own. Scores here are a ceiling, not "
                     "a capability."),
        },
        "set_b": {
            "label": "Field mix",
            "name": "PhiUSIIL + blocklist + popular domains",
            "rows": 527666,
            "metrics": {k: load(f"metrics_b_{k}.json")
                        for k in ["logreg", "rf", "xgb", "mlp"]},
            "note": ("Real blocklist entries and real popular domains, both reduced to "
                     "root URLs and matched in size, so no class wins on URL shape. "
                     "This is the set the shipped model is trained on."),
        },
        "probe": load("probe.json"),
        "shap": load("shap_b.json"),
        "sources": load("sources.json"),
    }
    json.dump(research, open(os.path.join(PUBLIC, "research.json"), "w"), indent=1)

    import numpy as np
    blob = np.load(os.path.join(OUT, "probe.npz"), allow_pickle=True)
    phish = [str(u) for u in blob["phish"]]
    benign = [str(u) for u in blob["benign"]]

    # Six of each, spread across the list rather than the first six.
    def spread(items, count):
        step = max(1, len(items) // count)
        return items[::step][:count]

    cases = []
    for url in spread(phish, 6):
        cases.append({"id": case_id(url), "url": url,
                      "source": "OpenPhish feed, 19 Dec", "label": "phishing"})
    for url in spread(benign, 6):
        cases.append({"id": case_id(url), "url": url,
                      "source": "Tranco top 300, 18 Dec", "label": "popular"})
    for item in CONSTRUCTED:
        cases.append({"id": case_id(item["url"]), **item})

    queue = {
        "built_at": "2026-12-19",
        "note": ("Real URLs captured on 19 Dec 2026, labelled by their source. The three "
                 "constructed rows exist to show the hard-signal layer and are labelled "
                 "as constructed; they were never in training or evaluation."),
        "cases": cases,
    }
    json.dump(queue, open(os.path.join(PUBLIC, "queue.json"), "w"), indent=1)
    print(f"research.json {os.path.getsize(os.path.join(PUBLIC, 'research.json'))//1024} KB, "
          f"queue.json {len(cases)} cases")


if __name__ == "__main__":
    main()
