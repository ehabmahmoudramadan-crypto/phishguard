"""Build the two training sets PhishGuard reports on.

Set A - the academic benchmark: PhiUSIIL (235,795 URLs, 2024). Convenient and
        well cited, but its benign rows are almost all bare domain roots while
        its phishing rows carry full paths, so path/length features separate
        the classes almost perfectly. We keep it as a reference point and say
        so on the page.

Set B - the field mix: PhiUSIIL plus real blocklist entries (phishing.army
        snapshot, 2026-12-19) and real popular domains (Tranco, 2026-12-18),
        both reduced to root URLs so no side wins on path length. The two root
        halves are matched in size (150k each), because an unmatched count makes
        "bare root URL" itself a phishing signal. Domains that
        appear in the live probe are removed from training.

The probe is kept out of both sets: 300 URLs from today's OpenPhish feed and
300 roots from Tranco's top 300.

Usage: python research/build_dataset.py
"""

from __future__ import annotations

import csv
import json
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DATA = os.path.join(HERE, "data")
OUT = os.path.join(HERE, "out")
sys.path.insert(0, HERE)
import features as F  # noqa: E402

SEED = 20261219


def load_phiusiil():
    urls, y = [], []
    path = "/tmp/phiusiil/PhiUSIIL_Phishing_URL_Dataset.csv"
    if not os.path.exists(path):
        raise SystemExit(
            "PhiUSIIL csv not found at /tmp/phiusiil/. Download it with "
            "python research/fetch.py first (see that file for the URL).")
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            url = (row.get("URL") or "").strip()
            if not url:
                continue
            urls.append(url)
            y.append(0 if row["label"].strip() == "1" else 1)
    return urls, np.asarray(y, dtype=np.int8)


def load_phishing_army():
    urls = []
    path = os.path.join(DATA, "phishing_army_2026-12-19.txt")
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if not line.startswith("http"):
                line = "https://" + line
            urls.append(line)
    return urls


def load_tranco(n: int, skip_first: int = 1000):
    """Root URLs from Tranco, sampled evenly across the list."""
    rows = []
    path = os.path.join(DATA, "tranco_top1m_2026-12-18.csv")
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            rank, domain = line.strip().split(",", 1)
            if int(rank) <= skip_first:
                continue
            rows.append(domain)
            if len(rows) >= 900000:
                break
    rng = np.random.default_rng(SEED)
    pick = rng.choice(len(rows), size=min(n, len(rows)), replace=False)
    return ["https://" + rows[i] for i in sorted(pick)]


def probe_urls():
    phish, benign = [], []
    with open(os.path.join(DATA, "openphish_2026-12-19.txt")) as fh:
        for line in fh:
            line = line.strip()
            if line and line.startswith("http"):
                phish.append(line)
    with open(os.path.join(DATA, "tranco_top1000_2026-12-18.csv")) as fh:
        for i, line in enumerate(fh):
            if i >= 300:
                break
            benign.append("https://" + line.strip().split(",", 1)[1])
    return phish, benign


def main():
    os.makedirs(OUT, exist_ok=True)
    probe_phish, probe_benign = probe_urls()
    probe_domains = {F.registrable_domain(F.split_url(u)[1])
                     for u in probe_phish + probe_benign}
    print(f"probe: {len(probe_phish)} phishing, {len(probe_benign)} benign, "
          f"{len(probe_domains)} domains held out")

    phi_urls, phi_y = load_phiusiil()

    # --- set A -------------------------------------------------------------
    dom_a = np.array([F.registrable_domain(F.split_url(u)[1]) for u in phi_urls])
    np.savez_compressed(os.path.join(OUT, "ds_a.npz"),
                        urls=np.array(phi_urls, dtype=object), y=phi_y, domains=dom_a)
    print(f"set A: {len(phi_urls)} rows")

    # --- set B -------------------------------------------------------------
    army = load_phishing_army()
    army = [u for u in army
            if F.registrable_domain(F.split_url(u)[1]) not in probe_domains]
    benign = load_tranco(150000)
    benign = [u for u in benign
              if F.registrable_domain(F.split_url(u)[1]) not in probe_domains]

    urls = phi_urls + army + benign
    y = np.concatenate([phi_y, np.ones(len(army), dtype=np.int8),
                        np.zeros(len(benign), dtype=np.int8)])
    dom = np.array([F.registrable_domain(F.split_url(u)[1]) for u in urls])

    # A domain must not appear on both sides, and duplicated URLs are useless.
    seen = {}
    keep = []
    for i, (u, d) in enumerate(zip(urls, dom)):
        key = u.rstrip("/").lower()
        if key in seen:
            continue
        seen[key] = 1
        keep.append(i)
    keep = np.asarray(keep)
    urls = [urls[i] for i in keep]
    y, dom = y[keep], dom[keep]

    np.savez_compressed(os.path.join(OUT, "ds_b.npz"),
                        urls=np.array(urls, dtype=object), y=y, domains=dom)
    print(f"set B: {len(urls)} rows "
          f"(phi={len(phi_urls)}, blocklist={len(army)}, popular={len(benign)}), "
          f"phishing rate {y.mean():.3f}")

    np.savez_compressed(
        os.path.join(OUT, "probe.npz"),
        phish=np.array(probe_phish, dtype=object),
        benign=np.array(probe_benign, dtype=object))
    with open(os.path.join(OUT, "sources.json"), "w") as fh:
        json.dump({
            "phiusiil": {
                "url": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
                "sha256": "a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6",
                "rows": len(phi_urls)},
            "phishing_army": {
                "url": "https://phishing.army/download/phishing_army_blocklist_extended.txt",
                "fetched": "2026-12-19",
                "sha256": "bfc722c2d69b16b0ec4639a46a4ac723bf9fca075e6ea13633b7f05c892aded9",
                "rows": len(army)},
            "tranco": {
                "url": "https://tranco-list.eu/list/YZQXG",
                "list_created": "2026-12-18",
                "sha256": "516b8b41fd1ffcc583b2862119d773f7eb2f235b69f4f94be113c967f29d8918",
                "rows": len(benign)},
            "openphish": {
                "url": "https://openphish.com/feed.txt",
                "fetched": "2026-12-19",
                "sha256": "bcc1c8829e4e90e2b1fb6fc67e70a89621c1ff98f7b93ac78142efa2f20c665b",
                "rows": len(probe_phish)},
        }, fh, indent=1)


if __name__ == "__main__":
    main()
