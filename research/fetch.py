"""Download the raw data PhishGuard is built from.

The URLs and the expected checksums are in research/data/SOURCES.md. This
script re-fetches everything into the places build_dataset.py expects and
verifies each file against the checksum recorded when the model was built, so a
silent change at the source shows up as a mismatch instead of a new model.

Usage: python research/fetch.py
"""

from __future__ import annotations

import hashlib
import os
import sys
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
PHIUSIIL_ZIP = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"
PHIUSIIL_CSV = "/tmp/phiusiil/PhiUSIIL_Phishing_URL_Dataset.csv"

EXPECTED = {
    "openphish_2026-12-19.txt": "bcc1c8829e4e90e2b1fb6fc67e70a89621c1ff98f7b93ac78142efa2f20c665b",
    "phishing_army_2026-12-19.txt": "bfc722c2d69b16b0ec4639a46a4ac723bf9fca075e6ea13633b7f05c892aded9",
    "tranco_top1m_2026-12-18.csv": "516b8b41fd1ffcc583b2862119d773f7eb2f235b69f4f94be113c967f29d8918",
}

URLS = {
    "openphish_2026-12-19.txt": "https://openphish.com/feed.txt",
    "phishing_army_2026-12-19.txt": "https://phishing.army/download/phishing_army_blocklist_extended.txt",
    "tranco_top1m_2026-12-18.csv": "https://tranco-list.eu/download/YZQXG/1000000",
}


def sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fetch(url: str, path: str):
    if os.path.exists(path):
        print(f"have {os.path.basename(path)}")
        return
    print(f"fetching {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "phishguard-research/1.0"})
    with urllib.request.urlopen(request, timeout=120) as response, open(path, "wb") as fh:
        fh.write(response.read())


def main():
    os.makedirs(DATA, exist_ok=True)
    for name, url in URLS.items():
        path = os.path.join(DATA, name)
        fetch(url, path)
        actual = sha256(path)
        expected = EXPECTED[name]
        status = "matches" if actual == expected else f"differs (now {actual[:12]}…)"
        print(f"  {name}: {status}")
        if actual != expected:
            print("  The source moved. Rebuild the model if you intend to use the new snapshot.",
                  file=sys.stderr)

    if not os.path.exists(PHIUSIIL_CSV):
        os.makedirs(os.path.dirname(PHIUSIIL_CSV), exist_ok=True)
        print(f"fetching {PHIUSIIL_ZIP}")
        request = urllib.request.Request(PHIUSIIL_ZIP, headers={"User-Agent": "phishguard-research/1.0"})
        with urllib.request.urlopen(request, timeout=300) as response:
            payload = response.read()
        tmp_zip = "/tmp/phiusiil.zip"
        with open(tmp_zip, "wb") as fh:
            fh.write(payload)
        with zipfile.ZipFile(tmp_zip) as archive:
            archive.extractall(os.path.dirname(PHIUSIIL_CSV))
        print(f"  extracted to {PHIUSIIL_CSV}")
    print("done")


if __name__ == "__main__":
    main()
