# Data sources

Every file below was fetched once, hashed, and pinned into the model that ships
in `public/model/`. `research/fetch.py` re-downloads them and prints whether the
checksum still matches.

| File | Source | Fetched | SHA-256 |
| --- | --- | --- | --- |
| `PhiUSIIL_Phishing_URL_Dataset.csv` | https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset | 2026-12-19 | `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6` |
| `phishing_army_2026-12-19.txt` | https://phishing.army/download/phishing_army_blocklist_extended.txt | 2026-12-19 | `bfc722c2d69b16b0ec4639a46a4ac723bf9fca075e6ea13633b7f05c892aded9` |
| `openphish_2026-12-19.txt` | https://openphish.com/feed.txt | 2026-12-19 | `bcc1c8829e4e90e2b1fb6fc67e70a89621c1ff98f7b93ac78142efa2f20c665b` |
| `tranco_top1m_2026-12-18.csv` | https://tranco-list.eu/list/YZQXG | 2026-12-18 | `516b8b41fd1ffcc583b2862119d773f7eb2f235b69f4f94be113c967f29d8918` |

The PhiUSIIL CSV is 57 MB and the Tranco list is 22 MB, so neither is committed.
`research/fetch.py` puts them back where the build expects them.

Labels are the sources' own: PhiUSIIL ships labels, the blocklist means "this
domain was reported as phishing", Tranco means "this domain is popular". No row
was hand-labelled by this project, and none of the numbers in the app come from
manual review.
