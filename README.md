# PhishGuard AI

A phishing triage console that runs entirely in the browser. Paste a URL or a
raw email; the page extracts 29 URL features, scores them with a logistic
regression trained on 527,666 URLs, then adds blocklist and lookalike checks.
Every number on screen is computed in the tab from files served next to it.
There is no backend, no API key and no telemetry.

**Live:** https://ehabmahmoudramadan-crypto.github.io/phishguard/

The published site is the built output in `docs/`, served by GitHub Pages from
the main branch. `npm run build` regenerates it; the commit history of the
source is the history of the project.

## What actually runs

| Part | Status |
| --- | --- |
| URL feature extraction (29 features) | Real, in the browser. Checked against the Python implementation by a parity test over 120 real URLs. |
| URL model (logistic regression) | Real trained weights, exported to `model.json`, evaluated in the browser. |
| Model comparison (RF / XGBoost / MLP / logreg) | Real. Trained and scored by `research/train.py` on a registrable-domain-disjoint split. Numbers are committed in `model.json`. |
| SHAP feature importance | Real TreeSHAP, from XGBoost's own `pred_contribs`, over 5,000 held-out rows. |
| Blocklist and popular-domain lookup | Real Bloom filters (1% false-positive rate) built from the dated snapshots in `research/data/`. |
| Email analysis | Real header, authentication-result, link-target and content rules. No language model. |
| Live threat intelligence | **Not** included. Snapshots are frozen on 19 Dec 2026. |
| A server, database or queue | **Not** included. The site is static; the FastAPI deployment a team would need is described below and not shipped. |

The project is a demonstration of the model, the evaluation and the interface.
It does not claim production coverage, and the interface says so where a reader
might otherwise assume it.

## Results

Field mix (PhiUSIIL + blocklist + popular domains, 527,666 URLs), scored on
registrable domains that never appeared in training:

| Model | F1 | Precision | Recall | FPR @ 0.50 | ROC AUC | Per URL |
| --- | --- | --- | --- | --- | --- | --- |
| Logistic regression (shipped) | 0.893 | 0.930 | 0.860 | 6.18% | 0.964 | 0.10 ms |
| XGBoost | 0.911 | 0.949 | 0.877 | 4.50% | 0.974 | 0.13 ms |
| Random forest | 0.911 | 0.942 | 0.883 | 5.19% | 0.973 | 1.88 ms |
| Neural net (32-16) | 0.910 | 0.939 | 0.883 | 5.41% | 0.972 | 0.10 ms |

The shipped threshold is 0.530, the lowest score that keeps the validation
false-positive rate at or under 2%: 72.6% recall, 2.00% false positives on
80,693 held-out rows. False alarms cost analyst time; nothing in this tool
blocks automatically.

On a probe nothing was trained on (300 live OpenPhish URLs and 300 Tranco
top-300 domains, captured 19 Dec 2026): 300/300 phishing flagged, 3/300 popular
domains flagged.

The academic benchmark (PhiUSIIL alone) scores 0.99+ for every model, and the
page explains why that number is a ceiling rather than a capability: its benign
half is almost all bare domain roots while its phishing half carries paths, so
length and path features separate the classes on their own. That artefact is
also why the shipped model trains on the field mix instead.

## Why logistic regression ships

It is 0.018 F1 behind XGBoost on the same split, costs 0.10 ms per URL, and its
per-feature contributions are exact rather than approximated. The interactive
screen shows those contributions as bars, so an analyst can disagree with the
model feature by feature. XGBoost's TreeSHAP importance is on the research page
for the same features.

## Repository layout

```
research/
  fetch.py            download the raw data and verify checksums
  features.py         the 29 features, Python reference implementation
  build_dataset.py    assemble set A (academic) and set B (field mix)
  train.py            train, evaluate, export weights, SHAP, operating curve
  build_reputation.py Bloom filters for the blocklist and popular-domain checks
  publish_assets.py   bundle the JSON the page fetches
src/
  lib/features.ts     the same 29 features in TypeScript
  lib/model.ts        scoring, bands, noisy-or combination
  lib/reputation.ts   Bloom lookups over Web Crypto
  lib/email.ts        header, auth and content signals
  views/              analyze, queue, research, model card, sources
public/model/         model.json, reputation.json, research.json, queue.json
tests/                feature parity + scoring tests
```

## Reproduce

```bash
python research/fetch.py            # data + checksums
python research/build_dataset.py    # sets A and B
DS=b python research/train.py features
DS=b ONLY=logreg,xgb python research/train.py models
DS=b ONLY=rf,mlp     python research/train.py models
DS=b EXPORT=1 ONLY=  python research/train.py models   # export + parity fixture
DS=b python research/train.py probe
python research/build_reputation.py
python research/publish_assets.py
npm install && npm test && npm run build   # writes docs/
```

`python research/train.py` stages the work because the research box has one
vCPU. Training rows per model are capped at 90,000 (a balanced sample of the
training split) for the same reason; the test split is never sampled.

## Data

- PhiUSIIL Phishing URL Dataset, UCI ML Repository, dataset 967.
- phishing.army community blocklist, snapshot 2026-12-19.
- Tranco popularity list, list YZQXG, 2026-12-18.
- OpenPhish public feed, snapshot 2026-12-19 (probe only, never trained on).

Checksums for each file are in `research/data/SOURCES.md`, and the Sources page
in the app prints them next to the URL each number came from.

## What a real deployment would add

The static site is the demo. A team deployment would keep the same model and
add: a FastAPI service with the same feature extractor for batch scoring, DNS
and certificate-age enrichment, a refreshed blocklist feed, a queue with
analyst feedback written back to the training set, and per-tenant audit logs.
None of that is running here, and the README will not pretend otherwise.

## Licence

MIT.
