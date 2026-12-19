"""Train and compare the PhishGuard URL classifiers.

Datasets are built by research/build_dataset.py (set A: PhiUSIIL academic
benchmark, set B: field mix). Only the URL string is used; the dataset's
pre-computed columns are ignored so the shipped model and the reported numbers
describe the same input a browser tab has.

Splits reported for each set:

  * `random` - the usual shuffle. A domain's URLs can land on both sides, so
               the score is optimistic.
  * `domain` - every URL of a registrable domain goes to one side only. This
               is the number the model card quotes.

Stages (the research box has one vCPU, so they run separately):

    DS=b python research/train.py features
    DS=b ONLY=logreg,xgb python research/train.py models
    DS=b ONLY=rf,mlp     python research/train.py models
    DS=b EXPORT=1 ONLY=   python research/train.py models
    DS=b python research/train.py probe
"""

from __future__ import annotations

import json
import os
import sys
import time

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(HERE, "out")
PUBLIC = os.path.join(ROOT, "public", "model")

sys.path.insert(0, HERE)
import features as F  # noqa: E402

SEED = 20261219
DS = os.environ.get("DS", "b")


def ds_path(*parts):
    return os.path.join(OUT, *parts)


def load_brand_map() -> dict[str, str]:
    """Brand label -> its real registrable domain, from the Tranco top 500."""
    mapping: dict[str, str] = {}
    with open(os.path.join(HERE, "data", "tranco_top1000_2026-12-18.csv")) as fh:
        for i, line in enumerate(fh):
            if i >= 500:
                break
            _, domain = line.strip().split(",", 1)
            reg = F.registrable_domain(domain)
            label = reg.split(".")[0]
            if len(label) >= 4 and label not in {"www", "mail", "login", "shop"}:
                mapping.setdefault(label, reg)
    return mapping


def load_brands() -> list[str]:
    """Brand tokens taken from the Tranco top 500, not typed by hand."""
    brands = set()
    with open(os.path.join(HERE, "data", "tranco_top1000_2026-12-18.csv")) as fh:
        for i, line in enumerate(fh):
            if i >= 500:
                break
            _, domain = line.strip().split(",", 1)
            reg = F.registrable_domain(domain)
            label = reg.split(".")[0]
            if len(label) >= 4 and label not in {"www", "mail", "login", "shop"}:
                brands.add(label)
    return sorted(brands)


def split_domains(domains):
    rng = np.random.default_rng(SEED)
    uniq = np.array(sorted(set(domains.tolist())))
    rng.shuffle(uniq)
    n = len(uniq)
    train_d = set(uniq[: int(n * 0.70)].tolist())
    val_d = set(uniq[int(n * 0.70): int(n * 0.85)].tolist())
    idx = np.arange(len(domains))
    tr = np.array([i for i in idx if domains[i] in train_d])
    va = np.array([i for i in idx if domains[i] in val_d])
    te = np.array([i for i in idx if domains[i] not in train_d and domains[i] not in val_d])
    return tr, va, te


def split_random(y):
    rng = np.random.default_rng(SEED)
    idx = np.arange(len(y))
    rng.shuffle(idx)
    n = len(idx)
    return idx[: int(n * 0.70)], idx[int(n * 0.70): int(n * 0.85)], idx[int(n * 0.85):]


def build_tld_table(domains, y, is_train):
    counts: dict[str, list[int]] = {}
    for d, label, tr in zip(domains, y, is_train):
        if not tr:
            continue
        tld = d.split(".")[-1]
        slot = counts.setdefault(tld, [0, 0])
        slot[0] += 1
        slot[1] += int(label)
    global_rate = float(y[is_train].mean())
    table = {}
    for tld, (n, pos) in counts.items():
        if n < 30:
            continue
        rate = (pos + 20 * global_rate) / (n + 20)  # Beta(20) smoothing
        table[tld] = round(min(max(rate, 0.02), 0.98), 4)
    return global_rate, table


def cmd_features():
    t0 = time.time()
    blob = np.load(ds_path(f"ds_{DS}.npz"), allow_pickle=True)
    urls, y, domains = blob["urls"], blob["y"], blob["domains"]
    brands = set(load_brands())
    tr, _, _ = split_domains(domains)
    is_train = np.zeros(len(y), dtype=bool)
    is_train[tr] = True
    global_rate, tld_table = build_tld_table(domains, y, is_train)
    print(f"set {DS}: rows={len(urls)} phishing={y.mean():.3f} "
          f"tlds={len(tld_table)} global_rate={global_rate:.3f}")

    keys = F.FEATURE_KEYS
    X = np.zeros((len(urls), len(keys)), dtype=np.float32)
    for i, url in enumerate(urls):
        vec = F.extract(str(url), tld_table=tld_table, brands=brands)
        X[i] = [vec[k] for k in keys]

    np.savez_compressed(ds_path(f"features_{DS}.npz"), X=X, y=y, domains=domains, urls=urls)
    with open(ds_path(f"tld_{DS}.json"), "w") as fh:
        json.dump({"global_rate": global_rate, "table": tld_table}, fh, indent=1)
    print(f"cached {X.shape} in {time.time()-t0:.0f}s")


def metrics(y_true, y_pred, y_score):
    from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                                 precision_score, recall_score, roc_auc_score)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_score)), 4),
        "false_positive_rate": round(float(fp / max(fp + tn, 1)), 4),
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
    }


def build(kind):
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.neural_network import MLPClassifier
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    from xgboost import XGBClassifier

    if kind == "logreg":
        return make_pipeline(StandardScaler(), LogisticRegression(C=0.5, max_iter=2000))
    if kind == "rf":
        return RandomForestClassifier(n_estimators=120, min_samples_leaf=2,
                                      max_features="sqrt", n_jobs=1, random_state=SEED)
    if kind == "xgb":
        return XGBClassifier(n_estimators=350, max_depth=5, learning_rate=0.08,
                             subsample=0.9, colsample_bytree=0.9, tree_method="hist",
                             eval_metric="logloss", random_state=SEED, n_jobs=1)
    if kind == "mlp":
        return make_pipeline(StandardScaler(), MLPClassifier(
            hidden_layer_sizes=(32, 16), max_iter=40, early_stopping=True,
            n_iter_no_change=5, random_state=SEED))
    raise ValueError(kind)


def cmd_models():
    t0 = time.time()
    blob = np.load(ds_path(f"features_{DS}.npz"), allow_pickle=True)
    X, y, domains = blob["X"], blob["y"], blob["domains"]
    keys = F.FEATURE_KEYS

    tr, va, te = split_domains(domains)
    rtr, _, rte = split_random(y)
    print(f"set {DS} domain split: train={len(tr)} test={len(te)} "
          f"test phishing rate {y[te].mean():.3f}")

    rng = np.random.default_rng(SEED)
    pos, neg = tr[y[tr] == 1], tr[y[tr] == 0]
    per_class = 45000
    tr_fit = np.concatenate([
        rng.choice(pos, size=min(per_class, len(pos)), replace=False),
        rng.choice(neg, size=min(per_class, len(neg)), replace=False)])
    print(f"fit rows: {len(tr_fit)} (balanced sample of the train split)")

    only = [k for k in os.environ.get("ONLY", "logreg,xgb,rf,mlp").split(",") if k]
    results = {}
    for kind in only:
        path = ds_path(f"metrics_{DS}_{kind}.json")
        if os.path.exists(path) and os.environ.get("EXPORT") != "1":
            results[kind] = json.load(open(path))
            print(f"{kind:7s} cached f1={results[kind]['domain_split']['f1']}")
            continue
        model = build(kind)
        t = time.time()
        model.fit(X[tr_fit], y[tr_fit])
        fit_s = time.time() - t
        score_te = model.predict_proba(X[te])[:, 1]
        score_ra = model.predict_proba(X[rte])[:, 1]
        sample = X[te[:200]]
        t = time.time()
        for row in sample:
            model.predict_proba(row.reshape(1, -1))
        per_url_ms = (time.time() - t) / len(sample) * 1000
        results[kind] = {
            "domain_split": metrics(y[te], (score_te >= 0.5).astype(int), score_te),
            "random_split": metrics(y[rte], (score_ra >= 0.5).astype(int), score_ra),
            "fit_seconds": round(fit_s, 1),
            "single_url_ms": round(per_url_ms, 3),
            "fit_rows": int(len(tr_fit)),
        }
        json.dump(results[kind], open(path, "w"), indent=1)
        if kind == "logreg":
            import joblib
            joblib.dump(model, ds_path("logreg.joblib"))
        m = results[kind]["domain_split"]
        print(f"{kind:7s} f1={m['f1']:.3f} auc={m['roc_auc']:.3f} "
              f"recall={m['recall']:.3f} fpr={m['false_positive_rate']:.4f} "
              f"fit={fit_s:.0f}s infer={per_url_ms:.2f}ms")

    if os.environ.get("EXPORT") != "1":
        print(f"stage done {sorted(results)} in {time.time()-t0:.0f}s")
        return

    # --- SHAP, straight from XGBoost's own TreeSHAP -----------------------
    import xgboost as xgb
    xgb_model = build("xgb")
    xgb_model.fit(X[tr_fit], y[tr_fit])
    probe = X[te[:5000]]
    contribs = xgb_model.get_booster().predict(
        xgb.DMatrix(probe, feature_names=keys), pred_contribs=True)
    mean_abs = np.abs(contribs[:, :-1]).mean(axis=0)
    shap_rank = sorted(
        [{"feature": k, "mean_abs_shap": round(float(v), 4)}
         for k, v in zip(keys, mean_abs)], key=lambda r: -r["mean_abs_shap"])
    json.dump(shap_rank, open(ds_path(f"shap_{DS}.json"), "w"), indent=1)

    # --- shipped model: logistic regression ------------------------------
    import joblib
    logreg = joblib.load(ds_path("logreg.joblib"))
    scaler = logreg.named_steps["standardscaler"]
    clf = logreg.named_steps["logisticregression"]
    tld_blob = json.load(open(ds_path(f"tld_{DS}.json")))
    brands = load_brands()

    # Threshold chosen on the validation split (domains in neither train nor test).
    val_scores = logreg.predict_proba(X[va])[:, 1]
    # A false alarm costs an analyst a review, so the threshold is set to the
    # lowest score that keeps the validation false-positive rate at or under 2%.
    grid = np.linspace(0.05, 0.95, 181)
    chosen = None
    for t in grid:
        m = metrics(y[va], (val_scores >= t).astype(int), val_scores)
        if m["false_positive_rate"] <= 0.02:
            chosen = (float(t), m)
            break
    if chosen is None:
        chosen = (0.5, metrics(y[va], (val_scores >= 0.5).astype(int), val_scores))
    threshold, val_at = round(chosen[0], 4), chosen[1]

    # Operating curve: how the decision trades false alarms for recall, on the
    # validation split and on today's live probe.
    probe_blob = np.load(ds_path("probe.npz"), allow_pickle=True)
    tld_table = tld_blob["table"]
    brand_set = set(brands)
    card_weights = np.array([float(v) for v in clf.coef_[0]])
    card_mean = np.array([float(v) for v in scaler.mean_])
    card_scale = np.array([float(v) for v in scaler.scale_])
    card_bias = float(clf.intercept_[0])

    def score_urls(urls):
        out = []
        for u in urls:
            vec = F.extract(str(u), tld_table=tld_table, brands=brand_set)
            x = np.array([vec[k] for k in keys])
            z = (x - card_mean) / card_scale
            out.append(float(1 / (1 + np.exp(-(z @ card_weights + card_bias)))))
        return np.array(out)

    probe_phish_scores = score_urls(probe_blob["phish"])
    probe_benign_scores = score_urls(probe_blob["benign"])
    operating_curve = []
    for t in [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, threshold, 0.9, 0.95]:
        m = metrics(y[va], (val_scores >= t).astype(int), val_scores)
        operating_curve.append({
            "threshold": t,
            "val_fpr": m["false_positive_rate"],
            "val_recall": m["recall"],
            "val_f1": m["f1"],
            "probe_phish_rate": round(float((probe_phish_scores >= t).mean()), 4),
            "probe_benign_rate": round(float((probe_benign_scores >= t).mean()), 4),
        })

    metrics_all = {k: json.load(open(ds_path(f"metrics_{DS}_{k}.json")))
                   for k in ["logreg", "rf", "xgb", "mlp"]
                   if os.path.exists(ds_path(f"metrics_{DS}_{k}.json"))}
    pretty = {"logreg": "logistic regression", "xgb": "XGBoost",
              "rf": "random forest", "mlp": "the neural net"}
    best = max(metrics_all, key=lambda k: metrics_all[k]["domain_split"]["f1"])
    gap = abs(metrics_all["logreg"]["domain_split"]["f1"]
              - metrics_all[best]["domain_split"]["f1"])

    sources = json.load(open(ds_path("sources.json")))
    model_card = {
        "schema": 1,
        "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "task": "phishing URL classification",
        "shipped_model": "logreg",
        "why_shipped": (
            f"Logistic regression is {gap:.3f} F1 behind {pretty[best]} on the "
            f"domain-disjoint test set, scores one URL in "
            f"{metrics_all['logreg']['single_url_ms']:.2f} ms, and its per-feature "
            "contributions are exact instead of approximated."),
        "features": [{"key": k, "label": F.FEATURE_LABELS[k][0],
                      "unit": F.FEATURE_LABELS[k][1]} for k in keys],
        "scaler": {"mean": [round(float(v), 6) for v in scaler.mean_],
                   "scale": [round(float(v), 6) for v in scaler.scale_]},
        "weights": [round(float(v), 6) for v in clf.coef_[0]],
        "bias": round(float(clf.intercept_[0]), 6),
        "threshold": threshold,
        "threshold_selection": {
            "method": ("lowest threshold whose validation false-positive rate is "
                       "<= 2% (validation = held-out domains)"),
            "validation_f1": val_at["f1"],
            "validation_fpr": val_at["false_positive_rate"],
            "validation_recall": val_at["recall"],
            "validation_rows": int(len(va)),
        },
        "operating_curve": operating_curve,
        "bands": {
            "guarded": round(threshold * 0.5, 4),
            "elevated": threshold,
            "high": round(threshold + (1 - threshold) * 0.5, 4),
        },
        "tld_prior": tld_blob,
        "brands": brands,
        "brand_domains": load_brand_map(),
        "shorteners": sorted(F.SHORTENERS),
        "suspicious_words": F.SUSPICIOUS_WORDS,
        "executable_exts": sorted(F.EXECUTABLE_EXTS),
        "metrics": metrics_all,
        "shap_rank": shap_rank,
        "dataset": {"set": DS, "sources": sources,
                    "fit_rows": metrics_all["logreg"]["fit_rows"]},
        "test_set": {
            "n": int(len(te)),
            "phishing_rate": round(float(y[te].mean()), 4),
            "domains": int(len(set(domains[te].tolist()))),
            "split": "registrable-domain disjoint (70/15/15)",
        },
    }
    os.makedirs(PUBLIC, exist_ok=True)
    json.dump(model_card, open(os.path.join(PUBLIC, "model.json"), "w"), indent=1)

    rng = np.random.default_rng(7)
    pick = rng.choice(len(y), size=120, replace=False)
    fixture = []
    for i in pick:
        url = str(blob["urls"][i])
        vec = F.extract(url, tld_table=tld_blob["table"], brands=set(brands))
        fixture.append({"url": url, "features": [round(vec[k], 6) for k in keys]})
    os.makedirs(os.path.join(ROOT, "tests"), exist_ok=True)
    json.dump({"keys": keys, "cases": fixture,
               "brands": brands, "tld_table": tld_blob["table"]},
              open(os.path.join(ROOT, "tests", "feature_parity.json"), "w"), indent=0)

    print(f"wrote model.json ({os.path.getsize(os.path.join(PUBLIC, 'model.json'))//1024} KB)")
    print("top shap:", [(r["feature"], r["mean_abs_shap"]) for r in shap_rank[:8]])
    print(f"total {time.time()-t0:.0f}s")


def cmd_probe():
    """Score today's live URLs with the shipped model, in Python, offline."""
    card = json.load(open(os.path.join(PUBLIC, "model.json")))
    keys = [f["key"] for f in card["features"]]
    tld_table = card["tld_prior"]["table"]
    brands = set(card["brands"])
    w = np.array(card["weights"])
    mean = np.array(card["scaler"]["mean"])
    scale = np.array(card["scaler"]["scale"])
    bias = card["bias"]

    blob = np.load(ds_path("probe.npz"), allow_pickle=True)
    out = {}
    for name, urls in (("phishing", blob["phish"]), ("benign", blob["benign"])):
        scores = []
        for u in urls:
            vec = F.extract(str(u), tld_table=tld_table, brands=brands)
            x = np.array([vec[k] for k in keys])
            z = (x - mean) / scale
            scores.append(float(1 / (1 + np.exp(-(z @ w + bias)))))
        scores = np.array(scores)
        flagged = scores >= card["threshold"]
        out[name] = {
            "n": int(len(scores)),
            "flagged": int(flagged.sum()),
            "rate": round(float(flagged.mean()), 4),
            "median_score": round(float(np.median(scores)), 4),
        }
    json.dump(out, open(ds_path("probe.json"), "w"), indent=1)
    os.makedirs(PUBLIC, exist_ok=True)
    out["threshold"] = card["threshold"]
    out["built_at"] = card["built_at"]
    json.dump(out, open(os.path.join(PUBLIC, "probe.json"), "w"), indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "models"
    {"features": cmd_features, "models": cmd_models, "probe": cmd_probe}[cmd]()
