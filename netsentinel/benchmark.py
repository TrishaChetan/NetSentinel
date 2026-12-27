"""Evaluate NetSentinel on real data.

    python -m netsentinel.datasets                 # once: download the data
    python -m netsentinel.benchmark                # both experiments, writes reports/real_*.{json,md,png}
    python -m netsentinel.benchmark --cicids FILE_OR_FOLDER --skip-captures

Experiment A, CIC-IDS2017 flows: can the two ML layers separate real attack
flows? Five-fold cross-validation, split by identical-feature group.

Experiment B, nDPI packet captures: does the whole pipeline (packets -> flows ->
ML + anomaly + rules -> alerts) behave on real traffic? Compares a detector
trained on simulated traffic only with one that also learned from real benign
captures. Every benign capture is scored by a model that never saw its family.
"""
from __future__ import annotations

import argparse
import json
import logging
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import GroupKFold, StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from . import datasets
from .capture import read_pcap
from .detector import Detector, analyse_packets, to_frame
from .flows import assemble
from .train import REPORTS, _cm_plot, simulated

FOLDS = 5
FLOWS_PER_CAPTURE = 200      # so one huge capture can't define what "normal" looks like


def _pct(x: float) -> str:
    return f"{x:.1%}"


# ------------------------------------------------------------ A: CIC-IDS2017
def cicids_experiment(path) -> dict:
    X, y, groups = datasets.load_cicids(path)
    benign = y == "BENIGN"
    classes = ["BENIGN"] + sorted(set(y) - {"BENIGN"})
    print(f"[cicids] {len(X)} flows, {len(set(groups))} distinct feature vectors")
    pred, lr_pred = y.copy(), y.copy()
    anom = np.zeros(len(y), bool)
    unseen_iso, unseen_clf = np.zeros(len(y), bool), np.zeros(len(y), bool)
    fold_f1, fold_lr = [], []
    folds = StratifiedGroupKFold(FOLDS, shuffle=True, random_state=1).split(X, y, groups)
    for k, (tr, te) in enumerate(folds, 1):
        det = Detector().fit(X.iloc[tr], y[tr])
        pred[te], _, anom[te] = det.predict(X.iloc[te])
        lr = make_pipeline(FunctionTransformer(lambda a: np.log1p(a.clip(lower=0))), StandardScaler(),
                           LogisticRegression(max_iter=1000, class_weight="balanced")).fit(X.iloc[tr], y[tr])
        lr_pred[te] = lr.predict(X.iloc[te])
        fold_f1.append(f1_score(y[te], pred[te], average="macro", zero_division=0))
        fold_lr.append(f1_score(y[te], lr_pred[te], average="macro", zero_division=0))
        for cls in classes[1:]:          # leave-one-attack-out inside the fold
            keep, mask = tr[y[tr] != cls], te[y[te] == cls]
            if not len(mask):
                continue
            p2, _, a2 = Detector().fit(X.iloc[keep], y[keep]).predict(X.iloc[mask])
            unseen_iso[mask], unseen_clf[mask] = a2, p2 != "BENIGN"
        print(f"[cicids] fold {k}: macro F1 {fold_f1[-1]:.3f} (logistic regression {fold_lr[-1]:.3f})")
    rep = classification_report(y, pred, labels=classes, output_dict=True, zero_division=0)
    _cm_plot(confusion_matrix(y, pred, labels=classes), classes, REPORTS / "real_cicids_confusion.png",
             "CIC-IDS2017, 5-fold out-of-fold predictions")
    # same feature vector seen with more than one label: no model can get all of these right
    ambiguous = pd.Series(y).groupby(groups).transform("nunique").to_numpy() > 1
    return {
        "dataset": "CIC-IDS2017 (OC2 Lab sample)" if Path(path).name == datasets.CIC_FILE.name else str(Path(path).name),
        "flows": len(X), "distinct_feature_vectors": len(set(groups)), "features": list(X.columns),
        "protocol": f"{FOLDS}-fold StratifiedGroupKFold, grouped by identical feature vector",
        "macro_f1_mean": round(float(np.mean(fold_f1)), 4), "macro_f1_std": round(float(np.std(fold_f1)), 4),
        "logistic_regression_macro_f1_mean": round(float(np.mean(fold_lr)), 4),
        "benign_flagged_as_attack": round(float((pred[benign] != "BENIGN").mean()), 4),
        "benign_flagged_by_anomaly_layer": round(float(anom[benign].mean()), 4),
        "flows_with_ambiguous_features": round(float(ambiguous.mean()), 4),
        "benign_flagged_excluding_ambiguous": round(float((pred[benign & ~ambiguous] != "BENIGN").mean()), 4),
        "per_class": {c: {m: round(float(v), 4) for m, v in rep[c].items()} for c in classes},
        "unseen_attack": {c: {"flows": int((y == c).sum()),
                              "flagged_by_anomaly_layer": round(float(unseen_iso[y == c].mean()), 4),
                              "flagged_as_another_attack": round(float(unseen_clf[y == c].mean()), 4)}
                          for c in classes[1:]},
    }


# ------------------------------------------------------------- B: real pcaps
def _load(paths) -> dict[str, list]:
    logging.getLogger("scapy").setLevel(logging.CRITICAL)
    out = {}
    for p in paths:
        pkts = list(read_pcap(str(p)))
        if pkts:
            out[p.name] = pkts
    return out


def benign_flows(captures: dict[str, list], names=None) -> pd.DataFrame:
    rng = np.random.default_rng(1)
    frames = []
    for n in (names if names is not None else captures):
        df = to_frame(assemble(captures[n]))
        frames.append(df if len(df) <= FLOWS_PER_CAPTURE else df.iloc[rng.choice(len(df), FLOWS_PER_CAPTURE, False)])
    return pd.concat(frames, ignore_index=True)


def fit_with_real_benign(Xs, ys, real: pd.DataFrame) -> Detector:
    """Simulated attacks + simulated and real benign traffic."""
    return Detector().fit(pd.concat([Xs, real], ignore_index=True), np.r_[ys, ["BENIGN"] * len(real)])


def _layer(source: str) -> str:
    return "rules" if source.startswith("rule:") else source


def _score_benign(results: dict[str, dict]) -> dict:
    flows = sum(r["flows"] for r in results.values())
    alerts = [a for r in results.values() for a in r["alerts"]]
    noisy = sum(bool(r["alerts"]) for r in results.values())
    return {"captures": len(results), "flows": flows, "captures_with_false_alert": noisy,
            "share_of_captures_with_false_alert": round(noisy / len(results), 4), "false_alerts": len(alerts),
            "by_layer": dict(Counter(_layer(a["source"]) for a in alerts)),
            "by_type": dict(Counter(a["attack"] for a in alerts).most_common())}


def captures_experiment(folder) -> dict:
    benign_paths, attack_paths = datasets.list_captures(folder)
    benign, attacks = _load(benign_paths), _load(attack_paths)
    print(f"[captures] {len(benign)} benign and {len(attacks)} attack captures")
    Xs, ys = simulated(range(1, 9))
    sim_only = Detector().fit(Xs, ys)
    names = np.array(sorted(benign))
    fams = np.array([datasets.capture_family(n) for n in names])
    before = {n: analyse_packets(sim_only, benign[n]) for n in names}
    after = {}
    for tr, te in GroupKFold(FOLDS).split(names, groups=fams):
        det = fit_with_real_benign(Xs, ys, benign_flows(benign, names[tr]))
        after |= {n: analyse_packets(det, benign[n]) for n in names[te]}
    full = fit_with_real_benign(Xs, ys, benign_flows(benign))
    found = {}
    for n, pk in attacks.items():
        want = datasets.ATTACK_CAPTURES[n]
        row = {"expected": want, "packets": len(pk)}
        for key, det in (("simulated_only", sim_only), ("with_real_benign", full)):
            al = analyse_packets(det, pk)["alerts"]
            row[key] = {"correct": any(a["attack"] == want for a in al), "alerts": sorted({a["attack"] for a in al}),
                        "sources": sorted({a["source"] for a in al if a["attack"] == want})}
        found[n] = row
    # does adding real benign traffic cost anything on the simulated attacks?
    Xt, yt = simulated(range(100, 104))
    keep = {k: round(float(f1_score(yt, d.predict(Xt)[0], average="macro", zero_division=0)), 4)
            for k, d in (("simulated_only", sim_only), ("with_real_benign", full))}
    return {"source": f"nDPI @ {datasets.NDPI_COMMIT[:10]}", "capture_families": len(set(fams)),
            "benign": {"simulated_only": _score_benign(before), "with_real_benign": _score_benign(after)},
            "attacks": found, "simulated_test_macro_f1": keep}


# ------------------------------------------------------------------- report
def write_report(res: dict):
    L = ["# NetSentinel on real data", "",
         "Generated by `python -m netsentinel.benchmark`. Full numbers: `real_metrics.json`.", ""]
    if c := res.get("cicids"):
        L += ["## A. CIC-IDS2017 flows (ML layers only)", "",
              f"{c['flows']:,} flows, {c['distinct_feature_vectors']:,} distinct. {c['protocol']}. "
              f"{len(c['features'])} features, destination port excluded.", "",
              f"**Macro F1 {c['macro_f1_mean']:.3f} ± {c['macro_f1_std']:.3f}** "
              f"(logistic regression baseline: {c['logistic_regression_macro_f1_mean']:.3f}). "
              f"Benign flows flagged as an attack: {_pct(c['benign_flagged_as_attack'])}, "
              f"or {_pct(c['benign_flagged_excluding_ambiguous'])} leaving out flows whose features also occur under another label "
              f"({_pct(c['flows_with_ambiguous_features'])} of all flows).", "",
              "| Class | Precision | Recall | F1 | Flows |", "|---|---|---|---|---|"]
        L += [f"| {k} | {r['precision']:.3f} | {r['recall']:.3f} | {r['f1-score']:.3f} | {int(r['support'])} |"
              for k, r in c["per_class"].items()]
        L += ["", "Attack families removed from training, then tested:", "",
              "| Unseen attack | Flagged by anomaly layer | Flagged as another attack |", "|---|---|---|"]
        L += [f"| {k} | {_pct(r['flagged_by_anomaly_layer'])} | {_pct(r['flagged_as_another_attack'])} |"
              for k, r in c["unseen_attack"].items()]
        L += [""]
    if p := res.get("captures"):
        a, b = p["benign"]["simulated_only"], p["benign"]["with_real_benign"]
        L += ["## B. Real packet captures (whole pipeline)", "",
              f"{a['captures']} benign captures in {p['capture_families']} families ({a['flows']:,} flows), {p['source']}. "
              "The second column is cross-validated by capture family.", "",
              "| | Trained on simulation only | + real benign traffic |", "|---|---|---|",
              f"| Benign captures with a false alert | {a['captures_with_false_alert']} ({_pct(a['share_of_captures_with_false_alert'])}) "
              f"| {b['captures_with_false_alert']} ({_pct(b['share_of_captures_with_false_alert'])}) |",
              f"| False alerts in total | {a['false_alerts']} | {b['false_alerts']} |"]
        L += [f"| ... from {k} | {a['by_layer'].get(k, 0)} | {b['by_layer'].get(k, 0)} |" for k in ("ml", "anomaly", "rules")]
        s = p["simulated_test_macro_f1"]
        L += [f"| Macro F1 on simulated attacks | {s['simulated_only']:.3f} | {s['with_real_benign']:.3f} |", "",
              "| Attack capture | Packets | Expected | Simulation only | + real benign |", "|---|---|---|---|---|"]
        yes = lambda r: "yes" if r["correct"] else ("only as " + ", ".join(r["alerts"]) if r["alerts"] else "missed")  # noqa: E731
        L += [f"| {n} | {r['packets']} | {r['expected']} | {yes(r['simulated_only'])} | {yes(r['with_real_benign'])} |"
              for n, r in p["attacks"].items()]
        L += [""]
    (REPORTS / "real_metrics.md").write_text("\n".join(L), encoding="utf-8")
    (REPORTS / "real_metrics.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    print("\n".join(L))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="netsentinel.benchmark", description=__doc__.split("\n")[0])
    ap.add_argument("--cicids", default=str(datasets.CIC_FILE), help="CIC-IDS2017 CSV or folder of CSVs")
    ap.add_argument("--captures", default=str(datasets.NDPI_DIR / datasets.NDPI_SUBDIR))
    ap.add_argument("--skip-cicids", action="store_true"); ap.add_argument("--skip-captures", action="store_true")
    args = ap.parse_args(argv)
    for skip, p in ((args.skip_cicids, args.cicids), (args.skip_captures, args.captures)):
        if not skip and not Path(p).exists():
            ap.error(f"{p} not found; run: python -m netsentinel.datasets")
    REPORTS.mkdir(exist_ok=True)
    out = REPORTS / "real_metrics.json"
    res = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}   # a skipped experiment keeps its last result
    if not args.skip_cicids:
        res["cicids"] = cicids_experiment(args.cicids)
    if not args.skip_captures:
        res["captures"] = captures_experiment(args.captures)
    write_report(res)


if __name__ == "__main__":
    main()
