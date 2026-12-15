"""Fit the one shipped botnet classifier and verify the saved artifact."""

import argparse
import json
from pathlib import Path
from tempfile import NamedTemporaryFile

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedGroupKFold

from analyzer.model import FORMAT, BotnetModel, feature_digest
from research.data import YEARS, cohorts, graph_rows, sensitive_signatures
from research.iscx import dataset, shared_columns

OUTPUT = Path(__file__).with_name("botnet_model.json")
MAX_FPR = 0.004


def inputs():
    fields, x, y = dataset()
    static, parts = cohorts()
    vocab, _, packed = graph_rows(parts, YEARS)
    left, right, names = shared_columns(fields, static + ["SensitiveApiList_" + v for v in vocab])
    selected = x[:, left]
    covered = selected.any(axis=1)
    print("Unscored historical rows by class", np.bincount(y[~covered]))
    # Rebuild only the columns in the fitted model, in exactly its training order.
    graph_cols = [idx - len(static) for idx in right if idx >= len(static)]
    signatures = sensitive_signatures([vocab[i] for i in graph_cols])
    benign = {}
    for year, part in parts.items():
        bits = packed[year]
        rows = np.empty((len(part.labels), len(names)), dtype=np.uint8)
        for j, idx in enumerate(right):
            if idx < len(static):
                rows[:, j] = part.rows[:, idx].toarray().ravel()
            else:
                i = idx - len(static)
                rows[:, j] = (bits[:, i // 8] >> (7 - i % 8)) & 1
        clean = rows[part.labels == 0]
        valid = clean.any(axis=1)
        print(year, "benign rows with no indicators", int((~valid).sum()))
        benign[year] = clean[valid]
    return names, signatures, selected[covered], y[covered], benign


def fit(x, y):
    model = RandomForestClassifier(n_estimators=150, random_state=42, n_jobs=2).fit(x, y)
    # Use a fixed tree summation order for calibration and export.
    return model.set_params(n_jobs=1)


def export_tree(tree, index=0):
    left, right = tree.children_left[index], tree.children_right[index]
    if left == right:
        return float(tree.value[index, 0, 1])
    if tree.threshold[index] != 0.5:
        raise ValueError("Expected a binary feature split")
    return [int(tree.feature[index]), export_tree(tree, left), export_tree(tree, right)]


def cutoff(scores):
    # Inclusive rule at prediction time. Tied scores must stay on the same side.
    if not len(scores) or not np.isfinite(scores).all():
        raise ValueError("Invalid calibration scores")
    allowed = int(MAX_FPR * len(scores))
    limit = np.sort(scores)[-allowed - 1]
    threshold = max(0.5, float(np.nextafter(limit, np.inf)))
    if threshold >= 1:
        raise ValueError("Unable to meet the false alarm target")
    return threshold


def validate(x, y, calibration):
    groups = np.unique(x, axis=0, return_inverse=True)[1].reshape(-1)
    folds = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    out = np.zeros_like(y)
    for train, test in folds.split(x, y, groups):
        if np.isin(groups[test], groups[train]).any():
            raise ValueError("Training pattern in validation fold")
        model = fit(x[train], y[train])
        threshold = cutoff(model.predict_proba(calibration)[:, 1])
        out[test] = model.predict_proba(x[test])[:, 1] >= threshold
    print(
        f"Grouped detection {out[y == 1].sum()}/{sum(y == 1)}, false alarms {out[y == 0].sum()}/{sum(y == 0)}"
    )


def exported_scores(model, rows):
    # Repeated binary rows need just one pass through the deployed predictor.
    patterns, indices = np.unique(rows, axis=0, return_inverse=True)
    scores = np.array([model.score(row.tolist()) for row in patterns])
    return scores[indices.reshape(-1)]


def train(output):
    names, signatures, x, y, benign = inputs()
    validate(x, y, benign[2024])
    model = fit(x, y)
    threshold = cutoff(model.predict_proba(benign[2024])[:, 1])
    print(len(names), "features")
    artifact = {
        "format": FORMAT,
        "feature_names": names,
        "sensitive_signatures": signatures,
        "threshold": threshold,
        "feature_digest": feature_digest(names),
        "trees": [export_tree(est.tree_) for est in model.estimators_],
        "importances": model.feature_importances_.tolist(),
    }
    with NamedTemporaryFile(dir=output.parent, delete=False) as stream:
        temp = Path(stream.name)
    try:
        temp.write_text(
            json.dumps(artifact, sort_keys=True, separators=(",", ":")), encoding="utf-8"
        )
        saved = BotnetModel(temp)
        for tag, rows in (("historical", x), (2024, benign[2024]), (2025, benign[2025])):
            before = model.predict_proba(rows)[:, 1]
            after = exported_scores(saved, rows)
            if not np.array_equal(before, after) or saved.threshold != threshold:
                raise ValueError("Exported predictions changed")
            if tag != "historical":
                alarms = int((after >= saved.threshold).sum())
                print(f"{tag} false alarms {alarms}/{len(rows)}")
        temp.replace(output)
        print(saved.version)
    finally:
        temp.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    train(parser.parse_args().output)
