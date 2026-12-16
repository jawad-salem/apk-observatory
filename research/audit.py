"""Evaluate local, labeled apps without updating the model or storing scan contents.

Run python -m research.audit labels.csv. Columns are file,sha256,label.
Paths are relative to the CSV. Labels are benign or botnet. Use independently
labeled releases and keep validation files out of training and calibration.
"""

import argparse
import csv
import hashlib
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from analyzer.model import BotnetModel

ROOT = Path(__file__).resolve().parents[1]


def rows(manifest):
    seen = set()
    root = manifest.resolve().parent
    with manifest.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            path = (root / row["file"]).resolve()
            if not path.is_relative_to(root) or row["label"] not in ("benign", "botnet"):
                raise ValueError("Invalid path or label")
            with path.open("rb") as raw:
                sha = hashlib.file_digest(raw, "sha256").hexdigest()
            if sha != row["sha256"].lower() or sha in seen:
                raise ValueError("Duplicate sample or incorrect digest")
            seen.add(sha)
            yield path, row["label"]


def summarize(records):
    results = {}
    for label in ("benign", "botnet"):
        group = [r for key, r in records if key == label]
        if not group:
            continue
        scored = [r for r in group if r["value"] is not None]
        flagged = [r for r in scored if r["value"] == 1]
        results[label] = {
            "total": len(group),
            "scored": len(scored),
            "flagged": len(flagged),
            "unscored": dict(Counter(r["caller_scope"] for r in group if r["value"] is None)),
            "false_positive_rate" if label == "benign" else "recall": len(flagged) / len(scored)
            if scored
            else None,
            "scored_by_caller": dict(Counter(r["caller_scope"] for r in scored)),
            "flagged_by_caller": dict(Counter(r["caller_scope"] for r in flagged)),
        }
    return results


def audit(manifest):
    model = BotnetModel(ROOT / "research/botnet_model.json")
    results = []
    with TemporaryDirectory() as temp:
        output = Path(temp) / "report.json"
        for path, label in rows(manifest):
            try:
                subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(ROOT / "core.py"),
                        str(path),
                        str(output),
                        "--vocabulary",
                    ],
                    input=json.dumps(model.extractor_spec()).encode(),
                    check=True,
                    timeout=180,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                result = model.review(json.loads(output.read_text(encoding="utf8")))
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                result = {"value": None, "caller_scope": "unreadable"}
            results.append((label, result))
    if not results:
        raise ValueError("No validation samples supplied")
    return {"model": model.version, "groups": summarize(results)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    print(json.dumps(audit(parser.parse_args().manifest), indent=2))
