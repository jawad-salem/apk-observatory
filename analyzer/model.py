"""Botnet screening from static Android manifest and DEX indicators."""

import hashlib
import json
import math
from collections import Counter
from pathlib import Path

GROUPS = {
    "RequestedPermissionList": "Permissions",
    "IntentFilterList": "Intents",
    "SensitiveApiList": "API calls",
    "SuspiciousApiList": "API calls",
}
FORMAT = "iscx-random-forest-v1"


def category(token):
    return GROUPS[token.split("_", 1)[0]]


def api_name(value):
    return value.removeprefix("L").replace(";->", ".").replace("/", ".")


def describe(name, kind):
    item = name.rsplit(".", 1)[-1]
    if kind == "API calls":
        purpose = {
            "getDeviceId": "the device identifier",
            "getSubscriberId": "the subscriber identifier",
            "getSimCountryIso": "the SIM country",
            "getSimSerialNumber": "the SIM serial number",
            "getLine1Number": "the phone number",
            "getNetworkOperator": "the network operator",
            "getSimOperator": "the SIM operator",
            "getCallState": "the call state",
            "isNetworkRoaming": "roaming status",
        }
        if item == "exec":
            return "References an API for starting system processes."
        return f"References an API for reading {purpose.get(item, 'phone information')}."
    if kind == "Intents":
        return "Declares an intent filter for " + item.replace("_", " ").lower() + "."
    purpose = {
        "SEND_SMS": "send text messages",
        "RECEIVE_SMS": "receive text messages",
        "READ_SMS": "read text messages",
        "WRITE_SMS": "write text messages",
        "READ_PHONE_STATE": "read phone state",
        "RECEIVE_BOOT_COMPLETED": "receive startup broadcasts",
        "INTERNET": "open network connections",
        "ACCESS_NETWORK_STATE": "check network status",
        "ACCESS_WIFI_STATE": "check Wi-Fi status",
        "WAKE_LOCK": "keep the device awake",
        "CALL_PHONE": "place calls",
        "ACCESS_FINE_LOCATION": "access precise location",
        "ACCESS_COARSE_LOCATION": "access approximate location",
    }
    if item in purpose:
        return f"Requests permission to {purpose[item]}."
    return "Requests the Android permission for " + item.replace("_", " ").lower() + "."


def matched_tokens(features, names, sensitive_signatures):
    present = {
        "RequestedPermissionList": set(features["declared"]),
        "IntentFilterList": set(features["intents"]),
        "SuspiciousApiList": set(features["invoked_methods"]),
        "SensitiveApiList": {
            sensitive_signatures[sig]
            for sig in features["invoked_signatures"]
            if sig in sensitive_signatures
        },
    }
    found = []
    for token in names:
        kind, value = token.split("_", 1)
        if kind == "SuspiciousApiList":
            value = api_name(value)
        if value in present[kind]:
            found.append(token)
    return found


def feature_digest(names):
    return hashlib.sha256(json.dumps(names).encode()).hexdigest()


def validate_tree(node, width):
    # A leaf is the positive class probability. Internal nodes branch on a bit.
    if isinstance(node, list) and len(node) == 3:
        feature, absent, present = node
        if type(feature) is int and 0 <= feature < width:
            validate_tree(absent, width)
            validate_tree(present, width)
            return
    elif type(node) is float and 0 <= node <= 1:
        return
    raise ValueError("Invalid random forest node")


class BotnetModel:
    def __init__(self, path):
        artifact = json.loads(Path(path).read_text(encoding="utf-8"))
        if artifact.get("format") != FORMAT:
            raise ValueError("Expected an ISCX botnet model")
        self.names = artifact["feature_names"]
        self.threshold = artifact["threshold"]
        self.sensitive_signatures = artifact["sensitive_signatures"]
        self.trees = artifact["trees"]
        self.importances = artifact["importances"]
        if not 0 < self.threshold < 1 or any(n.partition("_")[0] not in GROUPS for n in self.names):
            raise ValueError("Unsupported static feature contract")
        if len(set(self.names)) != len(self.names) or artifact["feature_digest"] != feature_digest(
            self.names
        ):
            raise ValueError("Model feature order mismatch")
        sensitive = {n.split("_", 1)[1] for n in self.names if n.startswith("SensitiveApiList_")}
        if set(self.sensitive_signatures.values()) != sensitive:
            raise ValueError("Incomplete sensitive API mapping")
        if (
            not self.trees
            or len(self.importances) != len(self.names)
            or not all(math.isfinite(v) and v >= 0 for v in self.importances)
            or not math.isclose(sum(self.importances), 1.0)
        ):
            raise ValueError("Invalid random forest metadata")
        for tree in self.trees:
            validate_tree(tree, len(self.names))
        fingerprint = hashlib.sha256(json.dumps(artifact, sort_keys=True).encode()).hexdigest()
        self.version = "Android botnet / ISCX / Random Forest / " + fingerprint[:12]

    def score(self, row):
        """Average tree probabilities for one binary row in training order."""
        if len(row) != len(self.names) or any(v not in (0, 1) for v in row):
            raise ValueError("Expected one binary row in model order")
        total = 0.0
        for node in self.trees:
            while isinstance(node, list):
                feature, absent, present = node
                node = present if row[feature] else absent
            total += node
        return total / len(self.trees)

    def explain(self, row, score):
        """Rank present inputs by the change in this APK's score when omitted."""
        effects = []
        for index, present in enumerate(row):
            if not present:
                continue
            other = row.copy()
            other[index] = False
            change = score - self.score(other)
            if abs(change) > 1e-10:
                token = self.names[index]
                name = token.split("_", 1)[1]
                if category(token) == "API calls":
                    name = api_name(name)
                effects.append((change, name, category(token)))
        # Describe only evidence supporting the displayed verdict. Scores stay offline.
        flagged = score >= self.threshold
        supporting = [item for item in effects if (item[0] > 0) == flagged]
        return [
            {"name": name, "category": kind, "description": describe(name, kind)}
            for _, name, kind in sorted(supporting, key=lambda item: -abs(item[0]))[:3]
        ]

    def extractor_spec(self):
        """The worker needs exact overloads and method-level indicators separately."""
        return {
            "signatures": self.sensitive_signatures,
            "methods": [
                api_name(t.split("_", 1)[1])
                for t in self.names
                if t.startswith("SuspiciousApiList_")
            ],
        }

    def review(self, payload):
        """Report provenance independently of the historical forest's decision."""
        assessment = self.assess(payload["inputs"])
        evidence = payload["features"]
        by_api = evidence.get("indicator_callers", {})
        references = assessment["api_references"]
        kinds = set()
        for api in references:
            callers = by_api.get(api) or [{"kind": "unknown"}]
            kinds.update(row["kind"] for row in callers)
        for reason in assessment["reasons"]:
            if reason["category"] == "API calls":
                reason["origins"] = sorted(
                    {row["origin"] for row in by_api.get(reason["name"], [])}
                )
        scope = "none"
        note = ""
        if payload["inputs"].get("incomplete"):
            scope = "partial"
            note = "Package coverage is incomplete. The classifier withheld its verdict."
        elif not assessment["matched"]:
            scope = "unscored"
            note = "The model found no usable indicators in this package."
        elif kinds == {"sdk"}:
            scope = "library"
            note = "All matched API calls appear in recognized libraries. The classifier also considers the manifest. Check the library context before acting on this result."
        elif "unknown" in kinds:
            scope = "uncertain"
            note = "Some matched API callers could not be attributed to the app or a known library."
        elif kinds:
            scope = "mixed" if "sdk" in kinds else "app"
        else:
            scope = "manifest"
            note = "Only manifest indicators matched the model."
        assessment.update(caller_scope=scope, context=note)
        return assessment

    def assess(self, features):
        found = matched_tokens(features, self.names, self.sensitive_signatures)
        present = set(found)
        value = None
        reasons = []
        if found and not features.get("incomplete"):
            row = [name in present for name in self.names]
            score = self.score(row)
            value = int(score >= self.threshold)
            reasons = self.explain(row, score)
        return {
            "value": value,
            "reasons": reasons,
            "matched": dict(Counter(map(category, found))),
            "api_references": sorted(
                api_name(n.split("_", 1)[1]) for n in found if category(n) == "API calls"
            ),
        }
