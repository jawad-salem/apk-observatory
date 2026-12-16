"""Diff two stored snapshots without reclassifying earlier scans."""

from privacy_engine import assess_privacy


def privacy_snapshot(scan):
    report = assess_privacy(scan.report_features, scan.manifest)
    types = set()
    callers = set()
    uses = set()
    for finding in report["findings"]:
        topic = finding["title"]
        types.add(topic + " · " + finding["evidence"])
        types.update(
            f"{topic} · {p['name']} · {p['scope']}" for p in finding["permissions"] if p["scope"]
        )
        types.update(f"{topic} · {api}" for api in finding["apis"])
        callers.update(f"{topic} · {s['origin']} · {s['api']}" for s in finding["call_sites"])
        uses.update(
            topic + " · " + " → ".join([s["api"], *s.get("via", []), s["destination"]])
            for s in finding["flows"]
        )
    return {"privacy_topics": types, "privacy_callers": callers, "privacy_uses": uses}


FIELDS = {
    "modules": "Modules",
    "permissions": "Permissions",
    "intents": "Intent actions",
    "framework_calls": "Framework API calls",
    "activities": "Activities",
    "receivers": "Receivers",
    "services": "Services",
    "providers": "Providers",
    "hardware": "Hardware",
    "sdks": "SDK signatures",
    "native_libraries": "Native libraries",
    "domains": "Domains",
    "ip_addresses": "IP addresses",
    "url_origins": "URL origins",
}


def changes(left, right):
    groups = []
    a, b = left.report_features, right.report_features
    fields = {
        "privacy_topics": "Privacy evidence",
        "privacy_callers": "Privacy API callers",
        "privacy_uses": "Data paths",
        **FIELDS,
    }

    def projected(scan, features):
        values = privacy_snapshot(scan)
        if (
            not features.get("coverage")
            or features["coverage"]["incomplete"]
            or features["coverage"]["truncated"]
        ):
            values.pop("privacy_uses")
            values.pop("privacy_callers")
        if (
            "permissions" not in features
            or "framework_calls" not in features
            or features.get("coverage", {}).get("incomplete")
        ):
            values.pop("privacy_topics")
        return {**features, **values}

    a, b = projected(left, a), projected(right, b)
    for key, label in fields.items():
        if key not in a or key not in b:
            groups.append({"label": label, "missing": True})
            continue
        before = set(a[key] or [])
        after = set(b[key] or [])
        if before != after:
            groups.append(
                {"label": label, "added": sorted(after - before), "removed": sorted(before - after)}
            )
    old = a.get("certificate") or {}
    new = b.get("certificate") or {}
    signers = [c.get("verified_signers") for c in (old, new)]
    if not all(signers):
        signing = "Both packages need verified signers for a signing comparison."
    elif set(signers[0]) == set(signers[1]):
        signing = "The verified signing certificates match."
    else:
        signing = (
            "The verified signing certificates differ. Check the release source and key history."
        )
    return {
        "groups": groups,
        "signing": signing,
        "same_package": bool(a["app_info"].get("package_name"))
        and a["app_info"].get("package_name") == b["app_info"].get("package_name"),
    }
