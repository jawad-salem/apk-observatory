"""Diff two stored snapshots without reclassifying earlier scans."""

FIELDS = {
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
    for key, label in FIELDS.items():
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
