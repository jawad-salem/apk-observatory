"""Build a read-only relationship index from the recorded evidence."""

from collections import defaultdict

TYPES = {
    "activity": "Activities",
    "activity-alias": "Activity aliases",
    "receiver": "Receivers",
    "service": "Services",
    "provider": "Providers",
}
TITLES = {
    "components": "Declared components",
    "actions": "Intent actions",
    "guards": "Access permissions",
    "libraries": "Libraries",
    "calls": "Privacy APIs",
    "permissions": "Requested permissions",
    "native": "Native code",
}


def diagram(features):
    connections = defaultdict(set)
    groups = defaultdict(list)
    sites = defaultdict(set)
    for site in features.get("call_sites", []):
        sites[site["class_name"]].add(site["api"])

    def add(source, target, name, module, items=()):
        connections[source].add(target)
        groups[target].append(
            {"owner": source, "name": name, "module": module, "evidence": sorted(items)}
        )

    for row in features.get("components", []):
        source = TYPES[row["type"]]
        name = row["name"]
        module = row["module"]
        add(source, "components", name, module)
        for target, items in (
            ("actions", row["actions"]),
            ("guards", [row["permission"]] if row["permission"] else []),
            ("libraries", row["libraries"]),
            ("calls", sites.get(name, ())),
        ):
            if items:
                add(source, target, name, module, items)
    for module in features.get("module_inventory", []):
        for target in ("libraries", "permissions", "native"):
            if module[target]:
                add("Package", target, module["name"], "", module[target])
    return {
        "origins": [
            (s, sorted(t))
            for s, t in sorted(connections.items(), key=lambda x: (x[0] != "Package", x[0]))
        ],
        "topics": [
            {"id": k, "title": title, "rows": groups[k]} for k, title in TITLES.items() if groups[k]
        ],
    }
