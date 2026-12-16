"""Bounded evidence about callers and direct uses of sensitive return values."""

from collections import Counter
from pathlib import PurePosixPath

from apk_evidence import MAX_ITEMS, SDK_NAMES
from privacy_engine import RULES

# Only track APIs whose return value itself can contain personal data. For
# example, an asynchronous location request returns a task, not a position.
SOURCES = {
    api
    for rule in RULES
    for api in rule.calls
    if rule.key in {"identifiers", "clipboard", "messages", "call_log", "accounts", "apps"}
    or api == "android.location.LocationManager.getLastKnownLocation"
}

# Index of the data argument in an invoke (including the receiver for instance
# calls). Match the parameter descriptor so other overloads cannot be confused.
DESTINATIONS = {
    **{
        f"android.util.Log.{level}": ("(Ljava/lang/String;Ljava/lang/String;", 1, "Device log")
        for level in ("v", "d", "i", "w", "e", "wtf")
    },
    "android.content.SharedPreferences$Editor.putString": (
        "(Ljava/lang/String;Ljava/lang/String;)",
        2,
        "Preferences",
    ),
    "android.os.Bundle.putParcelable": ("(Ljava/lang/String;Landroid/os/Parcelable;)", 2, "Bundle"),
    "android.content.Intent.setClipData": (
        "(Landroid/content/ClipData;)",
        1,
        "Intent clipboard data",
    ),
    "android.os.Bundle.putCharSequence": (
        "(Ljava/lang/String;Ljava/lang/CharSequence;)",
        2,
        "Bundle",
    ),
    "android.os.Bundle.putString": ("(Ljava/lang/String;Ljava/lang/String;)", 2, "Bundle"),
    "android.content.Intent.putExtra": (
        (
            "(Ljava/lang/String;Ljava/lang/String;)",
            "(Ljava/lang/String;Ljava/lang/CharSequence;)",
            "(Ljava/lang/String;Landroid/os/Parcelable;)",
        ),
        2,
        "Intent extra",
    ),
    "android.telephony.SmsManager.sendTextMessage": (
        "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;",
        3,
        "SMS body",
    ),
    "java.net.URLEncoder.encode": ("(Ljava/lang/String;", 0, "URL encoding"),
    "java.io.Writer.write": ("(Ljava/lang/String;", 1, "Writer"),
    "java.io.DataOutputStream.writeUTF": ("(Ljava/lang/String;)", 1, "Output stream"),
    "com.google.firebase.analytics.FirebaseAnalytics.setUserId": (
        "(Ljava/lang/String;)",
        1,
        "Analytics user ID",
    ),
    "okhttp3.Request$Builder.addHeader": (
        "(Ljava/lang/String;Ljava/lang/String;)",
        2,
        "HTTP header",
    ),
    "okhttp3.Request$Builder.header": ("(Ljava/lang/String;Ljava/lang/String;)", 2, "HTTP header"),
}
PREFIXES = sorted(SDK_NAMES.items(), key=lambda item: -len(item[0]))
MAX_SITES = 400
MAX_FLOWS = 100
MAX_DISTANCE = 32


def origin(owner, package):
    for prefix, sdk in PREFIXES:
        if owner.startswith(prefix):
            return "sdk", sdk
    if package and owner.startswith("L" + package.replace(".", "/") + "/"):
        return "app", "App namespace"
    return "unknown", "Unattributed code"


def registers(instruction):
    # 35c stores up to five register numbers. 3rc uses a consecutive range.
    if instruction.get_op_value() >= 0x74:
        return range(instruction.CCCC, instruction.CCCC + instruction.AA)
    return [getattr(instruction, name) for name in "CDEFG"[: instruction.A]]


def transfer(instructions, start, tracked, targets):
    """Follow register aliases to the next call or return in straight-line code.

    Each value is the original argument slot or a single source result. A
    branch, an unmodelled write or a new invocation ends this local trace.
    """
    for ins in instructions[start : start + MAX_DISTANCE]:
        op = ins.get_op_value()
        if op in (0x07, 0x08, 0x09):
            dst, src = (x[1] for x in ins.get_operands()[:2])
            if src in tracked:
                tracked[dst] = tracked[src]
            else:
                tracked.pop(dst, None)
        elif op in (0x12, 0x13, 0x14, 0x15, 0x1A, 0x1B, 0x1C, 0x22):
            tracked.pop(ins.get_operands()[0][1], None)
        elif op == 0x1F:
            continue
        elif op == 0x11:
            if ins.AA in tracked:
                yield tracked[ins.AA], ("return",)
            return
        elif 0x6E <= op <= 0x72 or 0x74 <= op <= 0x78:
            api, proto = targets.get(ins.get_ref_kind()) or ("", "")
            if api in DESTINATIONS:
                prefix, position, label = DESTINATIONS[api]
                args = registers(ins)
                if proto.startswith(prefix) and position < len(args) and args[position] in tracked:
                    yield tracked[args[position]], ("sink", api, label)
            elif (
                api
                and op in (0x70, 0x71, 0x76, 0x77)
                and not api.startswith(("java.", "android.", "javax."))
            ):
                for slot, reg in enumerate(registers(ins)):
                    if reg in tracked:
                        yield tracked[reg], ("argument", api + proto, slot)
            return
        else:
            return
        if not tracked:
            return


def result_uses(instructions, start, targets):
    if start < len(instructions) and instructions[start].get_op_value() == 0x0C:
        for _, edge in transfer(instructions, start + 1, {instructions[start].AA: 0}, targets):
            yield edge


def direct_uses(instructions, start, targets):
    for edge in result_uses(instructions, start, targets):
        if edge[0] == "sink":
            yield edge[1], edge[2]


def method_id(method):
    return (
        method.get_class_name()[1:].rstrip(";").replace("/", ".")
        + "."
        + method.get_name()
        + method.get_descriptor().replace(" ", "")
    )


class MethodLinks:
    """Keep compact summaries across classes and DEX files, never instruction objects."""

    def __init__(self):
        self.returns = {}
        self.arguments = {}
        self.seeds = []
        self.remaining = 60000
        self.truncated = False

    def summarize(self, method, code, instructions, targets, results):
        if not instructions:
            return
        if self.remaining <= 0:
            self.truncated = True
            return
        identity = None
        if code and 0 < code.get_ins_size() <= 32:
            # DEX places the incoming argument words at the end of the frame.
            first = code.get_registers_size() - code.get_ins_size()
            params = {first + i: i for i in range(code.get_ins_size())}
            for slot, edge in transfer(instructions, 0, params, targets):
                if edge[0] == "return":
                    continue
                identity = identity or method_id(method)
                self.arguments.setdefault((identity, slot), set()).add(edge)
                self.remaining -= 1
        for start, callee in results:
            for edge in result_uses(instructions, start, targets):
                if self.remaining <= 0:
                    self.truncated = True
                    return
                identity = identity or method_id(method)
                self.returns.setdefault(callee, set()).add((identity, edge))
                self.remaining -= 1

    def follow(self, add):
        # Do not let a parameter forwarded into a helper return through
        # an unrelated caller. Only walk outward before following arguments.
        budget = 12000
        for site, identity, edge in self.seeds:
            pending = [(identity, edge, (), False)]
            while pending:
                if budget <= 0:
                    self.truncated = True
                    return
                budget -= 1
                current, step, path, inward = pending.pop()
                if step[0] == "sink":
                    add(site, step[1], step[2], path)
                    continue
                if len(path) >= 4:
                    continue
                if step[0] == "return" and not inward:
                    next_steps = self.returns.get(current, ())
                elif step[0] == "argument":
                    next_steps = ((step[1], e) for e in self.arguments.get((step[1], step[2]), ()))
                    inward = True
                else:
                    continue
                for target, edge in sorted(next_steps):
                    if target != identity and target not in path:
                        pending.append((target, edge, path + (target,), inward))


class CodeReview:
    def __init__(self, package, libraries, components=None):
        self.package = package
        self.methods = set()
        self.signatures = set()
        self.indicators = {}
        self.links = MethodLinks()
        self.components = {
            name: kind for kind, names in (components or {}).items() for name in names
        }
        self.dex_files = []
        self.sites = {}
        self.flows = {}
        self.truncated = False
        self.module = ""
        self.component_links = {}
        self.native = Counter()
        self.add_libraries(libraries)

    def add_libraries(self, libraries):
        for name in libraries:
            parts = PurePosixPath(name).parts
            abi = parts[1] if len(parts) == 3 and parts[0] == "lib" else "Other paths"
            self.native[abi] += 1

    def connect(self, caller, owner):
        kind, label = origin(owner, self.package)
        if kind == "sdk":
            self.component_links.setdefault(caller, set()).add(label)

    def begin(self, name):
        self.current = {
            "name": self.module + name,
            "classes": 0,
            "methods": 0,
            "skipped": 0,
            "status": "unreadable",
        }
        self.dex_files.append(self.current)

    def indicator(self, method, api):
        kind, label = origin(method.get_class_name(), self.package)
        self.indicators.setdefault(api, {})[label] = {"kind": kind, "origin": label}

    def record(self, method, api, instructions, start, targets):
        owner = method.get_class_name()
        kind, label = origin(owner, self.package)
        caller = owner[1:].rstrip(";").replace("/", ".")
        method_name = method.get_name() + method.get_descriptor().replace(" ", "")
        site = {
            "api": api,
            "class_name": caller[:350],
            "method": method_name[:350],
            "kind": kind,
            "origin": label,
            "dex": self.current["name"],
        }
        component = self.components.get(caller)
        if component:
            site["component"] = component
        key = tuple(site.values())
        if len(self.sites) < MAX_SITES:
            self.sites[key] = site
        elif key not in self.sites:
            self.truncated = True
        if api in SOURCES:
            for edge in result_uses(instructions, start, targets):
                if edge[0] == "sink":
                    self.add_path(site, edge[1], edge[2], ())
                elif len(self.links.seeds) < MAX_SITES:
                    self.links.seeds.append((site, method_id(method), edge))
                else:
                    self.truncated = True

    def add_path(self, site, destination, label, path):
        key = (tuple(site.values()), destination, path)
        if len(self.flows) < MAX_FLOWS:
            self.flows[key] = {
                **site,
                "destination": destination,
                "use": label,
                "via": [s[:350] for s in path],
            }
        elif key not in self.flows:
            self.truncated = True

    def finish(self):
        self.links.follow(self.add_path)
        self.truncated |= self.links.truncated
        incomplete = any(row["status"] != "read" for row in self.dex_files)
        return {
            "coverage": {
                "dex_files": self.dex_files[:MAX_ITEMS],
                "total": len(self.dex_files),
                "read": sum(row["status"] == "read" for row in self.dex_files),
                "classes": sum(row["classes"] for row in self.dex_files),
                "methods": sum(row["methods"] for row in self.dex_files),
                "skipped": sum(row["skipped"] for row in self.dex_files),
                "incomplete": incomplete,
                "truncated": self.truncated,
                "native_abis": dict(self.native.most_common(MAX_ITEMS)),
            },
            "indicator_callers": {
                api: [rows[k] for k in sorted(rows)] for api, rows in self.indicators.items()
            },
            "call_sites": list(self.sites.values()),
            "flows": list(self.flows.values()),
        }
