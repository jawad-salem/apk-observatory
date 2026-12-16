"""Stream Android application modules without installing, extracting paths or executing code."""

import re
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from lxml import etree

from apk_evidence import manifest_fields

ANDROID = "{http://schemas.android.com/apk/res/android}"
MAX_PARTS = 256
MAX_BYTES = 1536 * 1024**2
COMPONENTS = {
    "activity": "activities",
    "activity-alias": "activities",
    "receiver": "receivers",
    "service": "services",
    "provider": "providers",
}


class PackageError(ValueError):
    """A validation message suitable for the uploader."""


def attr(node, key, default=None):
    return node.get(ANDROID + key, node.get(key, default)) if node is not None else default


def full_class(package, name):
    if name.startswith("."):
        return package + name
    return name if "." in name else package + "." + name


def component_records(root, module):
    package = root.get("package")
    app = root.find("application")
    if app is None:
        return
    for node in app:
        name = attr(node, "name")
        if node.tag not in COMPONENTS or not name:
            continue
        yield {
            "name": full_class(package, name),
            "type": node.tag,
            "module": module,
            "permission": attr(node, "permission", attr(app, "permission")),
            "actions": sorted(
                {attr(a, "name") for a in node.iterfind("intent-filter/action") if attr(a, "name")}
            ),
        }


def app_info(root, apk):
    app = root.find("application")
    sdk = root.find("uses-sdk")
    label = attr(app, "label")
    if label and label.startswith("@"):
        label = None
    if apk is not None:
        try:
            label = apk.get_app_name() or label
        except (ValueError, KeyError, IndexError):
            pass
    main = None
    for node in app if app is not None else []:
        if node.tag not in ("activity", "activity-alias") or not attr(node, "name"):
            continue
        if any(
            attr(a, "name") == "android.intent.action.MAIN"
            for a in node.iterfind("intent-filter/action")
        ):
            main = full_class(root.get("package"), attr(node, "name"))
            break
    return {
        "app_name": label,
        "package_name": root.get("package"),
        "main_activity": main,
        "target_sdk": attr(sdk, "targetSdkVersion", attr(sdk, "minSdkVersion")),
        "min_sdk": attr(sdk, "minSdkVersion"),
        "max_sdk": attr(sdk, "maxSdkVersion"),
        "version_name": attr(root, "versionName"),
        "version_code": attr(root, "versionCode"),
    }


class Budget:
    def __init__(self):
        self.files = 50000
        self.expanded = MAX_BYTES
        self.xml = 32 * 1024**2

    def check(self, archive):
        entries = archive.infolist()
        self.files -= len(entries)
        self.expanded -= sum(e.file_size for e in entries)
        names = archive.namelist()
        self.xml -= sum(e.file_size for e in entries if e.filename.endswith("AndroidManifest.xml"))
        if min(self.files, self.expanded, self.xml) < 0:
            raise PackageError("The archive exceeds the analysis limits.")
        if len(set(names)) != len(names) or any(e.flag_bits & 1 for e in entries):
            raise PackageError("Duplicate or encrypted entries are unsupported.")
        if archive.testzip() is not None:
            raise PackageError("CRC mismatch in the uploaded package.")
        return names


@dataclass
class Part:
    name: str
    root: object
    apk: object
    files: list
    read: object
    bundle: bool = False

    @property
    def split(self):
        return self.root.get("split") or ("base" if not self.bundle else self.name)

    def get_target_sdk_version(self):
        return attr(self.root.find("uses-sdk"), "targetSdkVersion")

    def get_file(self, name):
        return self.read(name)

    def dex_files(self):
        prefix = "dex/" if self.bundle else ""
        return [n for n in self.files if re.fullmatch(prefix + r"classes[0-9]*\.dex", n)]


def read_apk(path, names, parser, name="base"):
    if "AndroidManifest.xml" not in names:
        raise PackageError("An APK is missing AndroidManifest.xml.")
    apk = parser(str(path))
    root = apk.get_android_manifest_xml()
    if not apk.is_valid_APK() or root is None or not apk.get_package():
        raise PackageError("Could not decode an Android manifest.")
    return Part(name, root, apk, names, apk.get_file)


def parts(path, parser):
    budget = Budget()
    with ZipFile(path) as archive:
        names = budget.check(archive)
        if "AndroidManifest.xml" in names:
            yield "APK", read_apk(path, names, parser)
            return
        if "base/manifest/AndroidManifest.xml" in names:
            from aab_manifest import decode

            modules = sorted(
                {
                    n.split("/")[0]
                    for n in names
                    if re.fullmatch(r"[^/]+/manifest/AndroidManifest.xml", n)
                }
            )
            if len(modules) > MAX_PARTS:
                raise PackageError("Too many bundle modules.")
            if any(
                n.split("/")[0] not in modules and re.fullmatch(r"[^/]+/dex/classes[0-9]*\.dex", n)
                for n in names
            ):
                raise PackageError("A bundle code module is missing its manifest.")
            for module in modules:
                prefix = module + "/"
                files = [n[len(prefix) :] for n in names if n.startswith(prefix)]
                root = decode(archive.read(prefix + "manifest/AndroidManifest.xml"))
                yield (
                    "AAB",
                    Part(module, root, None, files, lambda n, p=prefix: archive.read(p + n), True),
                )
            return
        members = [n for n in names if n.lower().endswith(".apk")]
        if "toc.pb" in names:
            # Prefer the split variant over duplicate standalone builds.
            members = [n for n in members if n.startswith("splits/")] or members
        if not members or len(members) > MAX_PARTS:
            raise PackageError("Provide a base APK and its splits in an unencrypted package.")
        kind = path.suffix.upper().lstrip(".")
        if kind not in {"APKS", "APKM", "XAPK"}:
            kind = "APKS"
        with TemporaryDirectory(dir=path.parent) as folder:
            for name in members:
                target = Path(folder) / "part.apk"
                with archive.open(name) as source, target.open("wb") as output:
                    while chunk := source.read(1024**2):
                        output.write(chunk)
                with ZipFile(target) as member:
                    files = budget.check(member)
                yield kind, read_apk(target, files, parser, name)


class Package:
    def __init__(self):
        self.identity = None
        self.modules = {}
        self.records = []
        self.fields = {
            k: set()
            for k in (
                "permissions",
                "intents",
                "hardware",
                "activities",
                "services",
                "receivers",
                "providers",
            )
        }
        self.info = None
        self.base_cert = None
        self.signers = None
        self.required = set()

    def add(self, kind, part, cert):
        root = part.root
        split = part.split
        identity = (
            root.get("package"),
            attr(root, "versionCode"),
            attr(root, "versionCodeMajor", "0"),
        )
        if root.tag != "manifest" or not identity[0] or len(split) > 240:
            raise PackageError("Invalid module manifest.")
        if kind == "AAB" and ((part.name == "base") != (split == "base")):
            raise PackageError("The base bundle module must own the base manifest.")
        if self.identity and self.identity != identity:
            raise PackageError("Select splits from the same app and version.")
        if split in self.modules:
            raise PackageError("Duplicate module. Select one base APK and its matching splits.")
        if kind != "APK" and kind != "AAB":
            signers = tuple(cert.get("certificate_sha256", []))
            if self.signers is not None and self.signers != signers:
                raise PackageError("The split APK certificates differ.")
            self.signers = signers
        self.identity = identity
        self.modules[split] = root
        self.required.update(attr(n, "name") for n in root.findall("uses-split") if attr(n, "name"))
        if root.get("configForSplit"):
            self.required.add(root.get("configForSplit"))
        if split == "base":
            self.info = app_info(root, part.apk)
            self.base_cert = cert
        for key, values in manifest_fields(root).items():
            self.fields[key].update(values)
        for record in component_records(root, split):
            self.fields[COMPONENTS[record["type"]]].add(record["name"])
            self.records.append(record)

    def finish(self, kind):
        if self.info is None:
            raise PackageError("The base APK is missing. Select the base and its splits together.")
        if self.required - self.modules.keys():
            raise PackageError("A required feature split is missing.")
        if kind == "APK":
            root = self.modules["base"]
        else:
            root = etree.Element("package-set", format=kind)
            for name in sorted(self.modules, key=lambda n: (n != "base", n)):
                etree.SubElement(root, "module", name=name).append(self.modules[name])
            self.base_cert["verification"] = "Unavailable"
        manifest = etree.tostring(root, pretty_print=True, encoding="unicode")
        fields = {k: sorted(v) for k, v in self.fields.items()}
        return manifest, fields
