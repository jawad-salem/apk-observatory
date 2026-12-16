"""Package formats, split integrity, account-owned caching and model audit."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from aab_manifest import ANDROID, XmlNode
from analyzer.architecture import diagram
from core import extract
from packages import PackageError
from privacy_engine import assess_privacy
from research.audit import rows, summarize
from tests.fixtures import archive, sample_apk


def bundle_module(permission, name):
    doc = XmlNode()
    doc.element.name = "manifest"
    doc.element.attrs.add(name="package", value="org.example")
    doc.element.attrs.add(name="versionCode", uri=ANDROID).item.prim.decimal = 5
    if name != "base":
        doc.element.attrs.add(name="split", value=name)
    req = doc.element.children.add().element
    req.name = "uses-permission"
    req.attrs.add(name="name", uri=ANDROID, value="android.permission." + permission)
    req.attrs.add(name="maxSdkVersion", uri=ANDROID).item.prim.decimal = 32
    app = doc.element.children.add().element
    app.name = "application"
    component = app.children.add().element
    component.name = "service"
    component.attrs.add(name="name", uri=ANDROID, value=".Service" + name)
    component.attrs.add(name="permission", uri=ANDROID, value="example.GUARD")
    return doc.SerializeToString()


class PackagesTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)

    def unpack(self, kind, items):
        p = self.folder / ("sample." + kind)
        p.write_bytes(archive(items))
        return extract(p)

    def test_split_containers_base_last(self):
        for kind in ("apkm", "xapk", "apks"):
            with self.subTest(kind=kind):
                result = self.unpack(
                    kind, {"splits/config.apk": sample_apk("en"), "base.apk": sample_apk()}
                )
                self.assertEqual(result["features"]["modules"], ["base", "en"])
                self.assertEqual(result["features"]["package_format"], kind.upper())
                self.assertEqual(result["features"]["certificate"]["verification"], "Unavailable")
                self.assertEqual(result["manifest"].count("<manifest "), 2)

    def test_bundletool_uses_splits_without_alternate_standalone(self):
        result = self.unpack(
            "apks",
            {
                "toc.pb": b"",
                "splits/base.apk": sample_apk(),
                "standalones/other.apk": sample_apk(package_name="other.example"),
            },
        )
        self.assertEqual(result["features"]["modules"], ["base"])

    def test_reject_missing_base_duplicate_or_mixed_apps(self):
        for entries in (
            {"part.apk": sample_apk("config")},
            {"a.apk": sample_apk(), "b.apk": sample_apk()},
            {"a.apk": sample_apk(), "b.apk": sample_apk("en", "other.example")},
        ):
            with self.assertRaises(PackageError):
                self.unpack("apks", entries)

    def test_reject_unmapped_bundle_code(self):
        with self.assertRaisesRegex(PackageError, "missing its manifest"):
            self.unpack(
                "aab",
                {
                    "base/manifest/AndroidManifest.xml": bundle_module("CAMERA", "base"),
                    "orphan/dex/classes.dex": b"fixture",
                },
            )

    def test_bundle_permissions_and_component_relationships(self):
        result = self.unpack(
            "aab",
            {
                "base/manifest/AndroidManifest.xml": bundle_module("CAMERA", "base"),
                "extra/manifest/AndroidManifest.xml": bundle_module("RECORD_AUDIO", "extra"),
                "extra/lib/arm64-v8a/example.so": b"fixture",
            },
        )
        f = result["features"]
        self.assertEqual(f["app_info"]["version_code"], "5")
        self.assertEqual(len(f["permissions"]), 2)
        self.assertEqual(f["coverage"]["native_abis"], {"arm64-v8a": 1})
        graph = diagram(f)
        self.assertIn("guards", dict(graph["origins"])["Services"])
        self.assertIn("native", dict(graph["origins"])["Package"])
        review = assess_privacy(f, result["manifest"])
        self.assertEqual(len(review["findings"]), 2)
        for item in review["findings"]:
            self.assertIn("32", item["permissions"][0]["scope"])

    def test_audit_rejects_duplicate_samples_and_reports_missing_coverage(self):
        labels = self.folder / "labels.csv"
        (self.folder / "empty.apk").write_bytes(b"")
        row = "empty.apk," + hashlib.sha256(b"").hexdigest() + ",benign\n"
        labels.write_text("file,sha256,label\n" + row + row)
        with self.assertRaises(ValueError):
            list(rows(labels))
        data = summarize(
            [
                ("benign", {"value": None, "caller_scope": "partial"}),
                ("benign", {"value": 1, "caller_scope": "library"}),
            ]
        )
        self.assertEqual(data["benign"]["scored"], 1)
        self.assertEqual(data["benign"]["flagged_by_caller"], {"library": 1})
