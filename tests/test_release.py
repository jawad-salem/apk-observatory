"""Checks for evidence, account boundaries, comparison and job handling."""

import io
import json
import re
import tempfile
import time
import unittest
from pathlib import Path
from threading import Event
from unittest.mock import Mock, patch
from zipfile import ZipFile

from lxml import etree

from analyzer import create_app
from apk_evidence import Observations, manifest_fields, review_findings, verify_signing
from core import extract
from database import Scan, User, db
from tests.fixtures import sample_apk

MIXED_XML = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:custom="urn:test" package="test.app">
    <uses-permission name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.SEND_SMS" name="wrong" />
    <uses-permission-sdk-23 name="android.permission.CAMERA" />
    <uses-permission-sdk-m android:name="android.permission.CAMERA" />
    <uses-permission custom:name="ignored" />
    <permission name="test.app.DEFINED" />
    <uses-feature name="android.hardware.camera" />
    <application><receiver android:permission="ignored">
        <intent-filter><action name="android.intent.action.BOOT_COMPLETED" /></intent-filter>
    </receiver></application>
</manifest>"""


class EvidenceTest(unittest.TestCase):
    def test_mixed_names_and_sdk_requests(self):
        fields = manifest_fields(etree.fromstring(MIXED_XML))
        self.assertEqual(
            fields["permissions"],
            [
                "android.permission.CAMERA",
                "android.permission.INTERNET",
                "android.permission.SEND_SMS",
            ],
        )
        self.assertEqual(fields["hardware"], ["android.hardware.camera"])
        self.assertEqual(fields["intents"], ["android.intent.action.BOOT_COMPLETED"])
        self.assertEqual(manifest_fields(etree.fromstring("<manifest/>"))["permissions"], [])

    def test_manifest_and_model_use_the_same_permissions(self):
        with patch("core.APK") as parser:
            apk = parser.return_value
            apk.get_android_manifest_xml.return_value = etree.fromstring(MIXED_XML)
            apk.get_all_dex.return_value = []
            apk.get_certificates.return_value = []
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "sample.apk"
                path.write_bytes(sample_apk())
                data = extract(path)
        self.assertEqual(data["features"]["permissions"], data["inputs"]["declared"])
        self.assertIn("android.permission.SEND_SMS", data["inputs"]["declared"])

    def test_network_origins_and_package_observations(self):
        obs = Observations(["lib/arm64-v8a/test.so", "assets/classes.dex"])
        dex = Mock()
        dex.get_classes_names.return_value = ["Lcom/google/firebase/Testing;"] + [
            "Lexample/a;"
        ] * 51
        dex.get_strings.return_value = [
            "https://example.org:8000/session?secret=123",
            "https://user:password@host.example.org/path",
            "https://[2001:db8::2]/",
            "example.net",
            "192.0.2.10",
            "https://host.example.org:invalid",
            "custom.android.Activity",
            "https://[bad/",
        ]
        obs.dex(dex)
        result = obs.finish(["dalvik.system.DexClassLoader.<init>"])
        self.assertEqual(result["domains"], ["example.net", "example.org", "host.example.org"])
        self.assertEqual(
            result["url_origins"],
            ["https://[2001:db8::2]", "https://example.org:8000", "https://host.example.org"],
        )
        self.assertEqual(result["ip_addresses"], ["192.0.2.10", "2001:db8::2"])
        self.assertNotIn("secret", json.dumps(result))
        self.assertEqual(result["sdks"], ["Firebase"])
        self.assertEqual(result["native_libraries"], ["lib/arm64-v8a/test.so"])
        self.assertEqual(len(result["inspection_notes"]), 2)

    def test_review_needs_both_indicators(self):
        features = {
            "declared": ["android.permission.RECEIVE_BOOT_COMPLETED"],
            "intents": [],
            "invoked_methods": [],
        }
        self.assertEqual(review_findings(features), [])
        features["intents"].append("android.intent.action.BOOT_COMPLETED")
        self.assertEqual(len(review_findings(features)), 1)

    def test_signer_unavailable_and_verified(self):
        with patch("apk_evidence.signer_command", return_value=[]):
            self.assertEqual(verify_signing("file.apk"), ("Unavailable", []))
        output = b"Signer #1 certificate SHA-256 digest: " + b"a" * 64 + b"\n"
        with (
            patch("apk_evidence.signer_command", return_value=["apksigner"]),
            patch("apk_evidence.subprocess.run", return_value=Mock(returncode=0, stdout=output)),
        ):
            self.assertEqual(verify_signing("file.apk"), ("Verified", ["a" * 64]))

    def test_broken_checksum_fails_before_parsing(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.apk"
            with ZipFile(path, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"invalid-content")
            path.write_bytes(path.read_bytes().replace(b"invalid-content", b"altered-content"))
            with self.assertRaisesRegex(ValueError, "CRC"):
                extract(path)


class QueueTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test",
                "WORK_DIR": self.tmp.name,
                "RATELIMIT_ENABLED": False,
                "SQLALCHEMY_DATABASE_URI": "sqlite:///"
                + (Path(self.tmp.name) / "test.db").as_posix(),
            }
        )
        self.queue = self.app.extensions["scan_queue"]
        self.addCleanup(self.shutdown)
        with self.app.app_context():
            for name in ("first", "second"):
                user = User(username=name)
                user.set_password("test-pass")
                db.session.add(user)
            db.session.commit()
        self.client, self.token = self.login("first")
        self.sample = sample_apk()

    def shutdown(self):
        self.queue.executor.shutdown(wait=True)
        with self.app.app_context():
            db.engine.dispose()

    def login(self, name):
        client = self.app.test_client()

        def token(path):
            return re.search(rb'name="csrf-token"\s+content="([^"]+)"', client.get(path).data)[
                1
            ].decode()

        client.post(
            "/login", data={"_csrf": token("/login"), "username": name, "password": "test-pass"}
        )
        return client, token("/")

    def submit(self, name="one.apk", raw=None):
        return self.client.post(
            "/upload",
            data={
                "apk": (io.BytesIO(self.sample if raw is None else raw), name),
                "view": "queue",
                "_csrf": self.token,
            },
        )

    def result(self, response):
        self.assertEqual(response.status_code, 202)
        url = response.json["status_url"]
        deadline = time.monotonic() + 18
        while time.monotonic() < deadline:
            status = self.client.get(url).json
            if status["state"] in ("done", "failed"):
                return status
            time.sleep(0.05)
        self.fail("Scan did not finish")

    def test_search_comparison_and_owner_scoped_cache(self):
        first = self.submit()
        done = self.result(first)
        self.assertFalse(done["cached"])
        self.assertEqual(done["state"], "done")
        with patch("analyzer.storage.parse", side_effect=AssertionError("Cache miss")):
            second = self.result(self.submit("renamed.apk"))
        self.assertTrue(second["cached"])
        self.assertNotEqual(done["id"], second["id"])
        with self.app.app_context():
            scan = db.session.get(Scan, done["id"])
            package = scan.features["app_info"]["package_name"]
            sha = scan.sha256
            self.assertEqual(scan.features["archive_integrity"], "ZIP checksums passed")
        for name in [package, sha[:10], "RENAMED"]:
            self.assertIn(b"renamed.apk", self.client.get("/", query_string={"q": name}).data)
        self.assertNotIn(b"renamed.apk", self.client.get("/?q=unrelated").data)
        url = f"/compare?base={done['id']}&target={second['id']}"
        self.assertIn(b"No differences", self.client.get(url).data)
        self.assertEqual(self.client.get("/compare?base=1&target=1").status_code, 400)
        other, _ = self.login("second")
        self.assertEqual(other.get(first.json["status_url"]).status_code, 404)
        self.assertEqual(other.get(url).status_code, 404)
        self.assertEqual(self.client.post("/clear", data={"_csrf": self.token}).status_code, 200)
        self.assertEqual(self.client.get(first.json["status_url"]).status_code, 404)

    def test_old_scan_displays_recovered_permissions_without_mutating_history(self):
        with self.app.app_context():
            user = User.query.filter_by(username="first").one()
            db.session.add(
                Scan(
                    user_id=user.id,
                    filename="mixed.apk",
                    file_size=100,
                    prediction_value=0,
                    model_name="previous",
                    extractor_version="static-apk-v6-botnet",
                    manifest=MIXED_XML,
                    features={
                        "permissions": [],
                        "app_info": {},
                        "certificate": {},
                        "api_calls": [],
                        "framework_calls": [],
                    },
                )
            )
            db.session.commit()
        response = self.client.get("/analysis?id=1")
        self.assertIn(b"Requested permissions (3)", response.data)
        self.assertIn(b"android.permission.INTERNET", response.data)
        self.assertIn(b"recovered", response.data)
        self.assertIn(b"No botnet match", response.data)
        review = self.client.get("/api/privacy_score?id=1").json["privacy_analysis"]
        self.assertEqual({item["id"] for item in review["findings"]}, {"send_sms", "camera"})
        self.assertTrue(any("predates" in note for note in review["limitations"]))
        self.assertIn(
            b"Caller details and bytecode coverage were unavailable",
            self.client.get("/explore?id=1").data,
        )
        self.assertTrue(self.client.get("/api/generate_pdf?id=1").data.startswith(b"%PDF"))
        with self.app.app_context():
            self.assertEqual(db.session.get(Scan, 1).features["permissions"], [])

    def test_partial_report_requires_a_complete_scan_for_a_verdict(self):
        sample = io.BytesIO(self.sample)
        with ZipFile(sample, "a") as archive:
            archive.writestr("classes2.dex", b"unreadable")
        done = self.result(self.submit(raw=sample.getvalue()))
        self.assertEqual(done["state"], "done")
        self.assertIn(b"Only part of the bytecode", self.client.get("/analysis?id=1").data)
        self.assertIn(b"unreadable", self.client.get("/explore?id=1").data)
        self.assertTrue(
            self.client.get("/api/privacy_score?id=1").json["privacy_analysis"]["coverage"][
                "incomplete"
            ]
        )
        self.assertEqual(self.client.get("/api/predict?id=1").json[0]["Prediction"], "Inconclusive")
        self.assertTrue(self.client.get("/api/generate_pdf?id=1").data.startswith(b"%PDF"))

    def test_failure_releases_slot_and_cleanup(self):
        self.queue.capacity = 1
        started, release = Event(), Event()

        def hold(*args):
            started.set()
            release.wait(8)
            raise ValueError("internal message")

        with patch("analyzer.storage.parse", side_effect=hold):
            job = self.submit()
            try:
                self.assertTrue(started.wait(3))
                self.assertEqual(self.submit().status_code, 503)
                self.assertEqual(
                    self.client.post("/clear", data={"_csrf": self.token}).status_code, 409
                )
            finally:
                release.set()
            failed = self.result(job)
            self.assertEqual(failed["state"], "failed")
            self.assertNotIn("internal", failed["error"])
        self.assertEqual(self.result(self.submit(raw=b"bad"))["state"], "failed")
        self.assertEqual(self.result(self.submit())["state"], "done")
        self.assertFalse([p for p in Path(self.tmp.name).iterdir() if p.is_dir()])
