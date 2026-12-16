import hashlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path

from analyzer import ROOT, create_app
from analyzer.model import BotnetModel
from database import Scan, db
from privacy_engine import PRIVACY_CALLS, VERSION, assess_privacy
from tests.fixtures import archive, sample_apk


class WorkspaceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test",
                "RATELIMIT_ENABLED": False,
                "SQLALCHEMY_DATABASE_URI": "sqlite://",
                "WORK_DIR": self.temp.name,
            }
        )
        self.client = self.app.test_client()

    def account(self, name):
        token = self.token("/register")
        response = self.client.post(
            "/register",
            data={
                "username": name,
                "password": "test-pass",
                "confirm_password": "test-pass",
                "_csrf": token,
            },
        )
        self.assertEqual(response.status_code, 302)
        response = self.client.post(
            "/login",
            data={"username": name, "password": "test-pass", "_csrf": self.token("/login")},
        )
        self.assertEqual(response.status_code, 302)
        return self.token("/")

    def token(self, path):
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200, response.data[:300])
        return re.search(rb'name="csrf-token"\s+content="([^"]+)"', response.data)[1].decode()

    def upload(self, data, token, name="sample.apk"):
        return self.client.post("/upload", data={"apk": (io.BytesIO(data), name), "_csrf": token})

    def test_upload_to_report_and_account_boundaries(self):
        token = self.account("researcher")
        raw = sample_apk()
        first = self.upload(raw, token)
        self.assertEqual(first.status_code, 200, first.data)
        key = first.json["id"]
        self.assertEqual(hashlib.sha256(raw).hexdigest(), first.json["sha256"])
        self.assertIn("package_name", first.json["features"]["app_info"])
        self.assertIsNone(first.json["features"]["botnet_assessment"]["value"])
        stats = self.client.get("/api/statistics").json
        self.assertEqual(stats["botnet_inconclusive"], 1)
        self.assertEqual(stats["benign"], 0)
        self.assertEqual(stats["with_predictions"], 0)
        self.assertTrue(set(first.json["features"]["api_calls"]) <= PRIVACY_CALLS)
        self.assertEqual(self.client.get("/model").status_code, 404)
        self.assertEqual(first.json["analysis_url"], f"/analysis?id={key}")
        dashboard = self.client.get("/").data
        result = self.client.get(first.json["analysis_url"]).data
        self.assertIn(b"Recent scans", dashboard)
        self.assertIn(b"Botnet screening", result)
        self.assertIn(b"Inconclusive", result)
        self.assertIn(b"API calls", result)
        label = self.client.get(f"/api/predict?id={key}").json[0]["Prediction"]
        self.assertIn(f"<strong>{label}</strong>".encode(), result)
        self.assertEqual(self.client.get(f"/predict?id={key}").data, result)
        for term in (b"Model evaluation", b"TreeSHAP", b"threshold", b"Workspace summary"):
            self.assertNotIn(term, dashboard + result)
        for view, expected in (("link", 200), ("analysis", 303)):
            response = self.client.post(
                "/upload",
                data={"apk": (io.BytesIO(raw), "sample.apk"), "_csrf": token, "view": view},
            )
            self.assertEqual(response.status_code, expected)
            if view == "link":
                self.assertEqual(response.json, {"analysis_url": first.json["analysis_url"]})
            else:
                self.assertEqual(response.location, first.json["analysis_url"])
        self.assertGreater(self.client.get("/feature_analysis").json["api_calls_count"], 0)
        self.assertEqual(self.upload(raw, token).json["id"], key)
        self.assertEqual(self.upload(b"invalid", token).status_code, 422)
        # A ZIP permits a trailing comment. Same display name, different bytes.
        second = self.upload(raw + b"\x00", token)
        self.assertEqual(second.status_code, 200, second.data)
        self.assertNotEqual(second.json["id"], key)
        for path in (
            "/analysis",
            "/predict",
            "/explore",
            "/privacy_score",
            "/view_manifest",
            "/api/privacy_score",
        ):
            self.assertEqual(self.client.get(f"{path}?id={key}").status_code, 200, path)
        report = self.client.get(f"/api/privacy_score?id={key}").json["privacy_analysis"]
        self.assertEqual(report["version"], VERSION)
        self.assertIn("findings", report)
        self.assertNotIn("overall_score", report)
        self.assertIn(b"manifest", self.client.get(f"/download_manifest?id={key}").data)
        self.assertTrue(self.client.get(f"/api/generate_pdf?id={key}").data.startswith(b"%PDF"))
        self.assertEqual(len(self.client.get("/api/predict?apk_names=sample.apk").json), 2)
        self.assertIn(b"sample.apk", self.client.get("/download").data)
        for path in ("/feature_analysis", "/feature_importance"):
            self.assertEqual(self.client.get(path).status_code, 200)
        self.assertEqual(self.client.post("/clear").status_code, 400)
        self.client.post("/logout", data={"_csrf": token})
        other = self.account("second")
        for path in (
            "/analysis",
            "/predict",
            "/explore",
            "/api/privacy_score",
            "/api/generate_pdf",
            "/download_manifest",
        ):
            self.assertEqual(self.client.get(f"{path}?id={key}").status_code, 404)
        self.assertEqual(self.client.get("/api/predict?apk_names=sample.apk").json, [])
        self.client.post("/clear", data={"_csrf": other})
        self.assertEqual(self.client.get("/api/statistics").json["total_analyzed"], 0)
        self.client.post("/logout", data={"_csrf": other})
        self.client.post(
            "/login",
            data={"username": "researcher", "password": "test-pass", "_csrf": self.token("/login")},
        )
        self.assertEqual(self.client.get("/api/statistics").json["total_analyzed"], 2)
        self.assertEqual(list(Path(self.temp.name).iterdir()), [])

    def test_grouped_and_relabelled_packages(self):
        token = self.account("modules")
        parts = {"base.apk": sample_apk(), "feature.apk": sample_apk("feature")}

        def upload_set(group):
            return self.client.post(
                "/upload",
                data={
                    "apk": [(io.BytesIO(data), name) for name, data in parts.items()],
                    "group": group,
                    "_csrf": token,
                },
            )

        self.assertEqual(upload_set("").status_code, 400)
        grouped = upload_set("splits")
        self.assertEqual(grouped.status_code, 200)
        self.assertEqual(grouped.json["features"]["modules"], ["base", "feature"])
        self.assertEqual(upload_set("splits").json["id"], grouped.json["id"])
        data = archive(parts)
        for extension in ("apkm", "xapk"):
            report = self.upload(data, token, "test." + extension).json
            self.assertEqual(report["features"]["package_format"], extension.upper())
            self.assertIn(
                extension.upper().encode(),
                self.client.get(f"/download_manifest?id={report['id']}").data,
            )
            self.assertEqual(
                self.client.get(f"/explore?view=architecture&id={report['id']}").status_code, 200
            )
        invalid = self.upload(archive({"part.apk": parts["feature.apk"]}), token, "missing.apks")
        self.assertEqual(invalid.status_code, 422)
        self.assertIn("base APK", invalid.json["error"])
        self.assertEqual(list(Path(self.temp.name).iterdir()), [])

    def test_validation_and_size_limit(self):
        self.assertEqual(self.client.get("/analysis").status_code, 302)
        token = self.account("small")
        self.assertIn(b"Up to 600 MiB", self.client.get("/").data)
        self.assertEqual(self.app.config["MAX_APK_BYTES"], 600 * 1024**2)
        self.assertGreater(self.app.config["MAX_CONTENT_LENGTH"], self.app.config["MAX_APK_BYTES"])
        self.app.config["MAX_APK_BYTES"] = 4
        self.assertEqual(self.upload(b"12345", token).status_code, 413)
        self.assertEqual(self.upload(b"", token).status_code, 400)
        self.assertEqual(self.upload(b"abc", token, "notes.txt").status_code, 400)
        self.assertEqual(self.client.get("/api/statistics").json["total_analyzed"], 0)

    def test_privacy_rules_are_independent_of_the_classifier(self):
        result = assess_privacy(
            {
                "permissions": ["android.permission.READ_SMS"],
                "framework_calls": ["android.telephony.TelephonyManager.getDeviceId"],
                "botnet_assessment": {"value": 1},
            }
        )
        self.assertEqual(result["risk_features_found"], 2)
        self.assertEqual(
            {entry["id"]: entry["evidence"] for entry in result["findings"]},
            {"messages": "Permission only", "identifiers": "API reference only"},
        )

    def test_model_input_contract(self):
        model = self.app.extensions["botnet_model"]
        self.assertEqual(len(model.names), 127)
        sig, call = next(iter(model.sensitive_signatures.items()))
        features = {
            "declared": ["vendor.permission.INTERNET"],
            "intents": [],
            "invoked_methods": [],
            "invoked_signatures": [],
        }
        self.assertIsNone(model.assess(features)["value"])
        features.update(
            declared=["android.permission.INTERNET"],
            intents=["android.intent.action.BOOT_COMPLETED"],
            invoked_methods=["java.lang.Runtime.exec"],
            invoked_signatures=[sig],
        )
        assessment = model.assess(features)
        self.assertEqual(assessment["matched"], {"Permissions": 1, "Intents": 1, "API calls": 2})
        self.assertIn(call, assessment["api_references"])
        self.assertIn(assessment["value"], (0, 1))
        artifact = json.loads((ROOT / "research" / "botnet_model.json").read_text())
        artifact["feature_names"].reverse()
        wrong = Path(self.temp.name) / "reordered.json"
        wrong.write_text(json.dumps(artifact))
        with self.assertRaisesRegex(ValueError, "order"):
            BotnetModel(wrong)

    def test_forest_averages_leaf_probabilities_and_rejects_invalid_splits(self):
        model = self.app.extensions["botnet_model"]
        self.assertIn("Random Forest", model.version)
        self.assertEqual(len(model.trees), 150)
        artifact = json.loads((ROOT / "research" / "botnet_model.json").read_text())
        artifact["trees"] = [[0, 0.0, 1.0], [1, 0.25, 0.75]]
        path = Path(self.temp.name) / "forest.json"
        path.write_text(json.dumps(artifact))
        small = BotnetModel(path)
        row = [0] * len(small.names)
        self.assertEqual(small.score(row), 0.125)
        row[0] = 1
        self.assertEqual(small.score(row), 0.625)
        row[1] = 1
        self.assertEqual(small.score(row), 0.875)
        artifact["trees"][0][0] = len(row)
        path.write_text(json.dumps(artifact))
        with self.assertRaisesRegex(ValueError, "forest node"):
            BotnetModel(path)

    def test_botnet_and_malware_records_keep_distinct_meanings(self):
        from database import BOTNET_VERSION

        self.account("mixed")
        with self.app.app_context():
            for version, value in (
                ("static-apk-v4", 1),
                ("static-apk-v4", 0),
                (BOTNET_VERSION, 1),
                (BOTNET_VERSION, 0),
            ):
                db.session.add(
                    Scan(
                        user_id=1,
                        filename=f"example{value}.apk",
                        file_size=10,
                        model_name="snapshot",
                        prediction_value=value,
                        extractor_version=version,
                        features={
                            "permissions": [],
                            "api_calls": [],
                            "app_info": {},
                            "certificate": {},
                        },
                    )
                )
            db.session.commit()
        rows = self.client.get("/api/predict").json
        self.assertEqual(
            [r["Prediction"] for r in rows],
            ["No botnet match", "Possible botnet", "Benign", "Malware"],
        )
        stats = self.client.get("/api/statistics").json
        self.assertEqual(stats["botnet_flagged"], 1)
        self.assertEqual(stats["malware_detected"], 1)
        self.assertEqual(stats["botnet_no_match"], 1)
        self.assertEqual(stats["benign"], 1)
        self.assertIn(b"Malware scan", self.client.get("/analysis?id=1").data)
        self.assertIn(b"Possible botnet", self.client.get("/analysis?id=3").data)
        self.assertIn(b"No botnet match", self.client.get("/download").data)

    def test_archived_predictions_keep_their_original_meaning(self):
        self.account("historian")
        with self.app.app_context():
            db.session.add(
                Scan(
                    user_id=1,
                    filename="old.apk",
                    file_size=100,
                    model_name="Permission logistic regression v1",
                    prediction_value=1,
                    extractor_version="static-apk-v1",
                    features={
                        "permissions": [],
                        "api_calls": [],
                        "app_info": {},
                        "certificate": {},
                    },
                )
            )
            db.session.commit()
        stats = self.client.get("/api/statistics").json
        self.assertEqual(stats["malware_detected"], 0)
        self.assertEqual(stats["total_analyzed"], 1)
        self.assertIn(b"Botnet Detected (archived)", self.client.get("/predict?id=1").data)
        self.assertNotIn(b"TreeSHAP", self.client.get("/predict?id=1").data)
        self.assertIn(b"archived", self.client.get("/download").data)
        self.assertTrue(self.client.get("/api/generate_pdf?id=1").data.startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
