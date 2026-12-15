"""Regression tests for the evidence behind each privacy finding."""

import unittest
from unittest.mock import Mock, patch

from apk_evidence import Observations
from core import code_features
from privacy_engine import assess_privacy


def report(**features):
    return assess_privacy(
        {"permissions": [], "framework_calls": [], "sdks": [], "url_origins": [], **features}
    )


class PrivacyTest(unittest.TestCase):
    def test_ignore_unrelated_and_ambiguous_names(self):
        data = report(
            permissions=["vendor.permission.CAMERA", "android.permission.VIBRATE"],
            framework_calls=[
                "android.media.MediaRecorder.start",
                "vendor.Camera.open",
                "javax.crypto.Cipher.doFinal",
                "java.lang.reflect.Method.invoke",
            ],
            api_calls=["Camera.open", "TelephonyManager.getDeviceId"],
        )
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["privacy_level"], "No sensitive matches")
        self.assertEqual(assess_privacy({})["privacy_level"], "Limited evidence")

    def test_deduplicate_and_group_related_evidence(self):
        api = "android.location.LocationManager.getLastKnownLocation"
        data = report(
            permissions=[
                "android.permission.ACCESS_BACKGROUND_LOCATION",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.BLUETOOTH_SCAN",
                "android.permission.READ_MEDIA_IMAGES",
            ],
            framework_calls=[api],
            api_calls=[api],
            app_info={"target_sdk": 35},
        )
        location, media, nearby = data["findings"]
        self.assertEqual(location["id"], "location")
        self.assertEqual(location["evidence"], "Permission + API")
        self.assertEqual(location["apis"], [api])
        self.assertEqual(len(location["permissions"]), 2)
        self.assertEqual(media["id"], "media")
        self.assertIn("selects", media["notes"][0])
        self.assertEqual(nearby["permissions"][0]["scope"], "API 31 and later")

    def test_multiple_permission_declarations_retain_separate_ranges(self):
        manifest = """<manifest xmlns:android="http://schemas.android.com/apk/res/android">
          <uses-permission name="android.permission.CAMERA" maxSdkVersion="21"/>
          <uses-permission-sdk-23 android:name="android.permission.CAMERA" android:maxSdkVersion="26"/>
          <uses-permission-sdk-m name="android.permission.CAMERA" maxSdkVersion="26"/>
          <permission name="android.permission.READ_SMS"/>
        </manifest>"""
        data = assess_privacy({"app_info": {"min_sdk": "19", "target_sdk": 35}}, manifest)
        (finding,) = data["findings"]
        self.assertEqual(finding["permissions"][0]["scope"], "API 19–21 or API 23–26")

    def test_health_connect_can_apply_before_android_14(self):
        data = assess_privacy(
            {"app_info": {"min_sdk": 30}},
            '<manifest><uses-permission name="android.permission.health.READ_STEPS" maxSdkVersion="33"/></manifest>',
        )
        (finding,) = data["findings"]
        self.assertEqual(finding["evidence"], "Permission only")
        self.assertIn("Health Connect", finding["notes"][0])

    def test_retired_storage_permissions(self):
        values = [
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
        ]
        restricted = report(permissions=values, app_info={"min_sdk": 33, "target_sdk": 35})
        self.assertEqual(restricted["privacy_level"], "Review context")
        self.assertEqual(restricted["findings"][0]["evidence"], "Version restricted")
        active = report(permissions=values, app_info={"min_sdk": 28, "target_sdk": 35})
        self.assertEqual(
            [p["scope"] for p in active["findings"][0]["permissions"]], ["API 28–32", "API 28–29"]
        )

    def test_expired_request_does_not_promote_call(self):
        data = assess_privacy(
            {"app_info": {"min_sdk": 29}, "framework_calls": ["android.hardware.Camera.open"]},
            '<manifest><uses-permission name="android.permission.CAMERA" maxSdkVersion="28"/></manifest>',
        )
        (finding,) = data["findings"]
        self.assertFalse(finding["permissions"][0]["applicable"])
        self.assertEqual(finding["evidence"], "API reference only")

    def test_context_requires_specific_signatures(self):
        self.assertEqual(report(sdks=["Firebase", "Google Play services"])["sdk_findings"], [])
        dex = Mock()
        dex.get_classes_names.return_value = [
            "Lcom/google/firebase/analytics/FirebaseAnalytics;",
            "Lcom/google/android/gms/ads/identifier/AdvertisingIdClient;",
        ]
        dex.get_strings.return_value = ["https://example.org/path"]
        observations = Observations([])
        observations.dex(dex)
        data = report(permissions=["android.permission.INTERNET"], **observations.finish([]))
        self.assertEqual(
            data["sdk_findings"], [{"name": "Firebase Analytics", "purpose": "Analytics"}]
        )
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["network"]["origins"], ["https://example.org"])
        self.assertTrue(data["network"]["internet_requested"])
        self.assertIn("do not establish", data["network"]["description"])

    @patch("core.DEX")
    def test_non_framework_location_call_kept_separate_from_model(self, dex):
        apk = Mock()
        apk.get_all_dex.return_value = [b"dex"]
        instruction = Mock()
        instruction.get_op_value.return_value = 0x6E
        instruction.get_ref_kind.return_value = 0
        method = Mock()
        method.get_instructions.return_value = [instruction]
        target = Mock()
        target.get_class_name.return_value = (
            "Lcom/google/android/gms/location/FusedLocationProviderClient;"
        )
        target.get_name.return_value = "getLastLocation"
        target.get_descriptor.return_value = "()V"
        dex.return_value.get_encoded_methods.return_value = [method]
        dex.return_value.get_methods.return_value = [target]
        calls, framework, signatures = code_features(apk, vocabulary=set())
        self.assertEqual(framework, [])
        self.assertEqual(signatures, [])
        self.assertEqual(report(api_calls=calls)["findings"][0]["id"], "location")
