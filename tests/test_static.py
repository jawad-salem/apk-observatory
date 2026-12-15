"""Checks for the link between Android bytecode and classifier inputs."""

import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from analyzer.model import matched_tokens
from core import code_features


def method(owner, name, *instructions):
    return SimpleNamespace(
        get_class_name=lambda: owner,
        get_name=lambda: name,
        get_descriptor=lambda: "()V",
        get_instructions=lambda: instructions,
    )


def instruction(opcode, index):
    return SimpleNamespace(get_op_value=lambda: opcode, get_ref_kind=lambda: index, BBBB=index)


class StaticExtractionTest(unittest.TestCase):
    def test_dex_local_indices_and_unused_references(self):
        first, second = Mock(), Mock()
        first.get_encoded_methods.return_value = [
            method("Lexample/A;", "run", instruction(0x6E, 0), instruction(0x1A, 1))
        ]
        first.get_methods.return_value = [
            method("Landroid/location/LocationManager;", "getLastKnownLocation"),
            method("Landroid/telephony/TelephonyManager;", "getDeviceId"),
        ]
        second.get_encoded_methods.return_value = [
            method("Lexample/B;", "run", instruction(0x74, 0), instruction(0xFB, 1))
        ]
        second.get_methods.return_value = [
            method("Ljava/lang/Runtime;", "exec"),
            method("Ljava/lang/invoke/MethodHandle;", "invokeExact"),
        ]
        apk = Mock()
        apk.get_all_dex.return_value = [first, second]
        with patch("core.DEX", side_effect=lambda dex, using_api: dex):
            _, calls, signatures = code_features(apk)
        self.assertIn("Landroid/location/LocationManager;->getLastKnownLocation()V", signatures)
        self.assertNotIn("Landroid/telephony/TelephonyManager;->getDeviceId()V", signatures)
        self.assertEqual(
            calls,
            [
                "android.location.LocationManager.getLastKnownLocation",
                "java.lang.Runtime.exec",
                "java.lang.invoke.MethodHandle.invokeExact",
            ],
        )

    def test_permission_and_api_indicators_are_independent(self):
        names = [
            "RequestedPermissionList_android.permission.READ_PHONE_STATE",
            "SuspiciousApiList_Landroid/telephony/TelephonyManager.getDeviceId",
        ]
        features = {
            "declared": ["vendor.permission.READ_PHONE_STATE"],
            "intents": [],
            "invoked_methods": ["android.telephony.TelephonyManager.getDeviceId"],
            "invoked_signatures": [],
        }
        self.assertEqual(matched_tokens(features, names, {}), names[1:])
        features["declared"] = ["android.permission.READ_PHONE_STATE"]
        self.assertEqual(matched_tokens(features, names, {}), names)

    def test_overloads_and_signature_filter(self):
        dex = Mock()
        dex.get_encoded_methods.return_value = [
            method("Lexample/B;", "run", instruction(0x74, 0), instruction(0x6E, 1))
        ]
        target = method("Landroid/example/Api;", "read")
        target.get_descriptor = lambda: "(I Ljava/lang/String;)V"
        dex.get_methods.return_value = [target, method("Lexample/C;", "unused")]
        apk = Mock()
        apk.get_all_dex.return_value = [dex]
        exact = "Landroid/example/Api;->read(ILjava/lang/String;)V"
        with patch("core.DEX", side_effect=lambda dex, using_api: dex):
            _, calls, signatures = code_features(apk, {exact})
        self.assertEqual(signatures, [exact])
        name = "android.example.Api.read"
        token = "SensitiveApiList_" + name
        features = {
            "intents": [],
            "declared": [],
            "invoked_methods": calls,
            "invoked_signatures": signatures,
        }
        self.assertEqual(matched_tokens(features, [token], {exact: name}), [token])
        wrong = "Landroid/example/Api;->read()V"
        self.assertEqual(matched_tokens(features, [token], {wrong: name}), [])
