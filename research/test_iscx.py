"""Offline checks for the historical botnet benchmark's feature projection."""

import unittest

import numpy as np

from analyzer.model import matched_tokens
from research.iscx import shared_columns
from research.train import cutoff


class ProjectionTest(unittest.TestCase):
    def test_uses_table_order_for_apk_and_reference_rows(self):
        fields = (
            ["INTERNET"]
            + ["unknown"] * 129
            + [
                "android.intent.action.SEND",
                "SEND",
                "TelephonyManager.*getDeviceId",
                "Runtime.*exec",
            ]
        )
        reference = [
            "SuspiciousApiList_Ljava/lang/Runtime;->exec",
            "IntentFilterList_android.intent.action.SEND",
            "RequestedPermissionList_android.permission.INTERNET",
            "SuspiciousApiList_Landroid/telephony/TelephonyManager.getDeviceId",
        ]
        left, right, names = shared_columns(fields, reference)
        self.assertEqual(left, [0, 130, 132, 133])
        self.assertEqual(right, [2, 1, 3, 0])
        inputs = {"invoked_signatures": []}
        inputs.update(
            declared=["android.permission.INTERNET"],
            intents=["android.intent.action.SENDTO"],
            invoked_methods=[
                "android.telephony.TelephonyManager.getDeviceId",
                "custom.Runtime.exec",
            ],
            domains=[],
        )
        self.assertEqual(matched_tokens(inputs, names, {}), [names[0], names[2]])
        inputs.update(declared=[], intents=[], invoked_methods=[])
        self.assertFalse(matched_tokens(inputs, names, {}))

    def test_cutoff_respects_ties(self):
        scores = np.array([0.1] * 497 + [0.8, 0.8, 0.9])
        self.assertEqual((scores >= cutoff(scores)).sum(), 1)
        self.assertEqual(cutoff(np.array([0.1, 0.2])), 0.5)
        with self.assertRaises(ValueError):
            cutoff(np.array([0.1, np.nan]))

    def test_rejects_duplicate_mappings(self):
        with self.assertRaises(ValueError):
            shared_columns(
                ["INTERNET", "INTERNET"], ["RequestedPermissionList_android.permission.INTERNET"]
            )
