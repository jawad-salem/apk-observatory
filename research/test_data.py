"""Check that the bundled model reproduces its reference decisions."""

import unittest

import numpy as np

from analyzer.model import BotnetModel, api_name, matched_tokens
from research.train import MAX_FPR, OUTPUT, exported_scores, inputs


class DatasetTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.names, cls.signatures, cls.x, cls.y, cls.benign = inputs()
        cls.model = BotnetModel(OUTPUT)

    def test_feature_contract(self):
        self.assertEqual(self.names, self.model.names)
        self.assertEqual(self.signatures, self.model.sensitive_signatures)
        self.assertEqual(self.x.shape, (5868, 127))
        self.assertEqual(int(self.y.sum()), 1927)
        self.assertTrue(self.x.any(axis=1).all())
        self.assertEqual(self.benign[2024].shape, (54595, 127))
        self.assertEqual(self.benign[2025].shape, (47699, 127))

    def test_reference_alarm_counts(self):
        for year, rows in self.benign.items():
            flags = exported_scores(self.model, rows) >= self.model.threshold
            if year == 2024:
                self.assertLessEqual(flags.mean(), MAX_FPR)
            else:
                self.assertEqual(int(flags.sum()), 197)

    def test_each_historical_pattern_round_trips_through_scanner(self):
        patterns = np.unique(self.x, axis=0)
        scores = exported_scores(self.model, patterns)
        self.assertTrue((scores >= self.model.threshold).any())
        self.assertTrue((scores < self.model.threshold).any())
        signature = {name: sig for sig, name in self.signatures.items()}
        for row, score in zip(patterns, scores, strict=True):
            active = [name for name, value in zip(self.names, row, strict=True) if value]
            features = {
                "declared": [],
                "intents": [],
                "invoked_methods": [],
                "invoked_signatures": [],
            }
            for name in active:
                kind, token = name.split("_", 1)
                if kind == "RequestedPermissionList":
                    features["declared"].append(token)
                elif kind == "IntentFilterList":
                    features["intents"].append(token)
                elif kind == "SuspiciousApiList":
                    features["invoked_methods"].append(api_name(token))
                else:
                    features["invoked_signatures"].append(signature[token])
            self.assertEqual(matched_tokens(features, self.names, self.signatures), active)
            self.assertEqual(
                self.model.assess(features)["value"], int(score >= self.model.threshold)
            )
