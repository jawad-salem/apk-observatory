"""Regression checks for bytecode attribution, data paths and missing coverage."""

import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from analyzer import ROOT
from analyzer.comparison import changes
from analyzer.model import BotnetModel
from apk_evidence import Observations
from code_review import CodeReview, direct_uses, origin
from core import code_features
from privacy_engine import assess_privacy
from tests.test_static import instruction, method

SOURCE = "android.telephony.SmsMessage.getMessageBody"
SINK = "android.os.Bundle.putString"
PROTO = "(Ljava/lang/String;Ljava/lang/String;)V"


def operation(op, *operands, **fields):
    return SimpleNamespace(
        get_op_value=lambda: op, get_operands=lambda: [(0, value) for value in operands], **fields
    )


def bundle(register=2):
    return operation(0x6E, get_ref_kind=lambda: 1, A=3, C=0, D=1, E=register)


def code(owner="Lorg/example/Inbox;", api="getMessageBody"):
    dex = Mock()
    dex.get_classes_names.return_value = [owner]
    dex.get_strings.return_value = []
    dex.get_encoded_methods.return_value = [
        method(owner, "preview", instruction(0x6E, 0), operation(0x0C, AA=2), bundle())
    ]
    target = method("Landroid/os/Bundle;", "putString")
    target.get_descriptor = lambda: PROTO
    source = method("Landroid/telephony/SmsMessage;", api)
    source.get_descriptor = lambda: "()Ljava/lang/String;"
    dex.get_methods.return_value = [source, target]
    return dex


class ReviewTest(unittest.TestCase):
    def test_forward_argument_to_helper_in_another_class(self):
        review = CodeReview("org.example", [])
        review.begin("classes.dex")
        caller = method("Lorg/example/Activity;", "show")
        helper = method("Lorg/example/Preview;", "save")
        helper.get_descriptor = lambda: "(Ljava/lang/String;)V"
        targets = {0: ("org.example.Preview.save", helper.get_descriptor()), 1: (SINK, PROTO)}
        call = operation(0x71, A=1, C=5, get_ref_kind=lambda: 0)
        review.record(caller, SOURCE, [operation(0x0C, AA=5), call], 0, targets)
        review.begin("classes2.dex")
        frame = SimpleNamespace(get_ins_size=lambda: 1, get_registers_size=lambda: 3)
        review.links.summarize(helper, frame, [bundle(2)], targets, [])
        (flow,) = review.finish()["flows"]
        self.assertEqual(flow["via"], ["org.example.Preview.save(Ljava/lang/String;)V"])
        self.assertEqual(flow["destination"], SINK)

    def test_interprocedural_returns_are_overload_specific(self):
        review = CodeReview("org.example", [])
        review.begin("classes.dex")
        read = method("Lorg/example/Preview;", "read")
        read.get_descriptor = lambda: "()Ljava/lang/String;"
        review.record(read, SOURCE, [operation(0x0C, AA=5), operation(0x11, AA=5)], 0, {})
        instructions = [operation(0x0C, AA=2), bundle()]
        for name, proto in (("positive", "()"), ("otherOverload", "(I)")):
            review.links.summarize(
                method("Lorg/example/Activity;", name),
                None,
                instructions,
                {1: (SINK, PROTO)},
                [(0, "org.example.Preview.read" + proto + "Ljava/lang/String;")],
            )
        (flow,) = review.finish()["flows"]
        self.assertEqual(flow["via"], ["org.example.Activity.positive()V"])

    def test_caller_attribution_does_not_reclassify_an_app(self):
        model = BotnetModel(ROOT / "research/botnet_model.json")
        api = "java.lang.Runtime.exec"
        inputs = {"declared": [], "intents": [], "invoked_methods": [api], "invoked_signatures": []}
        baseline = model.assess(inputs)
        for kinds, scope in (
            (["sdk"], "library"),
            (["app", "sdk"], "mixed"),
            (["unknown"], "uncertain"),
            ([], "uncertain"),
        ):
            callers = [{"kind": k, "origin": k} for k in kinds]
            report = model.review(
                {"inputs": inputs, "features": {"indicator_callers": {api: callers}}}
            )
            self.assertEqual(report["value"], baseline["value"])
            self.assertEqual(report["caller_scope"], scope)

    def test_packages_have_boundaries_and_specific_sdks_win(self):
        self.assertEqual(origin("Lorg/example/Foo;", "org.example")[0], "app")
        self.assertEqual(origin("Lorg/example2/Foo;", "org.example")[0], "unknown")
        self.assertEqual(
            origin("Lcom/google/firebase/analytics/Event;", "org.example"),
            ("sdk", "Firebase Analytics"),
        )
        self.assertEqual(
            origin("Lorg/acra/collector/DeviceIdCollector;", "org.example"), ("sdk", "ACRA")
        )

    def test_copies_overwrites_jumps_overloads_and_range(self):
        result = operation(0x0C, AA=2)
        targets = {1: (SINK, PROTO)}
        move = operation(0x07, 4, 2)
        overwrite = operation(0x1A, 2)
        self.assertEqual(
            list(direct_uses([result, move, overwrite, bundle(4)], 0, targets)), [(SINK, "Bundle")]
        )
        ranged = operation(0x74, CCCC=0, AA=3, get_ref_kind=lambda: 1)
        self.assertEqual(list(direct_uses([result, ranged], 0, targets)), [(SINK, "Bundle")])
        for sequence in (
            [result, overwrite, bundle()],
            [result, operation(0x28), bundle()],
            [result, bundle(3)],
            [bundle()],
            [result, operation(0x07, 2, 1), bundle()],
        ):
            self.assertEqual(list(direct_uses(sequence, 0, targets)), [])
        self.assertEqual(list(direct_uses([result, bundle()], 0, {1: (SINK, "(I)V")})), [])

    def inspect(self, *dexes):
        review = CodeReview(
            "org.example",
            ["lib/arm64-v8a/libdemo.so", "assets/plugin.so"],
            {"receivers": ["org.example.Inbox"]},
        )
        names = [f"classes{i + 1}.dex" if i else "classes.dex" for i in range(len(dexes))]
        with patch("core.DEX", side_effect=dexes):
            calls, _, _ = code_features(Mock(), set(), Observations([]), review, names)
        return {
            **review.finish(),
            "api_calls": calls,
            "framework_calls": [],
            "app_info": {"package_name": "org.example"},
            "permissions": ["android.permission.READ_SMS"],
        }

    def test_multiple_files_preserve_attribution_and_paths(self):
        f = self.inspect(code(), code("Landroidx/widget/Text;", "getOriginatingAddress"))
        self.assertEqual(f["coverage"]["read"], 2)
        self.assertEqual(f["coverage"]["native_abis"], {"arm64-v8a": 1, "Other paths": 1})
        self.assertEqual(f["call_sites"][0]["component"], "receivers")
        self.assertEqual(f["call_sites"][1]["dex"], "classes2.dex")
        self.assertEqual(f["flows"][1]["api"], "android.telephony.SmsMessage.getOriginatingAddress")
        report = assess_privacy(f)
        (finding,) = report["findings"]
        self.assertEqual(finding["origins"], ["AndroidX", "App namespace"])
        self.assertEqual(len(finding["flows"]), 2)
        self.assertEqual(len(report["patterns"]), 3)

    def test_unreadable_secondary_file_keeps_evidence_and_withholds_prediction(self):
        with self.assertLogs("core", level="WARNING"):
            f = self.inspect(code(), ValueError("bad dex"))
        self.assertEqual(f["coverage"]["read"], 1)
        self.assertTrue(f["coverage"]["incomplete"])
        self.assertIn(SOURCE, f["api_calls"])
        model = BotnetModel(ROOT / "research/botnet_model.json")
        inputs = {
            "declared": ["android.permission.SEND_SMS"],
            "intents": [],
            "invoked_methods": [],
            "invoked_signatures": [],
        }
        self.assertIsNotNone(model.assess(inputs)["value"])
        self.assertIsNone(model.assess({**inputs, "incomplete": True})["value"])

    def test_sdk_behavior_requires_a_caller(self):
        f = self.inspect(code("Lorg/acra/collector/Messages;"))
        f["sdks"] = ["ACRA", "Firebase Analytics"]
        report = assess_privacy(f)
        patterns = [item for item in report["patterns"] if "library" in item["description"]]
        self.assertEqual(len(patterns), 1)
        self.assertIn("ACRA", patterns[0]["title"])
        self.assertEqual(patterns[0]["evidence"], [SOURCE])

    def test_missing_evidence_does_not_imply_an_unused_permission(self):
        f = self.inspect(code())
        f["permissions"] = ["android.permission.CAMERA", "android.permission.READ_CONTACTS"]
        findings = {x["id"]: x for x in assess_privacy(f)["findings"]}
        self.assertTrue(findings["camera"]["review_permission"])
        self.assertFalse(findings["contacts"]["review_permission"])
        f["coverage"]["incomplete"] = True
        self.assertFalse(any(x["review_permission"] for x in assess_privacy(f)["findings"]))

    def test_comparison_handles_old_and_truncated_records(self):
        def scan(features):
            return SimpleNamespace(report_features=features, manifest=None)

        base = self.inspect(code())
        updated = self.inspect(code("Landroidx/widget/Text;"))
        updated["flows"] = []
        diff = changes(scan(base), scan(updated))
        groups = {g["label"]: g for g in diff["groups"]}
        self.assertIn("AndroidX", groups["Privacy API callers"]["added"][0])
        self.assertEqual(len(groups["Data paths"]["removed"]), 1)
        for value in (None, {**updated["coverage"], "truncated": True}):
            current = updated.copy()
            if value is None:
                del current["coverage"]
            else:
                current["coverage"] = value
            diff = changes(scan(base), scan(current))
            self.assertTrue(
                next(g["missing"] for g in diff["groups"] if g["label"] == "Data paths")
            )

    def test_bounded_evidence_preserves_the_model_inputs(self):
        with patch("code_review.MAX_SITES", 1), patch("code_review.MAX_FLOWS", 1):
            f = self.inspect(code(), code("Landroidx/widget/Text;", "getOriginatingAddress"))
        self.assertTrue(f["coverage"]["truncated"])
        self.assertEqual(len(f["call_sites"]), 1)
        self.assertEqual(len(f["flows"]), 1)
        self.assertEqual(len(f["api_calls"]), 2)
