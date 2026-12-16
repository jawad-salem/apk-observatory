"""Static extraction worker. Run in a short-lived child process per new APK."""

import gc
import hashlib
import json
import logging
import sys
from pathlib import Path

from androguard.core.apk import APK
from androguard.core.dex import DEX, EncodedMethod
from loguru import logger

from apk_evidence import Observations, manifest_fields, review_findings
from code_review import CodeReview
from packages import COMPONENTS, Package, PackageError, parts
from privacy_engine import PRIVACY_CALLS

logger.disable("androguard")
PRIVACY_OWNERS = frozenset(
    "L" + api.rsplit(".", 1)[0].replace(".", "/") + ";" for api in PRIVACY_CALLS
)
FRAMEWORKS = ("Landroid/", "Landroidx/", "Ljava/", "Ljavax/", "Ldalvik/", "Lorg/apache/http/")
# invoke-virtual through invoke-interface, their range forms and invoke-polymorphic.
# invoke-custom uses the call-site table instead of a method ID.
METHOD_OPS = frozenset((*range(0x6E, 0x73), *range(0x74, 0x79)))


def signature(method):
    return method.get_class_name(), method.get_name(), method.get_descriptor()


def scan_dex(dex, calls, signatures, vocabulary, review=None):
    """Resolve used method IDs once per DEX and retain only selected caller evidence."""
    methods = dex.get_methods()
    resolved = {}
    indicators = {}
    for method in dex.get_encoded_methods():
        try:
            instructions = list(method.get_instructions())
            caller = method.get_class_name()[1:].rstrip(";").replace("/", ".") if review else None
            component = review and caller in review.components
            interests = []
            result_calls = []
            for offset, instruction in enumerate(instructions):
                opcode = instruction.get_op_value()
                if opcode in METHOD_OPS:
                    index = instruction.get_ref_kind()
                elif opcode in (0xFA, 0xFB):
                    index = instruction.BBBB
                else:
                    continue
                if index not in resolved:
                    owner, name, proto = signature(methods[index])
                    proto = proto.replace(" ", "")
                    key = f"{owner}->{name}{proto}"
                    if vocabulary is None or key in vocabulary:
                        signatures.add(key)
                    if owner.startswith(FRAMEWORKS) or owner in PRIVACY_OWNERS:
                        calls.add((owner, name, proto))
                    api = owner[1:].rstrip(";").replace("/", ".") + "." + name
                    if review and (key in review.signatures or api in review.methods):
                        indicators[index] = api
                    resolved[index] = (api, proto)
                if component:
                    review.connect(caller, methods[index].get_class_name())
                if index in indicators:
                    review.indicator(method, indicators[index])
                if (
                    review
                    and opcode in (0x70, 0x71, 0x76, 0x77)
                    and offset + 1 < len(instructions)
                    and instructions[offset + 1].get_op_value() == 0x0C
                ):
                    api, proto = resolved[index]
                    if not api.startswith(("java.", "android.", "javax.")):
                        result_calls.append((offset + 1, api + proto))
                if review and resolved[index][0] in PRIVACY_CALLS:
                    interests.append((offset + 1, resolved[index][0]))
            if review:
                code = method.get_code() if isinstance(method, EncodedMethod) else None
                review.links.summarize(method, code, instructions, resolved, result_calls)
                for start, api in interests:
                    review.record(method, api, instructions, start, resolved)
                review.current["methods"] += 1
        except (IndexError, ValueError, KeyError, OverflowError):
            if not review:
                raise
            review.current["skipped"] += 1
        finally:
            # The parser caches decoded instructions. They are never read again.
            if isinstance(method, EncodedMethod) and method.get_code() is not None:
                method.get_code().get_bc().set_instructions(None)


def code_features(apk, vocabulary=None, observations=None, review=None, dex_names=None):
    calls = set()
    signatures = set()

    def inspect(raw):
        dex = DEX(raw, using_api=apk.get_target_sdk_version())
        if observations is not None:
            before = observations.total
            observations.dex(dex)
            if review:
                review.current["classes"] = observations.total - before
        scan_dex(dex, calls, signatures, vocabulary, review)

    if review is None:
        for raw in apk.get_all_dex():
            inspect(raw)
    else:
        for name in dex_names:
            review.begin(name)
            try:
                inspect(apk.get_file(name))
                review.current["status"] = "partial" if review.current["skipped"] else "read"
            except MemoryError:
                raise
            except Exception:
                # A broken secondary DEX must not discard other files or produce
                # a misleading clean verdict. Keep diagnostics out of the report.
                logging.getLogger(__name__).warning("Incomplete DEX analysis", exc_info=True)
            finally:
                gc.collect()

    signals = set()
    invoked = set()
    for descriptor, method, _ in calls:
        owner = descriptor[1:].rstrip(";").replace("/", ".")
        api = f"{owner}.{method}"
        if descriptor.startswith(FRAMEWORKS):
            invoked.add(api)
        if api in PRIVACY_CALLS:
            signals.add(api)
    return sorted(signals), sorted(invoked), sorted(signatures)


def certificate_info(apk):
    schemes = [s for s in ("v1", "v2", "v3") if getattr(apk, f"is_signed_{s}")()]
    certs = apk.get_certificates()
    if not certs:
        return {"signing_schemes": schemes}
    cert = certs[0]
    return {
        "issuer": cert.issuer.human_friendly,
        "certificate_sha256": sorted({hashlib.sha256(item.dump()).hexdigest() for item in certs}),
        "valid_from": str(cert.not_valid_before),
        "valid_to": str(cert.not_valid_after),
        "algorithm": cert.signature_algo,
        "public_key_algorithm": cert.public_key.algorithm,
        "public_key_size": str(cert.public_key.bit_size),
        "signing_schemes": schemes,
    }


def extract(path, vocabulary=None):
    path = Path(path)
    package = Package()
    modules = []
    observations = Observations([])
    review = None
    calls, invoked, signatures = set(), set(), set()
    for kind, part in parts(path, APK):
        cert = {}
        if part.apk is not None:
            try:
                cert = certificate_info(part.apk)
            except Exception:
                logging.getLogger(__name__).exception("Certificate metadata unavailable")
                if kind != "APK":
                    raise PackageError("Could not compare split signing metadata.") from None
                cert = {"status": "Certificate metadata unavailable"}
        package.add(kind, part, cert)
        if review is None:
            review = CodeReview(package.identity[0], [])
            if isinstance(vocabulary, dict) and "signatures" in vocabulary:
                review.signatures = set(vocabulary["signatures"])
                review.methods = set(vocabulary["methods"])
                vocabulary = review.signatures
        review.module = "" if kind == "APK" else part.split + "/"
        review.components.update(
            {name: group for group in set(COMPONENTS.values()) for name in package.fields[group]}
        )
        inventory = Observations(part.files)
        observations.embedded |= inventory.embedded
        review.add_libraries(inventory.libraries)
        observations.libraries.extend(review.module + name for name in inventory.libraries)
        observations.module_sdks.clear()
        api, names, sigs = code_features(part, vocabulary, observations, review, part.dex_files())
        modules.append(
            {
                "name": part.split,
                "libraries": sorted(observations.module_sdks),
                "native": inventory.libraries[:200],
                "permissions": manifest_fields(part.root)["permissions"],
            }
        )
        calls.update(api)
        invoked.update(names)
        signatures.update(sigs)
        del part
    manifest, fields = package.finish(kind)
    invoked = sorted(invoked)
    evidence = review.finish()
    for record in package.records:
        record["libraries"] = sorted(review.component_links.get(record["name"], ()))
    inputs = {
        "declared": fields["permissions"],
        "intents": fields["intents"],
        "invoked_methods": invoked,
        "invoked_signatures": sorted(signatures),
    }
    features = {
        **observations.finish(invoked),
        **evidence,
        "review_findings": review_findings(inputs),
        "archive_integrity": "ZIP checksums passed",
        "framework_calls": invoked,
        "app_info": package.info,
        "package_format": kind,
        "modules": sorted(package.modules),
        "module_inventory": sorted(modules, key=lambda m: m["name"]),
        "components": package.records,
        **fields,
        "api_calls": sorted(calls),
        "certificate": package.base_cert,
    }
    if kind != "APK":
        features["inspection_notes"].append(
            "This report combines the supplied modules. Installed configurations can differ. Package-set signing was not verified."
        )
    if (
        kind != "AAB"
        and len(package.modules) == 1
        and package.modules["base"].get(
            "{http://schemas.android.com/apk/res/android}isSplitRequired"
        )
        == "true"
    ):
        features["coverage"]["incomplete"] = True
        features["inspection_notes"].append(
            "This base requires additional splits. Select the split APKs together."
        )
    if features["coverage"]["incomplete"]:
        inputs["incomplete"] = True
        if features["coverage"]["read"] < features["coverage"]["total"]:
            features["inspection_notes"].append(
                "Some DEX code could not be read. The classifier withheld its verdict."
            )
    if features["coverage"]["truncated"]:
        features["inspection_notes"].append(
            "The report shows a limited selection of call sites or data paths."
        )
    if observations.libraries:
        features["inspection_notes"].append(
            "Native libraries were inventoried. Their instructions were not analyzed."
        )
    return {
        "features": features,
        "inputs": inputs,
        "manifest": manifest,
    }


if __name__ == "__main__":
    # Only return signatures used by the active model across the worker boundary.
    allowed = json.load(sys.stdin.buffer) if "--vocabulary" in sys.argv[3:] else None
    try:
        report = extract(Path(sys.argv[1]), allowed)
    except PackageError as exc:
        Path(sys.argv[2]).write_text(json.dumps({"error": str(exc)}), encoding="utf-8")
        sys.exit(2)
    Path(sys.argv[2]).write_text(json.dumps(report), encoding="utf-8")
