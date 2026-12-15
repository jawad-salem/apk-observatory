"""Static extraction worker. Run in a short-lived child process per new APK."""

import gc
import hashlib
import json
import logging
import sys
from pathlib import Path
from zipfile import ZipFile

from androguard.core.apk import APK
from androguard.core.dex import DEX
from loguru import logger
from lxml import etree

from apk_evidence import Observations, manifest_fields, review_findings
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


def scan_dex(dex, calls, signatures, vocabulary):
    """Resolve method IDs within one DEX. Only invoke instructions count as calls."""
    targets = set()
    for method in dex.get_encoded_methods():
        for instruction in method.get_instructions():
            opcode = instruction.get_op_value()
            if opcode in METHOD_OPS:
                targets.add(instruction.get_ref_kind())
            elif opcode in (0xFA, 0xFB):
                # Androguard 4.1.3 exposes the polymorphic method index only as BBBB.
                targets.add(instruction.BBBB)
    methods = dex.get_methods()
    for index in targets:
        target = methods[index]
        owner, method, proto = signature(target)
        key = f"{owner}->{method}{proto}".replace(" ", "")
        if vocabulary is None or key in vocabulary:
            signatures.add(key)
        if owner.startswith(FRAMEWORKS) or owner in PRIVACY_OWNERS:
            calls.add((owner, method, proto))


def code_features(apk, vocabulary=None, observations=None):
    calls = set()
    signatures = set()
    for raw in apk.get_all_dex():
        dex = DEX(raw, using_api=apk.get_target_sdk_version())
        if observations is not None:
            observations.dex(dex)
        scan_dex(
            dex,
            calls,
            signatures,
            vocabulary,
        )
        # Drop Androguard's cyclic structures before loading another DEX.
        del dex, raw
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
    with ZipFile(path) as archive:
        entries = archive.infolist()
        if len(entries) > 50000 or sum(item.file_size for item in entries) > 1536 * 1024**2:
            raise ValueError("Archive exceeds the analysis limit")
        names = archive.namelist()
        if len(set(names)) != len(names) or any(e.flag_bits & 1 for e in entries):
            raise ValueError("Unsupported ZIP entries")
        if names.count("AndroidManifest.xml") != 1:
            raise ValueError("A single Android manifest is required")
        if archive.testzip() is not None:
            raise ValueError("CRC mismatch")
        observations = Observations(names)
    apk = APK(str(path))
    root = apk.get_android_manifest_xml()
    if not apk.is_valid_APK() or root is None or not apk.get_package():
        raise ValueError("Invalid Android manifest")
    try:
        certificate = certificate_info(apk)
    except Exception:
        logging.getLogger(__name__).exception("Certificate metadata unavailable")
        certificate = {"status": "Certificate metadata unavailable"}
    info = {
        "app_name": apk.get_app_name(),
        "package_name": apk.get_package(),
        "main_activity": apk.get_main_activity(),
        "target_sdk": apk.get_effective_target_sdk_version(),
        "min_sdk": apk.get_min_sdk_version(),
        "max_sdk": apk.get_max_sdk_version(),
        "version_name": apk.get_androidversion_name(),
        "version_code": apk.get_androidversion_code(),
    }
    api_calls, invoked, signatures = code_features(apk, vocabulary, observations)
    fields = manifest_fields(root)
    inputs = {
        "declared": fields["permissions"],
        "intents": fields["intents"],
        "invoked_methods": invoked,
        "invoked_signatures": signatures,
    }
    features = {
        **observations.finish(invoked),
        "review_findings": review_findings(inputs),
        "archive_integrity": "ZIP checksums passed",
        "framework_calls": invoked,
        "app_info": info,
        **fields,
        "api_calls": api_calls,
        "activities": sorted(apk.get_activities()),
        "services": sorted(apk.get_services()),
        "receivers": sorted(apk.get_receivers()),
        "providers": sorted(apk.get_providers()),
        "certificate": certificate,
    }
    return {
        "features": features,
        "inputs": inputs,
        "manifest": etree.tostring(root, pretty_print=True, encoding="unicode"),
    }


if __name__ == "__main__":
    # Only return signatures used by the active model across the worker boundary.
    allowed = set(json.load(sys.stdin.buffer)) if "--vocabulary" in sys.argv[3:] else None
    Path(sys.argv[2]).write_text(json.dumps(extract(Path(sys.argv[1]), allowed)), encoding="utf-8")
