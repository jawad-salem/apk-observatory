"""Static privacy evidence. No traffic inspection, permission grants or model scores."""

from dataclasses import dataclass

from lxml import etree

from apk_evidence import ANDROID_NAME, REQUEST_TAGS, manifest_patterns

VERSION = "privacy-evidence-v2"
PREFIX = "android.permission."


@dataclass(frozen=True)
class Rule:
    key: str
    label: str
    sensitivity: str
    explanation: str
    recommendation: str
    permissions: tuple[str, ...]
    calls: tuple[str, ...] = ()


def methods(owner, *names):
    return tuple(f"{owner}.{name}" for name in names)


# Each data type owns its permissions. Broad methods such as ContentResolver.query
# and MediaRecorder.start do not identify a specific data source.
RULES = (
    Rule(
        "location",
        "Location",
        "High",
        "The app references device location, which can reveal movements and routines.",
        "Check whether the feature works with approximate location and access only while in use.",
        ("ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION"),
        methods(
            "android.location.LocationManager",
            "getLastKnownLocation",
            "requestLocationUpdates",
            "getCurrentLocation",
            "requestSingleUpdate",
            "addProximityAlert",
        )
        + methods(
            "com.google.android.gms.location.FusedLocationProviderClient",
            "getLastLocation",
            "getCurrentLocation",
            "requestLocationUpdates",
        ),
    ),
    Rule(
        "camera",
        "Camera",
        "High",
        "Camera access can expose photos, video and the surroundings.",
        "Allow access only for features such as taking a photo or scanning a code.",
        ("CAMERA",),
        (
            "android.hardware.Camera.open",
            "android.hardware.camera2.CameraManager.openCamera",
            "androidx.camera.lifecycle.ProcessCameraProvider.bindToLifecycle",
        ),
    ),
    Rule(
        "microphone",
        "Microphone",
        "High",
        "Audio capture may include speech and ambient sounds.",
        "Check which recording or calling feature needs microphone access.",
        ("RECORD_AUDIO", "CAPTURE_AUDIO_OUTPUT"),
        (
            "android.media.AudioRecord.startRecording",
            "android.media.AudioRecord.read",
            "android.speech.SpeechRecognizer.startListening",
        ),
    ),
    Rule(
        "identifiers",
        "Phone state and identifiers",
        "High",
        "Phone and subscriber identifiers can link activity to a device or subscription.",
        "Check whether the app can work without phone access.",
        ("READ_PHONE_STATE", "READ_PRIVILEGED_PHONE_STATE", "READ_PHONE_NUMBERS"),
        methods(
            "android.telephony.TelephonyManager",
            "getDeviceId",
            "getSubscriberId",
            "getSimSerialNumber",
            "getImei",
            "getMeid",
            "getLine1Number",
        )
        + ("android.telephony.SubscriptionManager.getPhoneNumber",),
    ),
    Rule(
        "contacts",
        "Contacts",
        "High",
        "Contact records can include other people's names, numbers and addresses.",
        "Prefer selecting individual contacts when the app offers that choice.",
        ("READ_CONTACTS", "WRITE_CONTACTS", "READ_PROFILE", "WRITE_PROFILE"),
    ),
    Rule(
        "messages",
        "Incoming and stored messages",
        "High",
        "Messages can include private conversations and verification codes.",
        "Check whether the app has a messaging role that needs this access.",
        ("READ_SMS", "RECEIVE_SMS", "RECEIVE_MMS", "RECEIVE_WAP_PUSH", "WRITE_SMS"),
        methods(
            "android.telephony.SmsMessage",
            "getMessageBody",
            "getDisplayMessageBody",
            "getOriginatingAddress",
            "getDisplayOriginatingAddress",
        ),
    ),
    Rule(
        "send_sms",
        "Sending text messages",
        "High",
        "Sending a message may share content and incur charges.",
        "Check whether each message requires your confirmation.",
        ("SEND_SMS",),
        methods(
            "android.telephony.SmsManager",
            "sendTextMessage",
            "sendDataMessage",
            "sendMultipartTextMessage",
            "sendMultimediaMessage",
        )
        + methods(
            "android.telephony.gsm.SmsManager",
            "sendTextMessage",
            "sendDataMessage",
            "sendMultipartTextMessage",
        ),
    ),
    Rule(
        "call_log",
        "Call history",
        "High",
        "Call records can reveal who you communicate with and when.",
        "Check whether call history is essential to the app's purpose.",
        ("READ_CALL_LOG", "WRITE_CALL_LOG", "PROCESS_OUTGOING_CALLS"),
        ("android.provider.CallLog$Calls.getLastOutgoingCall",),
    ),
    Rule(
        "calendar",
        "Calendar",
        "High",
        "Calendar entries can disclose appointments, locations and other participants.",
        "Check whether the app needs to read or edit your schedule.",
        ("READ_CALENDAR", "WRITE_CALENDAR"),
    ),
    Rule(
        "accounts",
        "Device accounts",
        "High",
        "Account names can identify a person across apps.",
        "Check why the app needs to discover accounts on this device.",
        ("GET_ACCOUNTS", "GET_ACCOUNTS_PRIVILEGED"),
        methods(
            "android.accounts.AccountManager",
            "getAccounts",
            "getAccountsByType",
            "getAccountsByTypeAndFeatures",
        ),
    ),
    Rule(
        "health",
        "Health and body sensors",
        "High",
        "This covers body sensor readings or personal health records.",
        "Review which health records are shared and for how long.",
        ("BODY_SENSORS", "BODY_SENSORS_BACKGROUND"),
    ),
    Rule(
        "files",
        "All files access",
        "High",
        "This special access can expose a broad range of files in shared storage.",
        "Check whether a system file picker would be sufficient.",
        ("MANAGE_EXTERNAL_STORAGE",),
    ),
    Rule(
        "media",
        "Photos and videos",
        "High",
        "Shared photos or videos can contain personal details.",
        "Choose selected items instead of the entire library when possible.",
        (
            "READ_MEDIA_IMAGES",
            "READ_MEDIA_VIDEO",
            "READ_MEDIA_VISUAL_USER_SELECTED",
            "ACCESS_MEDIA_LOCATION",
        ),
    ),
    Rule(
        "audio",
        "Shared audio files",
        "Moderate",
        "Audio files may include personal recordings.",
        "Check whether access to the shared audio library is needed.",
        ("READ_MEDIA_AUDIO",),
    ),
    Rule(
        "storage",
        "Legacy shared storage",
        "Moderate",
        "Older Android versions may allow access to files in shared storage.",
        "Check the applicable Android versions before drawing conclusions about file access.",
        ("READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE"),
    ),
    Rule(
        "nearby",
        "Nearby devices",
        "Moderate",
        "Nearby Bluetooth or Wi-Fi devices can reveal information about your environment.",
        "Allow nearby device access only for features that discover or connect to devices.",
        (
            "BLUETOOTH_SCAN",
            "BLUETOOTH_CONNECT",
            "BLUETOOTH_ADVERTISE",
            "NEARBY_WIFI_DEVICES",
            "BLUETOOTH",
            "BLUETOOTH_ADMIN",
            "UWB_RANGING",
        ),
        (
            "android.bluetooth.le.BluetoothLeScanner.startScan",
            "android.bluetooth.BluetoothAdapter.startDiscovery",
            "android.bluetooth.BluetoothAdapter.getBondedDevices",
            "android.net.wifi.WifiManager.getScanResults",
        ),
    ),
    Rule(
        "apps",
        "Installed applications",
        "Moderate",
        "An inventory of installed apps can reveal interests and habits.",
        "Check why the app needs to enumerate other applications.",
        ("QUERY_ALL_PACKAGES",),
        methods(
            "android.content.pm.PackageManager", "getInstalledPackages", "getInstalledApplications"
        ),
    ),
    Rule(
        "activity",
        "Physical activity",
        "Moderate",
        "Activity recognition can reveal movement and exercise habits.",
        "Check whether motion tracking is part of the feature you use.",
        ("ACTIVITY_RECOGNITION",),
    ),
    Rule(
        "ad_id",
        "Advertising identifier",
        "Moderate",
        "An advertising identifier can link activity across apps.",
        "Review ad personalization choices and the app's data sharing policy.",
        ("com.google.android.gms.permission.AD_ID", "ACCESS_ADSERVICES_AD_ID"),
        (
            "com.google.android.gms.ads.identifier.AdvertisingIdClient.getAdvertisingIdInfo",
            "android.adservices.adid.AdIdManager.getAdId",
        ),
    ),
    Rule(
        "clipboard",
        "Clipboard",
        "High",
        "Copied text may contain private content.",
        "Check whether the app reads copied text only when you choose to paste.",
        (),
        methods("android.content.ClipboardManager", "getPrimaryClip", "getText"),
    ),
    Rule(
        "calls",
        "Outgoing calls",
        "Moderate",
        "The app requests the ability to place telephone calls.",
        "Check whether opening the dialer would be enough.",
        ("CALL_PHONE", "CALL_PRIVILEGED"),
    ),
)

PRIVACY_CALLS = frozenset(api for rule in RULES for api in rule.calls)
SDK_PURPOSES = {
    "ACRA": "Crash reporting",
    "Firebase Analytics": "Analytics",
    "Facebook App Events": "Analytics",
    "Google Mobile Ads": "Advertising",
    "Unity Ads": "Advertising",
    "AppsFlyer": "Attribution",
    "Adjust": "Attribution",
    "Amplitude": "Analytics",
    "Mixpanel": "Analytics",
    "Sentry": "Error reporting",
    "Firebase Crashlytics": "Crash reporting",
    "Branch": "Attribution",
    "AppLovin": "Advertising",
    "Meta Audience Network": "Advertising",
}

# Effective API windows for version-specific permission declarations. A target SDK
# is a compatibility setting and does not tell us the device's OS version.
INTRODUCED = {
    "READ_EXTERNAL_STORAGE": 16,
    "WRITE_EXTERNAL_STORAGE": 4,
    "READ_PHONE_NUMBERS": 26,
    "READ_CALL_LOG": 16,
    "WRITE_CALL_LOG": 16,
    "BODY_SENSORS": 20,
    "ACCESS_BACKGROUND_LOCATION": 29,
    "ACCESS_MEDIA_LOCATION": 29,
    "ACTIVITY_RECOGNITION": 29,
    "MANAGE_EXTERNAL_STORAGE": 30,
    "QUERY_ALL_PACKAGES": 30,
    "BLUETOOTH_SCAN": 31,
    "BLUETOOTH_CONNECT": 31,
    "BLUETOOTH_ADVERTISE": 31,
    "UWB_RANGING": 31,
    "READ_MEDIA_AUDIO": 33,
    "READ_MEDIA_IMAGES": 33,
    "READ_MEDIA_VIDEO": 33,
    "NEARBY_WIFI_DEVICES": 33,
    "BODY_SENSORS_BACKGROUND": 33,
    "READ_MEDIA_VISUAL_USER_SELECTED": 34,
}
LIMITATION = (
    "Sensitivity describes the data involved. A permission or API reference cannot confirm "
    "access, collection or sharing."
)


def api_level(value):
    try:
        level = int(value)
    except (ValueError, TypeError):
        return None
    return level if level > 0 else None


def declaration_windows(xml):
    """Preserve multiple declarations and SDK bounds for the same permission."""
    if not xml:
        return {}
    try:
        root = etree.fromstring(
            xml.encode("utf-8"), parser=etree.XMLParser(resolve_entities=False, no_network=True)
        )
    except etree.XMLSyntaxError:
        return {}
    windows = {}
    nodes = root.findall("module/manifest/*") if root.tag == "package-set" else root
    for element in nodes:
        if element.tag not in REQUEST_TAGS:
            continue
        name = element.get(ANDROID_NAME, element.get("name", "")).strip()
        maximum = element.get(
            "{http://schemas.android.com/apk/res/android}maxSdkVersion",
            element.get("maxSdkVersion"),
        )
        start = 1 if element.tag == "uses-permission" else 23
        windows.setdefault(name, set()).add((start, api_level(maximum)))
    return windows


def availability(permission, bounds, minimum, target):
    """Return an Android-version qualification and whether the permission can apply."""
    short = permission.removeprefix(PREFIX)
    start = INTRODUCED.get(short, 1)
    stop = None
    if short == "READ_EXTERNAL_STORAGE":
        stop = 32
    elif short == "WRITE_EXTERNAL_STORAGE" and target and target >= 30:
        stop = 29
    ranges = []
    for low, high in bounds or [(1, None)]:
        lower = max(start, minimum or 1, low)
        upper = min(stop or float("inf"), high or float("inf"))
        if lower <= upper:
            ranges.append((lower, upper))
    if not ranges:
        return "Outside the supported Android versions", False
    merged = []
    for lo, hi in sorted(ranges):
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(hi, merged[-1][1]))
        else:
            merged.append((lo, hi))
    if merged == [(minimum or 1, float("inf"))]:
        return "", True
    descriptions = []
    for lo, hi in merged:
        if hi == float("inf"):
            descriptions.append(f"API {lo} and later")
        elif lo == hi:
            descriptions.append(f"API {lo} only")
        else:
            descriptions.append(f"API {lo}–{hi}")
    return " or ".join(descriptions), True


def qualifications(rule, permissions, calls, target):
    if rule.key == "location":
        if PREFIX + "ACCESS_BACKGROUND_LOCATION" in permissions:
            yield "Background location is explicitly requested. Android 10 and later control this separately."
        if PREFIX + "ACCESS_FINE_LOCATION" in permissions:
            yield "On Android 12 and later a user can allow approximate location even when precise access is requested."
    if rule.key == "identifiers":
        yield "Android 10 and later restrict persistent device identifiers. Ordinary phone state permission alone cannot establish access."
    if rule.key == "media" and target and target >= 34:
        yield "Android 14 and later can limit photo and video access to items the user selects."
    if rule.key == "storage":
        if PREFIX + "READ_EXTERNAL_STORAGE" in permissions:
            yield "READ_EXTERNAL_STORAGE has no effect on Android 13 and later."
        if PREFIX + "WRITE_EXTERNAL_STORAGE" in permissions and target and target >= 30:
            yield "For this target SDK, WRITE_EXTERNAL_STORAGE adds no access on Android 11 and later."
    if rule.key == "health":
        if PREFIX + "BODY_SENSORS_BACKGROUND" in permissions:
            yield "Background sensor access also requires BODY_SENSORS and installer approval."
        if any(p.startswith(PREFIX + "health.") for p in permissions):
            yield "Health Connect access depends on availability on the device and the records the user allows."
    if rule.key == "apps" and calls and target and target >= 30:
        yield "Android 11 and later filter package visibility for apps targeting API 30 or higher."
    if rule.key == "nearby" and PREFIX + "BLUETOOTH_SCAN" in permissions:
        yield "Android 12 and later group Bluetooth scanning under nearby devices. Scanning alone does not establish location collection."


def privacy_calls(features):
    # Old scans retain a generic API inventory. Ignore ambiguous short names.
    return (
        set(features.get("framework_calls") or []) | set(features.get("api_calls") or [])
    ) & PRIVACY_CALLS


def behavior_patterns(features, findings, declared):
    """Group observable facts. Only recorded register paths connect two calls."""
    patterns = list(manifest_patterns(declared, set(features.get("intents") or [])))
    for finding in findings:
        title = finding["title"]
        permissions = [p["name"] for p in finding["permissions"] if p["applicable"]]
        if finding["evidence"] == "Permission + API":
            text = "A permission request and a code reference cover the same category."
            if finding["id"] == "location" and PREFIX + "ACCESS_BACKGROUND_LOCATION" in permissions:
                text = "Location calls appear alongside a background location request. When they run is unknown."
            patterns.append(
                {"title": title, "description": text, "evidence": permissions + finding["apis"]}
            )
        sdk_calls = {}
        for site in finding["call_sites"]:
            if site["kind"] == "sdk" and site["origin"] in SDK_PURPOSES:
                sdk_calls.setdefault(site["origin"], set()).add(site["api"])
        for name, apis in sorted(sdk_calls.items()):
            purpose = SDK_PURPOSES[name].lower()
            patterns.append(
                {
                    "title": f"{title} · {name}",
                    "description": f"The {name} {purpose} library references these APIs. The library may be inactive.",
                    "evidence": sorted(apis),
                }
            )
        for flow in finding["flows"]:
            patterns.append(
                {
                    "path": True,
                    "title": title + " · " + flow["use"],
                    "description": "A returned value reaches a call argument through helper methods."
                    if flow.get("via")
                    else "A returned value reaches a call argument within one method.",
                    "evidence": [
                        flow["api"],
                        flow["class_name"] + "." + flow["method"],
                        *flow.get("via", []),
                        flow["destination"],
                    ],
                }
            )
    return patterns


def link_evidence(finding, rule, features):
    calls = set(finding["apis"])
    sites = [s for s in features.get("call_sites", []) if s["api"] in calls]
    flows = [s for s in features.get("flows", []) if s["api"] in calls]
    origins = {s["origin"] for s in sites + flows}
    if calls - {s["api"] for s in sites}:
        origins.add("Caller unavailable")
    finding.update(call_sites=sites, flows=flows, origins=sorted(origins), review_permission=False)
    coverage = features.get("coverage", {})
    if finding["evidence"] == "Permission only":
        if not rule.calls:
            note = "The scanner has no category-specific API rule for this permission."
        elif not coverage.get("read") or coverage.get("incomplete"):
            note = "Code coverage is limited. The need for this permission remains unknown."
        else:
            note = "No matching call was found in the inspected code. Review whether the app still needs this permission. Indirect or native use may be missed."
            finding["review_permission"] = True
        finding["notes"].append(note)


def assess_privacy(features, manifest=None, *, older_scan=False):
    info = features.get("app_info") or {}
    target = api_level(info.get("target_sdk"))
    minimum = api_level(info.get("min_sdk"))
    windows = declaration_windows(manifest)
    declared = set(features.get("permissions") or []) | set(windows)
    declared.discard("")
    calls = privacy_calls(features)
    findings = []
    matched = set()
    for rule in RULES:
        candidates = {p if "." in p else PREFIX + p for p in rule.permissions}
        if rule.key == "health":
            candidates.update(
                p
                for p in declared
                if p.startswith((PREFIX + "health.READ_", PREFIX + "health.WRITE_"))
            )
        permissions = sorted(declared & candidates)
        methods_used = sorted(calls.intersection(rule.calls))
        if not permissions and not methods_used:
            continue
        details = []
        for p in permissions:
            restriction, applicable = availability(p, windows.get(p), minimum, target)
            details.append({"name": p, "scope": restriction, "applicable": applicable})
        applicable = any(item["applicable"] for item in details)
        if methods_used and applicable:
            evidence = "Permission + API"
        elif methods_used:
            evidence = "API reference only"
        elif applicable:
            evidence = "Permission only"
        else:
            evidence = "Version restricted"
        matched.update(permissions)
        matched.update(methods_used)
        findings.append(
            {
                "id": rule.key,
                "title": rule.label,
                "sensitivity": rule.sensitivity if applicable or methods_used else "Context",
                "evidence": evidence,
                "permissions": details,
                "apis": methods_used,
                "explanation": rule.explanation,
                "recommendation": rule.recommendation,
                "notes": list(qualifications(rule, permissions, methods_used, target)),
            }
        )
        link_evidence(findings[-1], rule, features)
    order = {"High": 0, "Moderate": 1, "Context": 2}
    findings.sort(
        key=lambda f: (order[f["sensitivity"]], f["evidence"] != "Permission + API", f["title"])
    )
    sdks = [
        {"name": name, "purpose": SDK_PURPOSES[name]}
        for name in sorted(set(features.get("sdks") or []) & SDK_PURPOSES.keys())
    ]
    network = {
        "internet_requested": PREFIX + "INTERNET" in declared,
        "origins": sorted(set(features.get("url_origins") or [])),
        "domains": sorted(set(features.get("domains") or [])),
        "ip_addresses": sorted(set(features.get("ip_addresses") or [])),
    }
    internet = (
        "The manifest requests internet access."
        if network["internet_requested"]
        else "No internet permission was found in the available evidence."
    )
    literals = any(network[key] for key in ("origins", "domains", "ip_addresses"))
    network["description"] = internet + (
        " Embedded addresses do not establish a connection or data transfer."
        if literals
        else " No embedded addresses were recorded. Network activity remains unknown."
    )
    limitations = []
    if older_scan:
        limitations.append(
            "This saved scan predates some API and SDK checks. Re-upload the APK to apply all current checks."
        )
    if "permissions" not in features and not manifest:
        limitations.append("No permission inventory or manifest was saved.")
    if "framework_calls" not in features:
        limitations.append(
            "This report lacks a full framework call inventory. API coverage is limited."
        )
    if "sdks" not in features or "url_origins" not in features:
        limitations.append("This report lacks SDK or network inventories.")
    limitations.extend(features.get("inspection_notes") or [])
    if findings and findings[0]["sensitivity"] != "Context":
        level = findings[0]["sensitivity"] + " sensitivity"
    elif sdks or findings:
        level = "Review context"
    elif limitations:
        level = "Limited evidence"
    else:
        level = "No sensitive matches"
    return {
        "version": VERSION,
        "privacy_level": level,
        "summary": LIMITATION,
        "target_sdk": target,
        "min_sdk": minimum,
        "findings": findings,
        "sdk_findings": sdks,
        "patterns": behavior_patterns(features, findings, declared),
        "coverage": features.get("coverage"),
        "flow_scope": "Paths follow object values through up to four direct or static helper calls. Branches, dynamic dispatch, native code and runtime transfers can remain unobserved.",
        "network": network,
        "limitations": limitations,
        "risk_features_found": len(matched),
    }
