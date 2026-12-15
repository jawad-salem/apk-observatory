"""Bounded observations from package contents. No network requests or code execution."""

import ipaddress
import os
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

ANDROID_NAME = "{http://schemas.android.com/apk/res/android}name"
REQUEST_TAGS = {"uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"}


def manifest_fields(root):
    """Androguard can emit bare name attributes alongside android:name in one file."""

    def names(nodes):
        values = (node.get(ANDROID_NAME, node.get("name")) for node in nodes)
        return sorted({value.strip() for value in values if value and value.strip()})

    return {
        "permissions": names(node for node in root if node.tag in REQUEST_TAGS),
        "intents": names(root.iterfind(".//intent-filter/action")),
        "hardware": names(root.iterfind("./uses-feature")),
    }


SDK_NAMES = {
    "Lcom/google/firebase/": "Firebase",
    "Lcom/google/firebase/analytics/": "Firebase Analytics",
    "Lcom/google/firebase/crashlytics/": "Firebase Crashlytics",
    "Lio/branch/referral/": "Branch",
    "Lcom/applovin/": "AppLovin",
    "Lcom/facebook/ads/": "Meta Audience Network",
    "Lcom/google/android/gms/": "Google Play services",
    "Lcom/google/android/gms/ads/MobileAds;": "Google Mobile Ads",
    "Lcom/google/android/gms/ads/AdView;": "Google Mobile Ads",
    "Lcom/facebook/appevents/": "Facebook App Events",
    "Lcom/appsflyer/": "AppsFlyer",
    "Lcom/adjust/sdk/": "Adjust",
    "Lio/sentry/": "Sentry",
    "Lcom/amplitude/": "Amplitude",
    "Lcom/mixpanel/": "Mixpanel",
    "Lcom/unity3d/ads/": "Unity Ads",
    "Lokhttp3/": "OkHttp",
    "Lretrofit2/": "Retrofit",
    "Lcom/bumptech/glide/": "Glide",
    "Lio/flutter/": "Flutter",
    "Lcom/facebook/react/": "React Native",
}
URL = re.compile(r"""https?://[^\s<>"'\\]{1,2048}""", re.IGNORECASE)
HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}", re.IGNORECASE)
MAX_ITEMS = 200


def signer_command():
    """Prefer a configured SDK. Never execute a batch file supplied by a package."""
    cli = shutil.which("apksigner")
    if cli and Path(cli).suffix.lower() not in {".bat", ".cmd"}:
        return [cli]
    sdk = os.getenv("ANDROID_HOME") or os.getenv("ANDROID_SDK_ROOT")
    if not sdk and os.getenv("LOCALAPPDATA"):
        sdk = str(Path(os.environ["LOCALAPPDATA"]) / "Android/Sdk")
    java = shutil.which("java")
    if not java:
        home = os.getenv("JAVA_HOME") or str(
            Path(os.getenv("ProgramFiles", "C:/Program Files")) / "Android/Android Studio/jbr"
        )
        exe = Path(home) / "bin" / ("java.exe" if os.name == "nt" else "java")
        if exe.is_file():
            java = str(exe)
    if java and sdk:
        jars = list((Path(sdk) / "build-tools").glob("*/lib/apksigner.jar"))
        if jars:
            return [java, "-Xmx512m", "-jar", str(max(jars, key=lambda p: p.stat().st_mtime))]
    return []


def verify_signing(path):
    command = signer_command()
    if not command:
        return "Unavailable", []
    try:
        proc = subprocess.run(
            [*command, "verify", "--print-certs", str(path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=35,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "Unavailable", []
    if proc.returncode:
        return "Not verified", []
    digests = re.findall(
        r"^Signer #\d+ certificate SHA-256 digest: ([a-f0-9]{64})\s*$",
        proc.stdout.decode("utf-8", errors="replace"),
        re.IGNORECASE | re.MULTILINE,
    )
    return "Verified", sorted({d.lower() for d in digests})


class Observations:
    def __init__(self, filenames):
        self.libraries = sorted({p for p in filenames if p.lower().endswith(".so")})
        self.embedded = any(
            p.lower().startswith(("assets/", "res/raw/"))
            and p.lower().endswith((".dex", ".jar", ".apk"))
            for p in filenames
        )
        self.sdks = set()
        self.domains = set()
        self.ips = set()
        self.urls = set()
        self.total = self.short = 0
        self.truncated = False

    def add(self, values, value):
        if len(values) < MAX_ITEMS:
            values.add(value)
        elif value not in values:
            self.truncated = True

    def host(self, name):
        name = name.lower().rstrip(".")
        try:
            self.add(self.ips, str(ipaddress.ip_address(name)))
        except ValueError:
            if len(name) > 253 or not HOST.fullmatch(name):
                return False
            self.add(self.domains, name)
        return True

    def string(self, literal):
        if not 3 <= len(literal) <= 8192:
            return
        if "://" in literal:
            for match in URL.finditer(literal):
                try:
                    parsed = urlsplit(match[0])
                    name = parsed.hostname
                    port = parsed.port
                except ValueError:
                    continue
                if not name or not self.host(name):
                    continue
                # Retain the origin only. Paths, credentials, fragments and queries can be private.
                origin = "[" + name + "]" if ":" in name else name
                self.add(self.urls, f"{parsed.scheme}://{origin}" + (f":{port}" if port else ""))
        elif len(literal) <= 253:
            if ":" in literal or ("." in literal and literal[0].isdigit()):
                try:
                    self.add(self.ips, str(ipaddress.ip_address(literal)))
                except ValueError:
                    pass
            elif literal.lower().endswith(
                (".com", ".org", ".net", ".io", ".app", ".dev", ".co", ".ai", ".me", ".edu", ".gov")
            ):
                self.host(literal)

    def dex(self, dex):
        for descriptor in dex.get_classes_names():
            self.total += 1
            simple = descriptor.rsplit("/", 1)[-1].rstrip(";").split("$")[0]
            if re.fullmatch("[a-z]{1,2}", simple):
                self.short += 1
            for prefix, label in SDK_NAMES.items():
                if descriptor.startswith(prefix):
                    self.sdks.add(label)
        for literal in dex.get_strings():
            self.string(literal)

    def finish(self, invoked):
        notes = []
        if self.total >= 50 and self.short * 2 >= self.total:
            notes.append(
                "Many class names are very short. This can indicate code minification or obfuscation."
            )
        loader = any(
            call.startswith(
                ("dalvik.system.DexClassLoader.", "dalvik.system.InMemoryDexClassLoader.")
            )
            for call in invoked
        )
        if loader and self.embedded:
            notes.append(
                "The app includes extra code assets and a DEX loader. Packing or a plugin system could limit static coverage."
            )
        if not self.total:
            notes.append(
                "No DEX classes were found. The model can use only manifest evidence for this file."
            )
        if self.truncated or len(self.libraries) > MAX_ITEMS:
            notes.append("Long inventories are limited to 200 entries per category.")
        return {
            "domains": sorted(self.domains),
            "ip_addresses": sorted(self.ips),
            "url_origins": sorted(self.urls),
            "native_libraries": self.libraries[:MAX_ITEMS],
            "sdks": sorted(self.sdks),
            "inspection_notes": notes,
        }


def review_findings(inputs):
    permissions = {
        p.removeprefix("android.permission.")
        for p in inputs["declared"]
        if p.startswith("android.permission.")
    }
    intents = set(inputs["intents"])
    calls = inputs["invoked_methods"]
    notes = []
    if (
        "RECEIVE_BOOT_COMPLETED" in permissions
        and "android.intent.action.BOOT_COMPLETED" in intents
    ):
        notes.append(
            "The app requests startup access and declares a receiver action for device boot."
        )
    if "RECEIVE_SMS" in permissions and "android.provider.Telephony.SMS_RECEIVED" in intents:
        notes.append("The app requests SMS access and listens for incoming message broadcasts.")
    if "SEND_SMS" in permissions and any(
        c.startswith("android.telephony.SmsManager.send") for c in calls
    ):
        notes.append(
            "The app requests permission to send SMS and references message sending methods."
        )
    if "READ_PHONE_STATE" in permissions and any(
        c
        in {
            "android.telephony.TelephonyManager.getDeviceId",
            "android.telephony.TelephonyManager.getSubscriberId",
            "android.telephony.TelephonyManager.getImei",
            "android.telephony.TelephonyManager.getSimSerialNumber",
        }
        for c in calls
    ):
        notes.append(
            "The app requests phone state access and references device or subscriber identifiers."
        )
    return notes
