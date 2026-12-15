"""Map the historical table to static indicators available in the scanner."""

import csv

import numpy as np

from research.data import MC_CACHE, fetch

TABLE = MC_CACHE.parents[1] / "botnet" / "iscx.csv"
URL = "https://ndownloader.figshare.com/files/26567927"
SHA256 = "769654efacbc4184e9bc0fffd03c7909d206b8fc953749626305dc96e6eee3a5"
API_TOKENS = {
    "Runtime.*exec": "Ljava/lang/Runtime;->exec",
    "TelephonyManager.*getDeviceId": "Landroid/telephony/TelephonyManager.getDeviceId",
    "TelephonyManager.*getSubscriberId": "Landroid/telephony/TelephonyManager.getSubscriberId",
    "TelephonyManager.*getSimCountryIso": "Landroid/telephony/TelephonyManager.getSimCountryIso",
}


INTENTS = {
    "USER_PRESENT": "android.intent.action.USER_PRESENT",
    "SMS_RECEIVED": "android.provider.Telephony.SMS_RECEIVED",
    "wifi.WIFI_STATE_CHANGED": "android.net.wifi.WIFI_STATE_CHANGED",
    "WAP_PUSH_RECEIVED": "android.provider.Telephony.WAP_PUSH_RECEIVED",
    "CONNECTIVITY_CHANGE": "android.net.conn.CONNECTIVITY_CHANGE",
    "UMS_CONNECTED": "android.intent.action.UMS_CONNECTED",
    "UMS_DISCONNECTED": "android.intent.action.UMS_DISCONNECTED",
    "INPUT_METHOD_CHANGED": "android.intent.action.INPUT_METHOD_CHANGED",
}


def dataset():
    fetch(TABLE, URL, SHA256)
    with TABLE.open(encoding="utf-8-sig", newline="") as stream:
        fields = next(csv.reader(stream))
        data = np.loadtxt(stream, delimiter=",", dtype=np.uint8)
    if fields[-1] != "Result" or data.shape != (6802, 343) or data.max() > 1:
        raise ValueError("Unexpected ISCX feature table")
    return fields[:-1], data[:, :-1], data[:, -1]


def shared_columns(fields, names):
    # The first 130 headers are permission suffixes. Only map explicit aliases.
    indices = {name: i for i, name in enumerate(names)}
    columns = []
    for i, field in enumerate(fields):
        if i < 130:
            token = "RequestedPermissionList_android.permission." + field
        elif field.startswith("android."):
            token = "IntentFilterList_" + field
        elif field in INTENTS:
            token = "IntentFilterList_" + INTENTS[field]
        elif field in API_TOKENS:
            token = "SuspiciousApiList_" + API_TOKENS[field]
        elif field.startswith("TelephonyManager.*"):
            token = "SensitiveApiList_android.telephony.TelephonyManager." + field.split(".*")[1]
        else:
            continue
        if token in indices:
            columns.append((i, indices[token], token))
    if not columns or len({c[1] for c in columns}) != len(columns):
        raise ValueError("Missing or ambiguous feature mapping")
    return tuple(map(list, zip(*columns)))
