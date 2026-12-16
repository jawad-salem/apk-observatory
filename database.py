"""Persistent accounts and immutable analysis snapshots."""

from datetime import UTC, datetime
from functools import cached_property

from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy
from lxml import etree
from sqlalchemy.orm import deferred
from werkzeug.security import check_password_hash, generate_password_hash

from apk_evidence import manifest_fields, review_findings

db = SQLAlchemy()


def utcnow():
    return datetime.now(UTC).replace(tzinfo=None)


class User(UserMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    last_login = db.Column(db.DateTime)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


BOTNET_VERSION = "static-apk-v10-botnet"
BOTNET_VERSIONS = (
    "static-apk-v5-botnet",
    "static-apk-v6-botnet",
    "static-apk-v7-botnet",
    "static-apk-v8-botnet",
    "static-apk-v9-botnet",
    BOTNET_VERSION,
)
MALWARE_VERSIONS = ("static-apk-v2-lamda", "static-apk-v3", "static-apk-v4")


class Scan(db.Model):
    __tablename__ = "analysis_runs"
    __table_args__ = (
        db.UniqueConstraint("user_id", "filename", "sha256", "extractor_version", "model_name"),
        db.UniqueConstraint("user_id", "legacy_id"),
    )
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    filename = db.Column(db.String(255), nullable=False)
    sha256 = db.Column(db.String(64))
    file_size = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime, default=utcnow, nullable=False)
    features = deferred(db.Column(db.JSON, nullable=False))
    manifest = deferred(db.Column(db.Text))
    extractor_version = db.Column(db.String(64), nullable=False)
    prediction_value = db.Column(db.Integer)
    model_name = db.Column(db.String(120), nullable=False)
    prediction_time = db.Column(db.DateTime, default=utcnow)
    legacy_id = db.Column(db.Integer)

    @property
    def is_archived(self):
        return self.extractor_version in ("legacy", "static-apk-v1")

    @property
    def is_botnet_scan(self):
        return self.extractor_version in BOTNET_VERSIONS

    @property
    def scan_type(self):
        if self.is_archived:
            return "Archived result"
        return "Botnet screening" if self.is_botnet_scan else "Malware scan"

    @cached_property
    def report_features(self):
        """Restore missed names in older views without rewriting the original scan."""
        if self.extractor_version == BOTNET_VERSION or self.is_archived or not self.manifest:
            return self.features
        try:
            root = etree.fromstring(
                self.manifest.encode("utf-8"),
                parser=etree.XMLParser(resolve_entities=False, no_network=True),
            )
        except etree.XMLSyntaxError:
            return self.features
        restored = {}
        for key, values in manifest_fields(root).items():
            original = set(self.features.get(key) or [])
            if set(values) - original:
                restored[key] = sorted(original.union(values))
        if not restored:
            return self.features
        report = {**self.features, **restored}
        if "framework_calls" in report:
            report["review_findings"] = review_findings(
                {
                    "declared": report.get("permissions", []),
                    "intents": report.get("intents", []),
                    "invoked_methods": report["framework_calls"],
                }
            )
        return report

    @property
    def assessment(self):
        key = "botnet_assessment" if self.is_botnet_scan else "malware_assessment"
        return self.features.get(key)

    @property
    def note(self):
        if self.report_features is not self.features:
            return "This report includes details recovered from the saved manifest. The verdict and its explanation reflect the original scan."
        if self.is_botnet_scan:
            if self.prediction_value is None:
                if self.features.get("coverage", {}).get("incomplete"):
                    return "The available evidence covers only part of this package."
                return "The APK provided no indicators this model can score."
            if self.prediction_value == 1:
                return "The APK resembles known Android botnets. A static scan cannot confirm an active connection."
            return "This scan checks known botnet patterns. Other threats may go undetected."
        if self.assessment and not self.assessment.get("matched"):
            return "No recognized indicators found. This result is inconclusive."
        return ""

    @property
    def label(self):
        if self.is_botnet_scan:
            return {0: "No botnet match", 1: "Possible botnet"}.get(
                self.prediction_value, "Inconclusive"
            )
        if self.is_archived:
            return {0: "Benign (archived)", 1: "Botnet Detected (archived)"}.get(
                self.prediction_value, "Unavailable"
            )
        return {0: "Benign", 1: "Malware"}.get(self.prediction_value, "Unavailable")
