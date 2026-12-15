"""Owner-scoped jobs. Only complete reports enter the database."""

import hashlib
import json
import logging
import secrets
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from time import monotonic

from flask import current_app
from sqlalchemy.exc import IntegrityError
from werkzeug.exceptions import (
    BadRequest,
    Conflict,
    HTTPException,
    NotFound,
    RequestEntityTooLarge,
    ServiceUnavailable,
    UnprocessableEntity,
)
from werkzeug.utils import secure_filename

from apk_evidence import verify_signing
from database import BOTNET_VERSION, Scan, db

ROOT = Path(__file__).resolve().parent.parent
LOG = logging.getLogger("apk.scans")
if not LOG.handlers:
    LOG.addHandler(logging.StreamHandler())
LOG.setLevel(logging.INFO)
LOG.propagate = False


def stage_upload(file, path):
    name = secure_filename(file.filename or "")
    if not name.lower().endswith(".apk") or len(name) > 255:
        raise BadRequest("Choose an .apk file with a name under 256 characters.")
    digest = hashlib.sha256()
    size = 0
    with path.open("wb") as target:
        while chunk := file.stream.read(1024**2):
            size += len(chunk)
            if size > current_app.config["MAX_APK_BYTES"]:
                raise RequestEntityTooLarge()
            target.write(chunk)
            digest.update(chunk)
    if not size:
        raise BadRequest("The uploaded file is empty.")
    return name, size, digest.hexdigest()


def parse(path, model):
    result = path.with_name("report.json")
    try:
        subprocess.run(
            [sys.executable, "-B", str(ROOT / "core.py"), str(path), str(result), "--vocabulary"],
            input=json.dumps(list(model.sensitive_signatures)).encode("utf-8"),
            check=True,
            timeout=current_app.config["PARSE_TIMEOUT"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired as exc:
        raise ServiceUnavailable("The APK exceeded the analysis time limit.") from exc
    except subprocess.CalledProcessError as exc:
        raise UnprocessableEntity(
            "Could not read this APK. Check that it is a complete Android package."
        ) from exc
    return json.loads(result.read_text(encoding="utf-8"))


def analyze(path, identity, size, progress):
    model = current_app.extensions["botnet_model"]
    match = {k: v for k, v in identity.items() if k != "filename"}
    existing = Scan.query.filter_by(**identity).first()
    if existing:
        return existing.id, True
    cached = Scan.query.filter_by(**match).first()
    if cached:
        features, manifest = cached.features, cached.manifest
    else:
        db.session.rollback()
        progress("Reading package and bytecode")
        payload = parse(path, model)
        features, manifest = payload["features"], payload["manifest"]
        progress("Verifying signature")
        status, signers = verify_signing(path)
        features["certificate"]["verification"] = status
        if signers:
            features["certificate"]["verified_signers"] = signers
        progress("Checking botnet patterns")
        features["botnet_assessment"] = model.assess(payload["inputs"])
    scan = Scan(
        **identity,
        file_size=size,
        features=features,
        manifest=manifest,
        prediction_value=features["botnet_assessment"]["value"],
    )
    db.session.add(scan)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        existing = Scan.query.filter_by(**identity).first()
        if existing is None:
            raise
        return existing.id, True
    return scan.id, cached is not None


class ScanQueue:
    """A single parser per process limits peak memory and serializes cache checks."""

    def __init__(self, capacity=4):
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="apk")
        self.lock = Lock()
        self.capacity = capacity
        self.jobs = {}

    def expire(self):
        now = monotonic()
        for key in list(self.jobs):
            if self.jobs[key].get("expires", float("inf")) <= now:
                del self.jobs[key]

    def status(self, key, owner):
        with self.lock:
            self.expire()
            job = self.jobs.get(key)
            if not job or job["owner"] != owner:
                raise NotFound("This scan is unavailable. Check your recent scans.")
            return {k: v for k, v in job.items() if k not in ("owner", "expires")}

    def clear(self, owner, remove):
        with self.lock:
            keys = [key for key, j in self.jobs.items() if j["owner"] == owner]
            if any("expires" not in self.jobs[key] for key in keys):
                raise Conflict("Wait for your scans to finish before clearing history.")
            remove()
            for key in keys:
                del self.jobs[key]

    def submit(self, file, owner):
        app = current_app._get_current_object()
        key = secrets.token_urlsafe(24)
        with self.lock:
            self.expire()
            if sum("expires" not in j for j in self.jobs.values()) >= self.capacity:
                raise ServiceUnavailable("The scan queue is full. Try again shortly.")
            self.jobs[key] = {"owner": owner, "state": "queued", "stage": "Waiting to scan"}
        tmp = None
        try:
            tmp = TemporaryDirectory(dir=app.config["WORK_DIR"])
            path = Path(tmp.name) / "input.apk"
            name, size, digest = stage_upload(file, path)
            identity = {
                "user_id": owner,
                "filename": name,
                "sha256": digest,
                "model_name": app.extensions["botnet_model"].version,
                "extractor_version": BOTNET_VERSION,
            }
            db.session.rollback()
            future = self.executor.submit(self.run, app, key, tmp, path, identity, size)
            return key, future
        except Exception:
            with self.lock:
                del self.jobs[key]
            if tmp:
                tmp.cleanup()
            raise

    def run(self, app, key, tmp, path, identity, size):
        def update(stage):
            with self.lock:
                self.jobs[key].update(state="running", stage=stage)

        start = monotonic()
        event = {"event": "apk_scan", "bytes": size, "version": BOTNET_VERSION}
        result = {"state": "failed", "stage": "Failed", "error": "The scan stopped."}
        try:
            with tmp, app.app_context():
                update("Checking previous scans")
                scan_id, reused = analyze(path, identity, size, update)
                result = {"state": "done", "stage": "Complete", "id": scan_id, "cached": reused}
                event.update(scan_id=scan_id, cached=reused)
                return scan_id
        except Exception as exc:
            event.update(error=type(exc).__name__)
            message = (
                exc.description if isinstance(exc, HTTPException) else "The scan failed. Try again."
            )
            result = {"state": "failed", "stage": "Failed", "error": message}
            raise
        finally:
            with self.lock:
                self.jobs[key].update(**result, expires=monotonic() + 1800)
            event["duration_ms"] = round(1000 * (monotonic() - start))
            LOG.log(logging.INFO if "error" not in event else logging.WARNING, json.dumps(event))
