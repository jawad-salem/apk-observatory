import csv
from io import BytesIO, StringIO
from statistics import fmean, pstdev

from flask import (
    Blueprint,
    abort,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from flask_login import current_user, login_required
from sqlalchemy import func, or_

from database import BOTNET_VERSION, BOTNET_VERSIONS, MALWARE_VERSIONS, Scan, db
from pdf_generator import generate_pdf_report
from privacy_engine import assess_privacy, privacy_calls

from . import limiter
from .architecture import diagram
from .comparison import changes
from .model import category

bp = Blueprint("workspace", __name__)


def owned():
    return Scan.query.filter_by(user_id=current_user.id)


def selected(*, latest=False):
    query = owned()
    if "id" in request.args:
        key = request.args.get("id", type=int)
        if key is None:
            abort(400, description="Invalid analysis ID.")
        query = query.filter_by(id=key)
    elif "apk_name" in request.args:
        query = query.filter_by(filename=request.args["apk_name"])
    elif not latest:
        abort(400, description="Select an analysis first.")
    return query.order_by(Scan.id.desc()).first_or_404(
        description="No matching analysis in your workspace."
    )


def totals():
    counts, botnets = {}, {}
    total = 0
    for version, value, count in (
        owned()
        .with_entities(Scan.extractor_version, Scan.prediction_value, func.count(Scan.id))
        .group_by(Scan.extractor_version, Scan.prediction_value)
    ):
        total += count
        if version in MALWARE_VERSIONS:
            counts[value] = counts.get(value, 0) + count
        elif version in BOTNET_VERSIONS:
            botnets[value] = botnets.get(value, 0) + count
    return {
        "total_analyzed": total,
        "botnet_analyzed": sum(botnets.values()),
        "botnet_flagged": botnets.get(1, 0),
        "botnet_no_match": botnets.get(0, 0),
        "botnet_inconclusive": botnets.get(None, 0),
        "malware_analyzed": sum(counts.values()),
        "malware_detected": counts.get(1, 0),
        "benign": counts.get(0, 0),
        "with_predictions": counts.get(0, 0)
        + counts.get(1, 0)
        + botnets.get(0, 0)
        + botnets.get(1, 0),
    }


def privacy(scan):
    return assess_privacy(
        scan.report_features, scan.manifest, older_scan=scan.extractor_version != BOTNET_VERSION
    )


def download(data, mime, name):
    return send_file(
        BytesIO(data.encode("utf-8")), mimetype=mime, as_attachment=True, download_name=name
    )


@bp.get("/")
@login_required
def index():
    term = request.args.get("q", "").strip()[:160]
    query = owned()
    base = None
    if "base" in request.args:
        base = owned().filter_by(id=request.args.get("base", type=int)).first_or_404()
        query = query.filter(Scan.id != base.id)
    if term:
        fields = (
            Scan.filename,
            Scan.sha256,
            Scan.features["app_info"]["package_name"].as_string(),
            Scan.features["app_info"]["app_name"].as_string(),
        )
        query = query.filter(or_(*(field.icontains(term, autoescape=True) for field in fields)))
    scans = query.order_by(Scan.id.desc()).paginate(per_page=15, max_per_page=50)
    return render_template("front.html", scans=scans, term=term, base=base)


@bp.get("/compare")
@login_required
def compare():
    left = owned().filter_by(id=request.args.get("base", type=int)).first_or_404()
    right = owned().filter_by(id=request.args.get("target", type=int)).first_or_404()
    if left.id == right.id:
        abort(400, description="Choose two different scans.")
    return render_template("compare.html", left=left, right=right, changes=changes(left, right))


@bp.get("/api/jobs/<key>")
@login_required
@limiter.exempt
def job(key):
    status = current_app.extensions["scan_queue"].status(key, current_user.id)
    if status["state"] == "done":
        status["analysis_url"] = url_for("workspace.analysis", id=status["id"])
    response = jsonify(status)
    response.cache_control.no_store = True
    return response


@bp.post("/upload")
@login_required
@limiter.limit("10 per minute")
def upload():
    files = request.files.getlist("apk")
    if not files:
        abort(400, description="Choose an Android package.")
    if len(files) > 1 and request.form.get("group") != "splits":
        abort(400, description="Choose one package or group related APKs as splits.")
    file = files if request.form.get("group") == "splits" else files[0]
    key, future = current_app.extensions["scan_queue"].submit(file, current_user.id)
    if request.form.get("view") == "queue":
        return jsonify(status_url=url_for("workspace.job", key=key)), 202
    scan = owned().filter_by(id=future.result()).first_or_404()
    location = url_for("workspace.analysis", id=scan.id)
    if request.form.get("view") == "analysis":
        return redirect(location, code=303)
    if request.form.get("view") == "link":
        return jsonify(analysis_url=location)
    return jsonify(
        id=scan.id,
        apk_name=scan.filename,
        sha256=scan.sha256,
        analysis_url=location,
        message="Android package processed successfully",
        features=scan.report_features,
    )


@bp.get("/predict")
@bp.get("/analysis")
@login_required
def analysis():
    scan = selected(latest=True)
    return render_template(
        "analysis.html",
        scan=scan,
        f=scan.report_features,
        privacy_apis=sorted(privacy_calls(scan.report_features)),
    )


@bp.get("/api/predict")
@login_required
@limiter.limit("30 per minute")
def predict_api():
    if "id" in request.args or "apk_name" in request.args:
        scans = [selected()]
    else:
        query = owned().order_by(Scan.id.desc())
        if "apk_names" in request.args:
            names = [name.strip() for name in request.args["apk_names"].split(",") if name.strip()]
            if not names:
                abort(400, description="Provide at least one APK name.")
            query = query.filter(Scan.filename.in_(names))
        scans = query.all()
    return jsonify(
        [
            {
                "id": scan.id,
                "APK_Name": scan.filename,
                "Prediction": scan.label,
                "scan_type": scan.scan_type,
                "model": scan.model_name,
                "archived": scan.is_archived,
            }
            for scan in scans
        ]
    )


@bp.get("/explore")
@login_required
def explore():
    scan = selected()
    report = privacy(scan)
    if request.args.get("view") == "architecture":
        graph = diagram(scan.report_features)
        return render_template(
            "explore.html", scan=scan, report=report, architecture=graph, origins=graph["origins"]
        )
    origins = {}
    for finding in report["findings"]:
        for name in (["Manifest"] if finding["permissions"] else []) + finding["origins"]:
            origins.setdefault(name, []).append(finding["id"])
    order = {"Manifest": 0, "App namespace": 1, "Unattributed code": 3, "Caller unavailable": 4}
    return render_template(
        "explore.html",
        scan=scan,
        report=report,
        origins=sorted(origins.items(), key=lambda item: (order.get(item[0], 2), item[0])),
    )


@bp.get("/privacy_score")
@login_required
def privacy_score():
    scan = selected()
    return render_template("privacy_score.html", scan=scan, report=privacy(scan))


@bp.get("/api/privacy_score")
@login_required
def privacy_api():
    scan = selected()
    return jsonify(apk_name=scan.filename, privacy_analysis=privacy(scan))


@bp.get("/api/statistics")
@login_required
def statistics():
    return jsonify(totals())


@bp.get("/view_manifest")
@login_required
def manifest():
    return render_template("manifest_viewer.html", scan=selected())


@bp.get("/download_manifest")
@login_required
def manifest_download():
    scan = selected()
    if not scan.manifest:
        abort(404, description="Upload this APK again to extract its manifest.")
    return download(scan.manifest, "application/xml", scan.filename + "_AndroidManifest.xml")


@bp.get("/download")
@login_required
def download_csv():
    rows = owned().order_by(Scan.id).all()
    if not rows:
        abort(404, description="Analyze an APK first.")
    output = StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(
        [
            "APK_Name",
            "Prediction",
            "Prediction_Value",
            "Prediction_Time",
            "Analysis_ID",
            "SHA256",
            "Model",
        ]
    )
    for scan in rows:
        name = scan.filename
        if name.startswith(("=", "+", "-", "@", "\t", "\r")):
            name = "'" + name
        writer.writerow(
            [
                name,
                scan.label,
                scan.prediction_value,
                scan.prediction_time if scan.prediction_value is not None else "",
                scan.id,
                scan.sha256,
                scan.model_name,
            ]
        )
    return download(output.getvalue(), "text/csv", "prediction_results.csv")


@bp.get("/api/generate_pdf")
@login_required
@limiter.limit("10 per minute")
def pdf_report():
    scan = selected()
    info = {
        "file_name": scan.filename,
        "file_size": f"{scan.file_size:,} bytes",
        "analysis_time": str(scan.created_at),
        "sha256": scan.sha256 or "Unavailable",
    }
    buffer = generate_pdf_report(scan, {**scan.report_features, "file_info": info}, privacy(scan))
    return send_file(
        buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=scan.filename + "_report.pdf",
    )


def importances():
    model = current_app.extensions["botnet_model"]
    total = sum(model.importances)
    rows = [
        {
            "feature": name,
            "importance": weight / total,
            "category": category(name),
        }
        for name, weight in zip(model.names, model.importances, strict=True)
    ]
    rows.sort(key=lambda row: -row["importance"])
    for rank, row in enumerate(rows, 1):
        row["rank"] = rank
    return rows


@bp.get("/feature_importance")
@login_required
def feature_importance():
    rows = importances()
    return jsonify(
        total_features=len(rows),
        top_features=rows[:20],
        least_important=rows[-10:],
        feature_importance=rows,
    )


@bp.get("/feature_analysis")
@login_required
def feature_analysis():
    rows = importances()
    values = [row["importance"] for row in rows]
    grouped = {}
    for row in rows:
        grouped.setdefault(row["category"], []).append(row["importance"])
    return jsonify(
        total_features=len(rows),
        non_zero_features=sum(v > 0 for v in values),
        permissions_count=len(grouped.get("Permissions", [])),
        api_calls_count=len(grouped.get("API calls", [])),
        group_counts={group: len(items) for group, items in grouped.items()},
        importance_stats={
            "average": fmean(values),
            "maximum": max(values),
            "minimum": min(values),
            "std_deviation": pstdev(values),
        },
        category_importance={group: sum(items) for group, items in grouped.items()},
    )


@bp.post("/clear")
@login_required
@limiter.limit("5 per hour")
def clear():
    def remove():
        owned().delete(synchronize_session=False)
        db.session.commit()

    current_app.extensions["scan_queue"].clear(current_user.id, remove)
    if request.form.get("view") == "workspace":
        return redirect(url_for("workspace.index"), code=303)
    return jsonify(message="Your analysis history was cleared.")
