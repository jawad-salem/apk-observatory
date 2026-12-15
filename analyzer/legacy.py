"""Explicit, read-only import from the earlier shared schema."""

import click
from flask.cli import with_appcontext
from sqlalchemy import MetaData, Table, inspect, select

from database import Scan, User, db


@click.command("import-legacy")
@click.option("--username", required=True)
@click.option("--apk-id", type=int, multiple=True, required=True)
@with_appcontext
def import_legacy(username, apk_id):
    """Copy specified historical analyses to an account with known ownership."""
    user = User.query.filter_by(username=username).one_or_none()
    if user is None:
        raise click.ClickException("Unknown account.")
    schema = MetaData()
    tables = set(inspect(db.engine).get_table_names())
    if "apks" not in tables:
        raise click.ClickException("No legacy APK table in this database.")

    def read(table, field, value):
        if table not in tables:
            return {}
        source = Table(table, schema, autoload_with=db.engine)
        record = (
            db.session.execute(select(source).where(source.c[field] == value)).mappings().first()
        )
        return {k: v for k, v in (record or {}).items() if k not in {"id", "apk_id"}}

    for key in dict.fromkeys(apk_id):
        if Scan.query.filter_by(user_id=user.id, legacy_id=key).first():
            continue
        apk = read("apks", "id", key)
        if not apk:
            raise click.ClickException(f"Unknown legacy APK {key}.")
        features = read("features", "apk_id", key)
        features["app_info"] = read("app_info", "apk_id", key)
        cert = read("certificates", "apk_id", key)
        cert["signing_schemes"] = (
            (cert.get("signing_schemes") or "").split(",") if cert.get("signing_schemes") else []
        )
        features["certificate"] = cert
        old = read("predictions", "apk_id", key)
        db.session.add(
            Scan(
                user_id=user.id,
                legacy_id=key,
                filename=apk["filename"],
                file_size=apk["file_size"],
                created_at=apk["analysis_time"] or apk["upload_time"],
                features=features,
                prediction_value=old.get("prediction_value"),
                prediction_time=old.get("prediction_time"),
                extractor_version="legacy",
                model_name="Original random forest (archived)",
            )
        )
    db.session.commit()
    click.echo("Selected historical records are available in the account.")
