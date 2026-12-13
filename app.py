"""Crontab Security Auditor — Flask web UI (port 3131).

Paste or upload your own crontab / cron.d text and get a score out of
100 with per-line findings and plain-English fixes. Defensive only:
the text is analysed offline and no cron job is ever executed,
installed, or modified. Likely secrets are redacted before storage.
"""

import os

from flask import Flask, abort, redirect, render_template, request, url_for

import db as dbmod
from checker import audit_crontab
from demo_data import DEMO_CRONTABS, run_demo
from report import to_markdown

DEFAULT_DB = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "crontab_audits.db"
)
MAX_UPLOAD_BYTES = 512 * 1024


def create_app(db_path=None):
    app = Flask(__name__)
    app.config["DB_PATH"] = db_path or DEFAULT_DB
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES

    def conn():
        return dbmod.init_db(app.config["DB_PATH"])

    def save_and_show(result):
        with conn() as c:
            audit_id = dbmod.save_audit(c, result)
        return redirect(url_for("show_audit", audit_id=audit_id))

    @app.route("/")
    def index():
        with conn() as c:
            history = dbmod.list_audits(c)
        return render_template("index.html", demos=DEMO_CRONTABS,
                               history=history)

    @app.route("/audit", methods=["POST"])
    def audit():
        demo = (request.form.get("demo") or "").strip()
        if demo:
            result = run_demo(demo)
            if result is None:
                abort(404)
            return save_and_show(result)
        text = request.form.get("crontab") or ""
        upload = request.files.get("file")
        if upload is not None and upload.filename:
            raw = upload.read(MAX_UPLOAD_BYTES + 1)
            if len(raw) > MAX_UPLOAD_BYTES:
                abort(413)
            text = raw.decode("utf-8", errors="replace")
        if not text.strip():
            abort(400)
        name = (request.form.get("name") or "My crontab").strip()
        system = request.form.get("system") == "on"
        result = audit_crontab(text, name=name, system=system)
        return save_and_show(result)

    @app.route("/audit/<int:audit_id>")
    def show_audit(audit_id):
        with conn() as c:
            audit = dbmod.get_audit(c, audit_id)
        if audit is None:
            abort(404)
        return render_template("report.html", audit=audit)

    @app.route("/audit/<int:audit_id>.md")
    def show_markdown(audit_id):
        with conn() as c:
            audit = dbmod.get_audit(c, audit_id)
        if audit is None:
            abort(404)
        return app.response_class(to_markdown(audit),
                                  mimetype="text/markdown")

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=3131, debug=False)
