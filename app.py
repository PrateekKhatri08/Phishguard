"""PhishGuard Flask backend: validate -> extract features -> score -> respond."""
import os

from flask import Flask, jsonify, render_template, request

import database
from detector import InvalidURLError, analyze_url

MAX_BULK_URLS = 50


def create_app(db_path=None, history_enabled=True):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 128 * 1024  # bulk scans carry up to 50 URLs
    app.config["DB_PATH"] = db_path or os.environ.get(
        "PHISHGUARD_DB", os.path.join(os.path.dirname(os.path.abspath(__file__)), "phishguard.db")
    )
    app.config["HISTORY_ENABLED"] = history_enabled
    if history_enabled:
        database.init_db(app.config["DB_PATH"])

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    @app.get("/")
    def index():
        return render_template("index.html", history_enabled=app.config["HISTORY_ENABLED"])

    @app.post("/api/scan")
    def scan():
        request.max_content_length = 8 * 1024  # a single-URL request is tiny
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or "url" not in data:
            return jsonify(error="Send a JSON body like {\"url\": \"...\"}."), 400
        try:
            result = analyze_url(data["url"])
        except InvalidURLError as exc:
            return jsonify(error=str(exc)), 400
        if app.config["HISTORY_ENABLED"]:
            database.save_scan(app.config["DB_PATH"], result.url, result.score, result.level)
        return jsonify(result.to_dict())

    @app.post("/api/bulk")
    def bulk():
        data = request.get_json(silent=True)
        urls = data.get("urls") if isinstance(data, dict) else None
        if not isinstance(urls, list) or not urls:
            return jsonify(error="Send a JSON body like {\"urls\": [\"...\", \"...\"]}."), 400
        if len(urls) > MAX_BULK_URLS:
            return jsonify(error=f"Scan at most {MAX_BULK_URLS} URLs at a time."), 400
        results = []
        for raw in urls:
            item = {"input": raw if isinstance(raw, str) else "", "url": "", "score": None,
                    "level": "", "rules": [], "error": ""}
            try:
                r = analyze_url(raw)
            except InvalidURLError as exc:
                item["error"] = str(exc)
            else:
                item.update(url=r.url, score=r.score, level=r.level,
                            rules=[x["rule"] for x in r.reasons])
                if app.config["HISTORY_ENABLED"]:
                    database.save_scan(app.config["DB_PATH"], r.url, r.score, r.level)
            results.append(item)
        counts = {"Low": 0, "Medium": 0, "High": 0, "Invalid": 0}
        for item in results:
            counts[item["level"] or "Invalid"] += 1
        return jsonify(results=results, counts=counts)

    @app.get("/api/history")
    def history():
        if not app.config["HISTORY_ENABLED"]:
            return jsonify(history=[])
        return jsonify(history=database.recent_scans(app.config["DB_PATH"]))

    @app.post("/api/history/clear")
    def clear():
        if app.config["HISTORY_ENABLED"]:
            database.clear_history(app.config["DB_PATH"])
        return jsonify(ok=True)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
