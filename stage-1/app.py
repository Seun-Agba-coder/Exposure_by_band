"""Exposure stage-1 service. Spec: challenges/exposure/spec/stage-1.md."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse, parse_qs

DB_PATH = os.environ.get("STATE_PATH") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "state.db")
LOCK = threading.RLock()

VER_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
PKG_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

conn = None


def db():
    global conn
    if conn is None:
        d = os.path.dirname(DB_PATH)
        if d:
            os.makedirs(d, exist_ok=True)
        conn = sqlite3.connect(DB_PATH, check_same_thread=False, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA busy_timeout=5000")
        _schema(conn)
    return conn


def _schema(c):
    c.executescript("""
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS teams(team_id TEXT PRIMARY KEY, token TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS deployments(deployment_id TEXT PRIMARY KEY, team_id TEXT NOT NULL, criticality INTEGER NOT NULL, windows_json TEXT NOT NULL, last_scan_day INTEGER);
CREATE TABLE IF NOT EXISTS current_packages(deployment_id TEXT NOT NULL, package TEXT NOT NULL, version TEXT NOT NULL, PRIMARY KEY(deployment_id, package));
CREATE INDEX IF NOT EXISTS idx_pkg_by_package ON current_packages(package, deployment_id);
CREATE TABLE IF NOT EXISTS releases(package TEXT NOT NULL, version TEXT NOT NULL, day INTEGER NOT NULL, PRIMARY KEY(package, version));
CREATE INDEX IF NOT EXISTS idx_releases_pkg ON releases(package, version);
CREATE TABLE IF NOT EXISTS advisories(advisory_id TEXT PRIMARY KEY, package TEXT NOT NULL, ranges_json TEXT NOT NULL, severity INTEGER NOT NULL, likelihood INTEGER NOT NULL, published_day INTEGER NOT NULL, exploited_day INTEGER);
CREATE INDEX IF NOT EXISTS idx_adv_pkg ON advisories(package);
CREATE TABLE IF NOT EXISTS exposures(deployment_id TEXT NOT NULL, advisory_id TEXT NOT NULL, opened_day INTEGER NOT NULL, fix_by INTEGER NOT NULL, version TEXT NOT NULL, PRIMARY KEY(deployment_id, advisory_id));
CREATE TABLE IF NOT EXISTS plans(day INTEGER PRIMARY KEY, slots INTEGER NOT NULL, upgrades_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS idem(caller TEXT NOT NULL, key TEXT NOT NULL, path TEXT NOT NULL, body TEXT NOT NULL, status INTEGER NOT NULL, response TEXT NOT NULL, PRIMARY KEY(caller, key));
CREATE TABLE IF NOT EXISTS ever_tokens(token TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS change_log(deployment_id TEXT NOT NULL, day INTEGER NOT NULL, criticality INTEGER, windows_json TEXT);
CREATE TABLE IF NOT EXISTS scan_log(deployment_id TEXT NOT NULL, day INTEGER NOT NULL, packages_json TEXT NOT NULL);
""")
    row = c.execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()
    if row is None:
        c.execute("INSERT INTO meta(k,v) VALUES('highest_day','0')")


def is_int(v):
    return type(v) is int


def is_valid_version(s):
    return isinstance(s, str) and VER_RE.fullmatch(s) is not None


def vtuple(s):
    return tuple(int(x) for x in s.split("."))


def is_pkg(s):
    return isinstance(s, str) and PKG_RE.fullmatch(s) is not None


def is_id(s):
    return isinstance(s, str) and ID_RE.fullmatch(s) is not None


def is_token(s):
    return isinstance(s, str) and len(s) >= 1


def canon(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def err_body(code):
    return {"error": {"code": code, "message": code}}


def in_ranges(ranges, version):
    vt = vtuple(version)
    for r in ranges:
        intro = r["introduced"]
        fixed = r["fixed"]
        if intro is not None and vt < vtuple(intro):
            continue
        if fixed is not None and vt >= vtuple(fixed):
            continue
        return True
    return False


def fix_delta(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def highest_day():
    r = db().execute("SELECT v FROM meta WHERE k='highest_day'").fetchone()
    return int(r["v"]) if r else 0


def set_meta(k, v):
    db().execute("INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)", (k, str(v)))


def resolve_caller(headers):
    auth = headers.get("Authorization")
    if not auth or not auth.startswith("Bearer "):
        return None, None
    token = auth[len("Bearer "):]
    if token == "":
        return None, None
    c = db()
    feed = c.execute("SELECT v FROM meta WHERE k='feed_token'").fetchone()
    if feed and feed["v"] == token:
        return "feed", None
    scan = c.execute("SELECT v FROM meta WHERE k='scanner_token'").fetchone()
    if scan and scan["v"] == token:
        return "scanner", None
    ops = c.execute("SELECT v FROM meta WHERE k='ops_token'").fetchone()
    if ops and ops["v"] == token:
        return "ops", None
    r = c.execute("SELECT team_id FROM teams WHERE token=?", (token,)).fetchone()
    if r:
        return "team", r["team_id"]
    return None, None


def caller_scope(caller, team_id):
    if caller == "team":
        return "team:" + team_id
    return caller


def deployment_json(deployment_id):
    c = db()
    d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
    if not d:
        return None
    pkgs = c.execute("SELECT package, version FROM current_packages WHERE deployment_id=? ORDER BY package", (deployment_id,)).fetchall()
    return {"deployment_id": d["deployment_id"], "team_id": d["team_id"], "criticality": d["criticality"],
            "windows": json.loads(d["windows_json"]),
            "packages": [{"package": r["package"], "version": r["version"]} for r in pkgs],
            "last_scan_day": d["last_scan_day"]}


def advisory_json(advisory_id):
    r = db().execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
    if not r:
        return None
    return {"advisory_id": r["advisory_id"], "package": r["package"], "ranges": json.loads(r["ranges_json"]),
            "severity": r["severity"], "likelihood": r["likelihood"],
            "published_day": r["published_day"], "exploited_day": r["exploited_day"]}


def validate_windows(w):
    if not isinstance(w, list) or len(w) == 0:
        return False
    if any(type(x) is not int or x < 0 or x > 6 for x in w):
        return False
    return len(set(w)) == len(w)


def validate_ranges(ranges):
    if not isinstance(ranges, list) or len(ranges) < 1 or len(ranges) > 10:
        return False
    for r in ranges:
        if not isinstance(r, dict) or set(r.keys()) != {"introduced", "fixed"}:
            return False
        a, b = r["introduced"], r["fixed"]
        for v in (a, b):
            if v is not None and not is_valid_version(v):
                return False
        if a is not None and b is not None and not (vtuple(a) < vtuple(b)):
            return False
    return True


def idem_get(scope, key):
    return db().execute("SELECT path, body, status, response FROM idem WHERE caller=? AND key=?", (scope, key)).fetchone()


def idem_put(scope, key, path, canon_body, status, resp_json):
    db().execute("INSERT INTO idem(caller,key,path,body,status,response) VALUES(?,?,?,?,?,?)",
                 (scope, key, path, canon_body, status, json.dumps(resp_json)))


def weight(crit, sev, exploited_day, fix_by, d):
    w = crit * sev
    if exploited_day is not None and exploited_day <= d:
        w *= 10
    if d > fix_by:
        w *= 5
    return w


def compute_plan_slots(day, slots):
    c = db()
    rows = c.execute("SELECT e.deployment_id, e.advisory_id, e.opened_day, e.fix_by, e.version, a.package, a.ranges_json, a.severity, a.exploited_day, d.criticality, d.windows_json FROM exposures e JOIN advisories a ON a.advisory_id=e.advisory_id JOIN deployments d ON d.deployment_id=e.deployment_id").fetchall()
    cands = []
    for r in rows:
        win = json.loads(r["windows_json"])
        if (day % 7) not in win:
            continue
        ranges = json.loads(r["ranges_json"])
        cur_v = r["version"]
        rels = c.execute("SELECT version FROM releases WHERE package=?", (r["package"],)).fetchall()
        rel_versions = sorted((x["version"] for x in rels), key=vtuple)
        closing = None
        for rv in rel_versions:
            if vtuple(rv) > vtuple(cur_v) and not in_ranges(ranges, rv):
                closing = rv
                break
        if closing is None:
            continue
        w = weight(r["criticality"], r["severity"], r["exploited_day"], r["fix_by"], day)
        cands.append((w, r["deployment_id"], r["advisory_id"], r["package"], closing))
    cands.sort(key=lambda t: (-t[0], t[1], t[2]))
    upgrades = []
    seen = set()
    for _w, dep, _adv, pkg, closing in cands:
        if len(upgrades) >= slots:
            break
        k = (dep, pkg)
        if k in seen:
            continue
        seen.add(k)
        upgrades.append({"deployment_id": dep, "package": pkg, "version": closing})
    return upgrades


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send_json(self, status, payload):
        body = b"" if payload is None else json.dumps(payload).encode()
        self.send_response(status)
        if body:
            self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def raw_body(self):
        ln = self.headers.get("Content-Length")
        try:
            n = int(ln) if ln else 0
        except ValueError:
            n = 0
        return self.rfile.read(n) if n > 0 else b""

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def do_PUT(self):
        self.route("PUT")

    def do_PATCH(self):
        self.route("PATCH")

    def do_DELETE(self):
        self.route("DELETE")

    def route(self, method):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = {k: v[0] for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
        raw = self.raw_body() if method in ("POST", "PUT", "PATCH") else b""
        with LOCK:
            try:
                status, payload = self.dispatch(method, path, query, raw)
            except Exception:
                status, payload = 500, {"error": {"code": "internal", "message": "internal"}}
        self.send_json(status, payload)

    def dispatch(self, method, path, query, raw):
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        if method == "POST" and path == "/_test/reset":
            return self.h_reset(raw)
        if method == "GET" and path == "/_test/export":
            return self.h_export()
        if method == "POST" and path == "/_test/import":
            return self.h_import(raw)
        if method == "POST" and path == "/tokens":
            return self.h_tokens(raw, path)
        if method == "POST" and path == "/releases":
            return self.h_releases(raw, path)
        if method == "POST" and path == "/advisories":
            return self.h_advisories(raw, path)
        if method == "POST" and path.startswith("/advisories/") and path.endswith("/exploited"):
            aid = unquote(path[len("/advisories/"):-len("/exploited")].strip("/"))
            return self.h_exploited(raw, path, aid)
        if method == "GET" and path.startswith("/advisories/"):
            aid = unquote(path[len("/advisories/"):].strip("/"))
            return self.h_get_advisory(aid)
        if method == "POST" and path.startswith("/deployments/") and path.endswith("/scans"):
            did = unquote(path[len("/deployments/"):-len("/scans")].strip("/"))
            return self.h_scans(raw, path, did)
        if method == "POST" and path.startswith("/deployments/") and path.endswith("/changes"):
            did = unquote(path[len("/deployments/"):-len("/changes")].strip("/"))
            return self.h_changes(raw, path, did)
        if method == "GET" and path.startswith("/deployments/"):
            did = unquote(path[len("/deployments/"):].strip("/"))
            return self.h_get_deployment(did)
        if method == "GET" and path == "/exposures":
            return self.h_exposures(query)
        if method == "POST" and path == "/plans":
            return self.h_plans(raw, path)
        if method == "GET" and path == "/summary":
            return self.h_summary()
        return 404, err_body("not_found")

    def parse_json(self, raw):
        if not raw:
            return None
        try:
            v = json.loads(raw)
        except ValueError:
            return None
        return v if isinstance(v, dict) else None

    def auth(self, allowed):
        caller, team = resolve_caller(self.headers)
        if caller is None:
            return None, None, (401, err_body("unauthenticated"))
        if caller not in allowed:
            return None, None, (403, err_body("forbidden"))
        return caller, team, None

    def idem_key(self):
        k = self.headers.get("Idempotency-Key")
        if k is None or len(k) < 1 or len(k) > 200:
            return None
        return k

    def h_reset(self, raw):
        body = self.parse_json(raw)
        if body is None or set(body.keys()) != {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}:
            return 422, err_body("validation_failed")
        teams, deps = body["teams"], body["deployments"]
        ft, st, ot = body["feed_token"], body["scanner_token"], body["ops_token"]
        if not isinstance(teams, list) or not isinstance(deps, list):
            return 422, err_body("validation_failed")
        if not (is_token(ft) and is_token(st) and is_token(ot)):
            return 422, err_body("validation_failed")
        team_ids, dep_ids, toks = set(), set(), {ft, st, ot}
        if len(toks) != 3:
            return 422, err_body("validation_failed")
        for t in teams:
            if not isinstance(t, dict) or set(t.keys()) != {"team_id", "token"}:
                return 422, err_body("validation_failed")
            if not is_id(t["team_id"]) or not is_token(t["token"]):
                return 422, err_body("validation_failed")
            if t["team_id"] in team_ids or t["token"] in toks:
                return 422, err_body("validation_failed")
            team_ids.add(t["team_id"])
            toks.add(t["token"])
        for d in deps:
            if not isinstance(d, dict) or set(d.keys()) != {"deployment_id", "team_id", "criticality", "windows"}:
                return 422, err_body("validation_failed")
            if not is_id(d["deployment_id"]) or not is_id(d["team_id"]):
                return 422, err_body("validation_failed")
            if not is_int(d["criticality"]) or d["criticality"] < 1 or d["criticality"] > 5:
                return 422, err_body("validation_failed")
            if not validate_windows(d["windows"]):
                return 422, err_body("validation_failed")
            if d["deployment_id"] in dep_ids or d["team_id"] not in team_ids:
                return 422, err_body("validation_failed")
            dep_ids.add(d["deployment_id"])
        c = db()
        c.execute("BEGIN")
        try:
            c.execute("DELETE FROM idem")
            c.execute("DELETE FROM ever_tokens")
            c.execute("DELETE FROM plans")
            c.execute("DELETE FROM exposures")
            c.execute("DELETE FROM scan_log")
            c.execute("DELETE FROM change_log")
            c.execute("DELETE FROM current_packages")
            c.execute("DELETE FROM releases")
            c.execute("DELETE FROM advisories")
            c.execute("DELETE FROM deployments")
            c.execute("DELETE FROM teams")
            c.execute("DELETE FROM meta")
            c.execute("INSERT INTO meta(k,v) VALUES('highest_day','0')")
            c.execute("INSERT INTO meta(k,v) VALUES('feed_token',?)", (ft,))
            c.execute("INSERT INTO meta(k,v) VALUES('scanner_token',?)", (st,))
            c.execute("INSERT INTO meta(k,v) VALUES('ops_token',?)", (ot,))
            for t in teams:
                c.execute("INSERT INTO teams(team_id,token) VALUES(?,?)", (t["team_id"], t["token"]))
                c.execute("INSERT INTO ever_tokens(token) VALUES(?)", (t["token"],))
            for t in (ft, st, ot):
                c.execute("INSERT INTO ever_tokens(token) VALUES(?)", (t,))
            for d in deps:
                c.execute("INSERT INTO deployments(deployment_id,team_id,criticality,windows_json,last_scan_day) VALUES(?,?,?,?,NULL)",
                          (d["deployment_id"], d["team_id"], d["criticality"], json.dumps(d["windows"])))
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            return 422, err_body("validation_failed")
        return 204, None

    def h_export(self):
        c = db()
        fed = c.execute("SELECT v FROM meta WHERE k='feed_token'").fetchone()
        sca = c.execute("SELECT v FROM meta WHERE k='scanner_token'").fetchone()
        op = c.execute("SELECT v FROM meta WHERE k='ops_token'").fetchone()
        doc = {"format": "exposure-stage1-v1", "highest_day": highest_day(),
               "feed_token": fed["v"] if fed else None, "scanner_token": sca["v"] if sca else None,
               "ops_token": op["v"] if op else None,
               "teams": [{"team_id": r["team_id"], "token": r["token"]} for r in c.execute("SELECT * FROM teams ORDER BY team_id").fetchall()],
               "deployments": [{"deployment_id": r["deployment_id"], "team_id": r["team_id"], "criticality": r["criticality"], "windows": json.loads(r["windows_json"]), "last_scan_day": r["last_scan_day"]} for r in c.execute("SELECT * FROM deployments ORDER BY deployment_id").fetchall()],
               "current_packages": [{"deployment_id": r["deployment_id"], "package": r["package"], "version": r["version"]} for r in c.execute("SELECT * FROM current_packages ORDER BY deployment_id, package").fetchall()],
               "releases": [{"package": r["package"], "version": r["version"], "day": r["day"]} for r in c.execute("SELECT * FROM releases ORDER BY package, version").fetchall()],
               "advisories": [{"advisory_id": r["advisory_id"], "package": r["package"], "ranges": json.loads(r["ranges_json"]), "severity": r["severity"], "likelihood": r["likelihood"], "published_day": r["published_day"], "exploited_day": r["exploited_day"]} for r in c.execute("SELECT * FROM advisories ORDER BY advisory_id").fetchall()],
               "exposures": [{"deployment_id": r["deployment_id"], "advisory_id": r["advisory_id"], "opened_day": r["opened_day"], "fix_by": r["fix_by"], "version": r["version"]} for r in c.execute("SELECT * FROM exposures ORDER BY deployment_id, advisory_id").fetchall()],
               "plans": [{"day": r["day"], "slots": r["slots"], "upgrades": json.loads(r["upgrades_json"])} for r in c.execute("SELECT * FROM plans ORDER BY day").fetchall()],
               "idem": [{"caller": r["caller"], "key": r["key"], "path": r["path"], "body": r["body"], "status": r["status"], "response": r["response"]} for r in c.execute("SELECT * FROM idem ORDER BY caller, key").fetchall()],
               "ever_tokens": [r["token"] for r in c.execute("SELECT * FROM ever_tokens ORDER BY token").fetchall()],
               "change_log": [{"deployment_id": r["deployment_id"], "day": r["day"], "criticality": r["criticality"], "windows": json.loads(r["windows_json"]) if r["windows_json"] else None} for r in c.execute("SELECT * FROM change_log ORDER BY day").fetchall()],
               "scan_log": [{"deployment_id": r["deployment_id"], "day": r["day"], "packages": json.loads(r["packages_json"])} for r in c.execute("SELECT * FROM scan_log ORDER BY day").fetchall()]}
        return 200, doc

    def h_import(self, raw):
        body = self.parse_json(raw)
        if body is None or body.get("format") != "exposure-stage1-v1":
            return 422, err_body("validation_failed")
        try:
            hd = body["highest_day"]
            if not is_int(hd) or hd < 0:
                return 422, err_body("validation_failed")
            for k in ("feed_token", "scanner_token", "ops_token", "teams", "deployments", "current_packages", "releases", "advisories", "exposures", "plans", "idem", "ever_tokens"):
                if k not in body:
                    return 422, err_body("validation_failed")
            if set(body.keys()) != {"format", "highest_day", "feed_token", "scanner_token", "ops_token", "teams", "deployments", "current_packages", "releases", "advisories", "exposures", "plans", "idem", "ever_tokens", "change_log", "scan_log"}:
                return 422, err_body("validation_failed")
            for k in ("feed_token", "scanner_token", "ops_token"):
                if body[k] is not None and not is_token(body[k]):
                    return 422, err_body("validation_failed")
            c = db()
            c.execute("BEGIN")
            c.execute("DELETE FROM idem")
            c.execute("DELETE FROM ever_tokens")
            c.execute("DELETE FROM plans")
            c.execute("DELETE FROM exposures")
            c.execute("DELETE FROM scan_log")
            c.execute("DELETE FROM change_log")
            c.execute("DELETE FROM current_packages")
            c.execute("DELETE FROM releases")
            c.execute("DELETE FROM advisories")
            c.execute("DELETE FROM deployments")
            c.execute("DELETE FROM teams")
            c.execute("DELETE FROM meta")
            c.execute("INSERT INTO meta(k,v) VALUES('highest_day',?)", (str(hd),))
            for k in ("feed_token", "scanner_token", "ops_token"):
                if body[k] is not None:
                    c.execute("INSERT INTO meta(k,v) VALUES(?,?)", (k, body[k]))
            for t in body["teams"]:
                if set(t.keys()) != {"team_id", "token"} or not is_id(t["team_id"]) or not is_token(t["token"]):
                    raise ValueError("team")
                c.execute("INSERT INTO teams(team_id,token) VALUES(?,?)", (t["team_id"], t["token"]))
            for d in body["deployments"]:
                if set(d.keys()) != {"deployment_id", "team_id", "criticality", "windows", "last_scan_day"}:
                    raise ValueError("dep")
                if not is_id(d["deployment_id"]) or not is_id(d["team_id"]) or not is_int(d["criticality"]) or not validate_windows(d["windows"]):
                    raise ValueError("dep")
                if d["last_scan_day"] is not None and not (is_int(d["last_scan_day"]) and d["last_scan_day"] >= 0):
                    raise ValueError("dep")
                c.execute("INSERT INTO deployments(deployment_id,team_id,criticality,windows_json,last_scan_day) VALUES(?,?,?,?,?)",
                          (d["deployment_id"], d["team_id"], d["criticality"], json.dumps(d["windows"]), d["last_scan_day"]))
            for p in body["current_packages"]:
                if set(p.keys()) != {"deployment_id", "package", "version"} or not is_id(p["deployment_id"]) or not is_pkg(p["package"]) or not is_valid_version(p["version"]):
                    raise ValueError("pkg")
                c.execute("INSERT INTO current_packages(deployment_id,package,version) VALUES(?,?,?)", (p["deployment_id"], p["package"], p["version"]))
            for r in body["releases"]:
                if set(r.keys()) != {"package", "version", "day"} or not is_pkg(r["package"]) or not is_valid_version(r["version"]) or not is_int(r["day"]):
                    raise ValueError("rel")
                c.execute("INSERT INTO releases(package,version,day) VALUES(?,?,?)", (r["package"], r["version"], r["day"]))
            for a in body["advisories"]:
                if set(a.keys()) != {"advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"}:
                    raise ValueError("adv")
                if not is_id(a["advisory_id"]) or not is_pkg(a["package"]) or not validate_ranges(a["ranges"]):
                    raise ValueError("adv")
                if not is_int(a["severity"]) or not (0 <= a["severity"] <= 100) or not is_int(a["likelihood"]) or not (0 <= a["likelihood"] <= 1000):
                    raise ValueError("adv")
                if not is_int(a["published_day"]) or (a["exploited_day"] is not None and not is_int(a["exploited_day"])):
                    raise ValueError("adv")
                c.execute("INSERT INTO advisories(advisory_id,package,ranges_json,severity,likelihood,published_day,exploited_day) VALUES(?,?,?,?,?,?,?)",
                          (a["advisory_id"], a["package"], json.dumps(a["ranges"]), a["severity"], a["likelihood"], a["published_day"], a["exploited_day"]))
            for e in body["exposures"]:
                if set(e.keys()) != {"deployment_id", "advisory_id", "opened_day", "fix_by", "version"} or not is_id(e["deployment_id"]) or not is_id(e["advisory_id"]) or not is_valid_version(e["version"]):
                    raise ValueError("exp")
                c.execute("INSERT INTO exposures(deployment_id,advisory_id,opened_day,fix_by,version) VALUES(?,?,?,?,?)",
                          (e["deployment_id"], e["advisory_id"], e["opened_day"], e["fix_by"], e["version"]))
            for p in body["plans"]:
                if set(p.keys()) != {"day", "slots", "upgrades"} or not is_int(p["day"]) or not is_int(p["slots"]) or not isinstance(p["upgrades"], list):
                    raise ValueError("plan")
                c.execute("INSERT INTO plans(day,slots,upgrades_json) VALUES(?,?,?)", (p["day"], p["slots"], json.dumps(p["upgrades"])))
            for i in body["idem"]:
                if set(i.keys()) != {"caller", "key", "path", "body", "status", "response"} or not isinstance(i["caller"], str) or not isinstance(i["key"], str) or not isinstance(i["path"], str) or not isinstance(i["body"], str) or not is_int(i["status"]) or not isinstance(i["response"], str):
                    raise ValueError("idem")
                json.loads(i["response"])
                c.execute("INSERT INTO idem(caller,key,path,body,status,response) VALUES(?,?,?,?,?,?)",
                          (i["caller"], i["key"], i["path"], i["body"], i["status"], i["response"]))
            for t in body["ever_tokens"]:
                if not isinstance(t, str):
                    raise ValueError("ever")
                c.execute("INSERT INTO ever_tokens(token) VALUES(?)", (t,))
            for ch in body["change_log"]:
                c.execute("INSERT INTO change_log(deployment_id,day,criticality,windows_json) VALUES(?,?,?,?)",
                          (ch["deployment_id"], ch["day"], ch["criticality"], json.dumps(ch["windows"]) if ch["windows"] is not None else None))
            for s in body["scan_log"]:
                c.execute("INSERT INTO scan_log(deployment_id,day,packages_json) VALUES(?,?,?)",
                          (s["deployment_id"], s["day"], json.dumps(s["packages"])))
            c.execute("COMMIT")
        except Exception:
            try:
                db().execute("ROLLBACK")
            except Exception:
                pass
            return 422, err_body("validation_failed")
        return 204, None

    def h_tokens(self, raw, path):
        caller, team, e = self.auth({"ops"})
        if e:
            return e
        body = self.parse_json(raw)
        if body is None:
            return 422, err_body("validation_failed")
        keys = set(body.keys())
        mode, new_tok, day = None, None, None
        if keys == {"team_id", "token", "day"}:
            if not is_id(body["team_id"]) or not is_token(body["token"]) or not is_int(body["day"]) or body["day"] < 0:
                return 422, err_body("validation_failed")
            mode, new_tok, day = "team", body["token"], body["day"]
            target = body["team_id"]
        elif keys == {"role", "token", "day"}:
            if body["role"] not in ("feed", "scanner") or not is_token(body["token"]) or not is_int(body["day"]) or body["day"] < 0:
                return 422, err_body("validation_failed")
            mode, new_tok, day = body["role"], body["token"], body["day"]
            target = body["role"]
        elif keys == {"feed", "token", "day"}:
            if not is_token(body["token"]) or not is_int(body["day"]) or body["day"] < 0 or body["feed"] not in (True, "feed"):
                return 422, err_body("validation_failed")
            mode, new_tok, day = "feed", body["token"], body["day"]
            target = "feed"
        elif keys == {"scanner", "token", "day"}:
            if not is_token(body["token"]) or not is_int(body["day"]) or body["day"] < 0 or body["scanner"] not in (True, "scanner"):
                return 422, err_body("validation_failed")
            mode, new_tok, day = "scanner", body["token"], body["day"]
            target = "scanner"
        elif keys == {"feed", "day"}:
            if not is_token(body["feed"]) or not is_int(body["day"]) or body["day"] < 0:
                return 422, err_body("validation_failed")
            mode, new_tok, day = "feed", body["feed"], body["day"]
            target = "feed"
        elif keys == {"scanner", "day"}:
            if not is_token(body["scanner"]) or not is_int(body["day"]) or body["day"] < 0:
                return 422, err_body("validation_failed")
            mode, new_tok, day = "scanner", body["scanner"], body["day"]
            target = "scanner"
        else:
            return 422, err_body("validation_failed")
        key = self.idem_key()
        if key is None:
            return 422, err_body("validation_failed")
        scope = caller_scope(caller, team)
        cb = canon(body)
        hit = idem_get(scope, key)
        if hit:
            if hit["path"] != path or hit["body"] != cb:
                return 409, err_body("idempotency_key_reuse")
            return hit["status"], json.loads(hit["response"])
        cur = highest_day()
        if day < cur:
            resp = err_body("stale_time")
            db().execute("BEGIN")
            idem_put(scope, key, path, cb, 409, resp)
            db().execute("COMMIT")
            return 409, resp
        c = db()
        if mode == "team" and not c.execute("SELECT 1 FROM teams WHERE team_id=?", (target,)).fetchone():
            resp = err_body("not_found")
            c.execute("BEGIN")
            idem_put(scope, key, path, cb, 404, resp)
            c.execute("COMMIT")
            return 404, resp
        if c.execute("SELECT 1 FROM ever_tokens WHERE token=?", (new_tok,)).fetchone():
            resp = err_body("token_taken")
            c.execute("BEGIN")
            idem_put(scope, key, path, cb, 409, resp)
            c.execute("COMMIT")
            return 409, resp
        if mode == "team":
            resp = {"token": {"team_id": target, "day": day}}
        else:
            resp = {"token": {"role": mode, "day": day}}
        c.execute("BEGIN")
        c.execute("INSERT INTO ever_tokens(token) VALUES(?)", (new_tok,))
        if mode == "team":
            c.execute("UPDATE teams SET token=? WHERE team_id=?", (new_tok, target))
        elif mode == "feed":
            c.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('feed_token',?)", (new_tok,))
        else:
            c.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('scanner_token',?)", (new_tok,))
        set_meta("highest_day", day if day > cur else cur)
        idem_put(scope, key, path, cb, 200, resp)
        c.execute("COMMIT")
        return 200, resp

    def h_releases(self, raw, path):
        caller, team, e = self.auth({"feed"})
        if e:
            return e
        body = self.parse_json(raw)
        if body is None or set(body.keys()) != {"package", "version", "day"}:
            return 422, err_body("validation_failed")
        if not is_pkg(body["package"]) or not is_valid_version(body["version"]) or not is_int(body["day"]) or body["day"] < 0:
            return 422, err_body("validation_failed")
        key = self.idem_key()
        if key is None:
            return 422, err_body("validation_failed")
        scope = caller_scope(caller, team)
        cb = canon(body)
        hit = idem_get(scope, key)
        if hit:
            if hit["path"] != path or hit["body"] != cb:
                return 409, err_body("idempotency_key_reuse")
            return hit["status"], json.loads(hit["response"])
        cur = highest_day()
        if body["day"] < cur:
            resp = err_body("stale_time")
            c = db()
            c.execute("BEGIN")
            idem_put(scope, key, path, cb, 409, resp)
            c.execute("COMMIT")
            return 409, resp
        c = db()
        if c.execute("SELECT 1 FROM releases WHERE package=? AND version=?", (body["package"], body["version"])).fetchone():
            resp = err_body("already_released")
            c.execute("BEGIN")
            idem_put(scope, key, path, cb, 409, resp)
            c.execute("COMMIT")
            return 409, resp
        resp = {"release": {"package": body["package"], "version": body["version"], "day": body["day"]}}
        c.execute("BEGIN")
        c.execute("INSERT INTO releases(package,version,day) VALUES(?,?,?)", (body["package"], body["version"], body["day"]))
        set_meta("highest_day", body["day"] if body["day"] > cur else cur)
        idem_put(scope, key, path, cb, 201, resp)
        c.execute("COMMIT")
        return 201, resp

    def h_advisories(self, raw, path):
        caller, team, e = self.auth({"feed"})
        if e:
            return e
        body = self.parse_json(raw)
        if body is None or set(body.keys()) != {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}:
            return 422, err_body("validation_failed")
        if not is_id(body["advisory_id"]) or not is_pkg(body["package"]) or not validate_ranges(body["ranges"]):
            return 422, err_body("validation_failed")
        if not is_int(body["severity"]) or not (0 <= body["severity"] <= 100):
            return 422, err_body("validation_failed")
        if not is_int(body["likelihood"]) or not (0 <= body["likelihood"] <= 1000):
            return 422, err_body("validation_failed")
        if not is_int(body["day"]) or body["day"] < 0:
            return 422, err_body("validation_failed")
        key = self.idem_key()
        if key is None:
            return 422, err_body("validation_failed")
        scope = caller_scope(caller, team)
        cb = canon(body)
        hit = idem_get(scope, key)
        if hit:
            if hit["path"] != path or hit["body"] != cb:
                return 409, err_body("idempotency_key_reuse")
            return hit["status"], json.loads(hit["response"])
        cur = highest_day()
        if body["day"] < cur:
            resp = err_body("stale_time")
            c = db()
            c.execute("BEGIN")
            idem_put(scope, key, path, cb, 409, resp)
            c.execute("COMMIT")
            return 409, resp
        c = db()
        if c.execute("SELECT 1 FROM advisories WHERE advisory_id=?", (body["advisory_id"],)).fetchone():
            resp = err_body("already_exists")
            c.execute("BEGIN")
            idem_put(scope, key, path, cb, 409, resp)
            c.execute("COMMIT")
            return 409, resp
        resp = {"advisory": {"advisory_id": body["advisory_id"], "package": body["package"], "ranges": body["ranges"],
              "severity": body["severity"], "likelihood": body["likelihood"],
              "published_day": body["day"], "exploited_day": None}}
        c.execute("BEGIN")
        c.execute("INSERT INTO advisories(advisory_id,package,ranges_json,severity,likelihood,published_day,exploited_day) VALUES(?,?,?,?,?,?,NULL)",
                  (body["advisory_id"], body["package"], json.dumps(body["ranges"]), body["severity"], body["likelihood"], body["day"]))
        fb = body["day"] + fix_delta(body["severity"])
        for r in c.execute("SELECT deployment_id, version FROM current_packages WHERE package=?", (body["package"],)).fetchall():
            if in_ranges(body["ranges"], r["version"]):
                c.execute("INSERT OR REPLACE INTO exposures(deployment_id,advisory_id,opened_day,fix_by,version) VALUES(?,?,?,?,?)",
                          (r["deployment_id"], body["advisory_id"], body["day"], fb, r["version"]))
        set_meta("highest_day", body["day"] if body["day"] > cur else cur)
        idem_put(scope, key, path, cb, 201, resp)
        c.execute("COMMIT")
        return 201, resp

    def h_exploited(self, raw, path, aid):
        caller, team, e = self.auth({"feed"})
        if e:
            return e
        if not db().execute("SELECT 1 FROM advisories WHERE advisory_id=?", (aid,)).fetchone():
            return 404, err_body("not_found")
        body = self.parse_json(raw)
        if body is None or set(body.keys()) != {"day"} or not is_int(body["day"]) or body["day"] < 0:
            return 422, err_body("validation_failed")
        key = self.idem_key()
        if key is None:
            return 422, err_body("validation_failed")
        scope = caller_scope(caller, team)
        cb = canon(body)
        hit = idem_get(scope, key)
        if hit:
            if hit["path"] != path or hit["body"] != cb:
                return 409, err_body("idempotency_key_reuse")
            return hit["status"], json.loads(hit["response"])
        cur = highest_day()
        if body["day"] < cur:
            resp = err_body("stale_time")
            c = db()
            c.execute("BEGIN")
            idem_put(scope, key, path, cb, 409, resp)
            c.execute("COMMIT")
            return 409, resp
        c = db()
        row = c.execute("SELECT exploited_day FROM advisories WHERE advisory_id=?", (aid,)).fetchone()
        if row["exploited_day"] is not None:
            resp = err_body("already_exploited")
            c.execute("BEGIN")
            idem_put(scope, key, path, cb, 409, resp)
            c.execute("COMMIT")
            return 409, resp
        c.execute("BEGIN")
        c.execute("UPDATE advisories SET exploited_day=? WHERE advisory_id=?", (body["day"], aid))
        set_meta("highest_day", body["day"] if body["day"] > cur else cur)
        resp = {"advisory": advisory_json(aid)}
        idem_put(scope, key, path, cb, 200, resp)
        c.execute("COMMIT")
        return 200, resp

    def h_get_advisory(self, aid):
        caller, team, e = self.auth({"ops"})
        if e:
            return e
        j = advisory_json(aid)
        if j is None:
            return 404, err_body("not_found")
        return 200, {"advisory": j}

    def h_scans(self, raw, path, did):
        caller, team, e = self.auth({"scanner"})
        if e:
            return e
        if not db().execute("SELECT 1 FROM deployments WHERE deployment_id=?", (did,)).fetchone():
            return 404, err_body("not_found")
        body = self.parse_json(raw)
        if body is None or set(body.keys()) != {"day", "packages"}:
            return 422, err_body("validation_failed")
        if not is_int(body["day"]) or body["day"] < 0 or not isinstance(body["packages"], list):
            return 422, err_body("validation_failed")
        pkgs = body["packages"]
        seen = set()
        for p in pkgs:
            if not isinstance(p, dict) or set(p.keys()) != {"package", "version"}:
                return 422, err_body("validation_failed")
            if not is_pkg(p["package"]) or not is_valid_version(p["version"]):
                return 422, err_body("validation_failed")
            if p["package"] in seen:
                return 422, err_body("validation_failed")
            seen.add(p["package"])
        key = self.idem_key()
        if key is None:
            return 422, err_body("validation_failed")
        scope = caller_scope(caller, team)
        cb = canon(body)
        hit = idem_get(scope, key)
        if hit:
            if hit["path"] != path or hit["body"] != cb:
                return 409, err_body("idempotency_key_reuse")
            return hit["status"], json.loads(hit["response"])
        cur = highest_day()
        if body["day"] < cur:
            resp = err_body("stale_time")
            c = db()
            c.execute("BEGIN")
            idem_put(scope, key, path, cb, 409, resp)
            c.execute("COMMIT")
            return 409, resp
        c = db()
        for p in pkgs:
            if not c.execute("SELECT 1 FROM releases WHERE package=? AND version=?", (p["package"], p["version"])).fetchone():
                resp = err_body("unknown_release")
                c.execute("BEGIN")
                idem_put(scope, key, path, cb, 409, resp)
                c.execute("COMMIT")
                return 409, resp
        day = body["day"]
        newmap = {p["package"]: p["version"] for p in pkgs}
        oldrows = c.execute("SELECT package, version FROM current_packages WHERE deployment_id=?", (did,)).fetchall()
        oldmap = {r["package"]: r["version"] for r in oldrows}
        rel_pkgs = set(oldmap) | set(newmap)
        advs = []
        if rel_pkgs:
            q = ",".join("?" * len(rel_pkgs))
            advs = c.execute(f"SELECT * FROM advisories WHERE package IN ({q})", tuple(rel_pkgs)).fetchall()
        openmap = {r["advisory_id"]: r for r in c.execute("SELECT * FROM exposures WHERE deployment_id=?", (did,)).fetchall()}
        c.execute("BEGIN")
        c.execute("DELETE FROM current_packages WHERE deployment_id=?", (did,))
        for pk, ver in newmap.items():
            c.execute("INSERT INTO current_packages(deployment_id,package,version) VALUES(?,?,?)", (did, pk, ver))
        c.execute("UPDATE deployments SET last_scan_day=? WHERE deployment_id=?", (day, did))
        c.execute("INSERT INTO scan_log(deployment_id,day,packages_json) VALUES(?,?,?)", (did, day, json.dumps(pkgs)))
        for a in advs:
            holding = a["package"] in newmap and in_ranges(json.loads(a["ranges_json"]), newmap[a["package"]])
            if holding and a["advisory_id"] not in openmap:
                fb = day + fix_delta(a["severity"])
                c.execute("INSERT INTO exposures(deployment_id,advisory_id,opened_day,fix_by,version) VALUES(?,?,?,?,?)",
                          (did, a["advisory_id"], day, fb, newmap[a["package"]]))
            elif not holding and a["advisory_id"] in openmap:
                c.execute("DELETE FROM exposures WHERE deployment_id=? AND advisory_id=?", (did, a["advisory_id"]))
            elif holding:
                c.execute("UPDATE exposures SET version=? WHERE deployment_id=? AND advisory_id=?", (newmap[a["package"]], did, a["advisory_id"]))
        resp = {"deployment": deployment_json(did)}
        set_meta("highest_day", day if day > cur else cur)
        idem_put(scope, key, path, cb, 200, resp)
        c.execute("COMMIT")
        return 200, resp

    def h_changes(self, raw, path, did):
        caller, team, e = self.auth({"ops"})
        if e:
            return e
        if not db().execute("SELECT 1 FROM deployments WHERE deployment_id=?", (did,)).fetchone():
            return 404, err_body("not_found")
        body = self.parse_json(raw)
        if body is None:
            return 422, err_body("validation_failed")
        ks = set(body.keys())
        if not ks.issubset({"day", "criticality", "windows"}) or "day" not in ks or len(ks) < 2:
            return 422, err_body("validation_failed")
        if not is_int(body["day"]) or body["day"] < 0:
            return 422, err_body("validation_failed")
        if "criticality" in body and (not is_int(body["criticality"]) or not (1 <= body["criticality"] <= 5)):
            return 422, err_body("validation_failed")
        if "windows" in body and not validate_windows(body["windows"]):
            return 422, err_body("validation_failed")
        key = self.idem_key()
        if key is None:
            return 422, err_body("validation_failed")
        scope = caller_scope(caller, team)
        cb = canon(body)
        hit = idem_get(scope, key)
        if hit:
            if hit["path"] != path or hit["body"] != cb:
                return 409, err_body("idempotency_key_reuse")
            return hit["status"], json.loads(hit["response"])
        cur = highest_day()
        if body["day"] < cur:
            resp = err_body("stale_time")
            c = db()
            c.execute("BEGIN")
            idem_put(scope, key, path, cb, 409, resp)
            c.execute("COMMIT")
            return 409, resp
        c = db()
        c.execute("BEGIN")
        if "criticality" in body:
            c.execute("UPDATE deployments SET criticality=? WHERE deployment_id=?", (body["criticality"], did))
        if "windows" in body:
            c.execute("UPDATE deployments SET windows_json=? WHERE deployment_id=?", (json.dumps(body["windows"]), did))
        c.execute("INSERT INTO change_log(deployment_id,day,criticality,windows_json) VALUES(?,?,?,?)",
                  (did, body["day"], body.get("criticality"), json.dumps(body["windows"]) if "windows" in body else None))
        resp = {"deployment": deployment_json(did)}
        set_meta("highest_day", body["day"] if body["day"] > cur else cur)
        idem_put(scope, key, path, cb, 200, resp)
        c.execute("COMMIT")
        return 200, resp

    def h_get_deployment(self, did):
        caller, team, e = self.auth({"team", "ops"})
        if e:
            return e
        d = db().execute("SELECT * FROM deployments WHERE deployment_id=?", (did,)).fetchone()
        if not d:
            return 404, err_body("not_found")
        if caller == "team" and d["team_id"] != team:
            return 404, err_body("not_found")
        return 200, {"deployment": deployment_json(did)}

    def h_exposures(self, query):
        caller, team, e = self.auth({"team", "ops"})
        if e:
            return e
        lim_s = query.get("limit", "100")
        if not re.fullmatch(r"[0-9]+", lim_s or ""):
            return 422, err_body("validation_failed")
        lim = int(lim_s)
        if lim < 1 or lim > 500:
            return 422, err_body("validation_failed")
        after = query.get("after")
        after_t = None
        if after is not None:
            parts = after.split("/")
            if len(parts) != 2 or not is_id(parts[0]) or not is_id(parts[1]):
                return 422, err_body("validation_failed")
            after_t = (parts[0], parts[1])
        dep_filter = query.get("deployment_id")
        c = db()
        if dep_filter is not None:
            if not is_id(dep_filter):
                return 422, err_body("validation_failed")
            d = c.execute("SELECT team_id FROM deployments WHERE deployment_id=?", (dep_filter,)).fetchone()
            if not d:
                return 404, err_body("not_found")
            if caller == "team" and d["team_id"] != team:
                return 404, err_body("not_found")
        cur = highest_day()
        rows = c.execute("SELECT e.deployment_id, e.advisory_id, e.opened_day, e.fix_by, e.version, a.package, a.exploited_day, d.team_id FROM exposures e JOIN advisories a ON a.advisory_id=e.advisory_id JOIN deployments d ON d.deployment_id=e.deployment_id ORDER BY e.deployment_id, e.advisory_id").fetchall()
        out = []
        for r in rows:
            if caller == "team" and r["team_id"] != team:
                continue
            if dep_filter is not None and r["deployment_id"] != dep_filter:
                continue
            if after_t is not None and not ((r["deployment_id"], r["advisory_id"]) > after_t):
                continue
            out.append({"deployment_id": r["deployment_id"], "advisory_id": r["advisory_id"], "package": r["package"],
                        "version": r["version"], "opened_day": r["opened_day"], "fix_by": r["fix_by"],
                        "exploited": r["exploited_day"] is not None, "overdue": cur > r["fix_by"]})
        page = out[:lim]
        return 200, {"exposures": page, "has_more": len(out) > lim}

    def h_plans(self, raw, path):
        caller, team, e = self.auth({"ops"})
        if e:
            return e
        body = self.parse_json(raw)
        if body is None or set(body.keys()) != {"day", "slots"}:
            return 422, err_body("validation_failed")
        if not is_int(body["day"]) or body["day"] < 0 or not is_int(body["slots"]) or not (0 <= body["slots"] <= 1000):
            return 422, err_body("validation_failed")
        key = self.idem_key()
        if key is None:
            return 422, err_body("validation_failed")
        scope = caller_scope(caller, team)
        cb = canon(body)
        hit = idem_get(scope, key)
        if hit:
            if hit["path"] != path or hit["body"] != cb:
                return 409, err_body("idempotency_key_reuse")
            return hit["status"], json.loads(hit["response"])
        cur = highest_day()
        if body["day"] < cur:
            resp = err_body("stale_time")
            c = db()
            c.execute("BEGIN")
            idem_put(scope, key, path, cb, 409, resp)
            c.execute("COMMIT")
            return 409, resp
        c = db()
        if c.execute("SELECT 1 FROM plans WHERE day=?", (body["day"],)).fetchone():
            resp = err_body("already_planned")
            c.execute("BEGIN")
            idem_put(scope, key, path, cb, 409, resp)
            c.execute("COMMIT")
            return 409, resp
        ups = compute_plan_slots(body["day"], body["slots"])
        resp = {"plan": {"day": body["day"], "slots": body["slots"], "upgrades": ups}}
        c.execute("BEGIN")
        c.execute("INSERT INTO plans(day,slots,upgrades_json) VALUES(?,?,?)", (body["day"], body["slots"], json.dumps(ups)))
        set_meta("highest_day", body["day"] if body["day"] > cur else cur)
        idem_put(scope, key, path, cb, 201, resp)
        c.execute("COMMIT")
        return 201, resp

    def h_summary(self):
        caller, team, e = self.auth({"ops"})
        if e:
            return e
        cur = highest_day()
        c = db()
        rows = c.execute("SELECT e.fix_by, a.severity, a.exploited_day, d.criticality FROM exposures e JOIN advisories a ON a.advisory_id=e.advisory_id JOIN deployments d ON d.deployment_id=e.deployment_id").fetchall()
        oc = len(rows)
        od = sum(1 for r in rows if cur > r["fix_by"])
        ex = sum(1 for r in rows if r["exploited_day"] is not None)
        risk = sum(weight(r["criticality"], r["severity"], r["exploited_day"], r["fix_by"], cur) for r in rows)
        return 200, {"day": cur, "open_exposures": oc, "overdue": od, "exploited_open": ex, "risk": risk}


class Server(ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True


def main():
    db()
    port = int(os.environ.get("PORT", "8080"))
    print(f"exposure stage-1 listening on 0.0.0.0:{port}", flush=True)
    Server(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
