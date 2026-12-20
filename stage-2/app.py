"""Exposure stage-2 service. Spec: challenges/exposure/spec/stage-1.md + stage-2.md."""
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
ECOS = ("plain", "wren", "heron", "crane")
_N = r"(?:0|[1-9][0-9]{0,8})"
_WREN = re.compile(rf"({_N})\.({_N})\.({_N})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
_HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
_CRANE = re.compile(rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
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
CREATE TABLE IF NOT EXISTS current_packages(deployment_id TEXT NOT NULL, ecosystem TEXT NOT NULL, package TEXT NOT NULL, version TEXT NOT NULL, PRIMARY KEY(deployment_id, ecosystem, package));
CREATE INDEX IF NOT EXISTS idx_pkg_by_package ON current_packages(ecosystem, package, deployment_id);
CREATE TABLE IF NOT EXISTS releases(ecosystem TEXT NOT NULL, package TEXT NOT NULL, version TEXT NOT NULL, day INTEGER NOT NULL, yanked INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_releases_pkg ON releases(ecosystem, package);
CREATE TABLE IF NOT EXISTS advisories(advisory_id TEXT PRIMARY KEY, ecosystem TEXT NOT NULL, package TEXT NOT NULL, ranges_json TEXT NOT NULL, severity INTEGER NOT NULL, likelihood INTEGER NOT NULL, published_day INTEGER NOT NULL, exploited_day INTEGER);
CREATE INDEX IF NOT EXISTS idx_adv_pkg ON advisories(ecosystem, package);
CREATE TABLE IF NOT EXISTS freezes(deployment_id TEXT NOT NULL, ffrom INTEGER NOT NULL, funtil INTEGER NOT NULL, day INTEGER NOT NULL);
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


def _order_plain(s):
    if VER_RE.fullmatch(s) is None:
        raise ValueError(s)
    return tuple(int(x) for x in s.split("."))


def _order_wren(s):
    f = _WREN.fullmatch(s)
    if not f:
        raise ValueError(s)
    core = tuple(int(n) for n in f.groups()[:3])
    if f[4] is None:
        return (core, 1, ())
    ids = []
    for ident in f[4].split("."):
        if ident.isdigit():
            if not re.fullmatch(_N, ident):
                raise ValueError(s)
            ids.append((1, int(ident)))
        else:
            ids.append((0, ident))
    return (core, 0, tuple(ids))


def _order_heron(s):
    f = _HERON.fullmatch(s)
    if not f:
        raise ValueError(s)
    epoch, release, pre, pre_n, other, other_n = f.groups()
    nums = [int(n) for n in release.split(".")]
    while nums and nums[-1] == 0:
        nums.pop()
    kind, n = (pre, pre_n) if pre else (other, other_n)
    return (int(epoch or 0), tuple(nums), _RANK[kind], int(n or 0))


def _cw(char):
    return {"~": -1, ".": 300, "+": 301}.get(char, ord(char))


def _cpart(text):
    runs = [((*map(_cw, letters), 0), int(digits or 0)) for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text) if letters or digits]
    return (*runs, ((0,), 0))


def _order_crane(s):
    f = _CRANE.fullmatch(s)
    if not f or re.search(r"[0-9]{10}", s):
        raise ValueError(s)
    epoch, upstream, revision = f.groups()
    return (int(epoch or 0), _cpart(upstream), _cpart(revision or "0"))


def order_key(eco, s):
    if eco == "plain":
        return _order_plain(s)
    if eco == "wren":
        return _order_wren(s)
    if eco == "heron":
        return _order_heron(s)
    return _order_crane(s)


def is_valid_version(eco, s):
    if not isinstance(s, str) or not s.isascii() or len(s) > 64:
        return False
    try:
        order_key(eco, s)
    except ValueError:
        return False
    return True


def vtuple(s):
    return _order_plain(s)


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


def in_ranges(eco, ranges, version):
    vt = order_key(eco, version)
    for r in ranges:
        intro = r["introduced"]
        fixed = r["fixed"]
        if intro is not None and vt < order_key(eco, intro):
            continue
        if fixed is not None and vt >= order_key(eco, fixed):
            continue
        return True
    return False


def parse_eco(d):
    eco = d.get("ecosystem", "plain")
    return eco if eco in ECOS else None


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
    pkgs = c.execute("SELECT ecosystem, package, version FROM current_packages WHERE deployment_id=? ORDER BY ecosystem, package", (deployment_id,)).fetchall()
    return {"deployment_id": d["deployment_id"], "team_id": d["team_id"], "criticality": d["criticality"],
            "windows": json.loads(d["windows_json"]),
            "packages": [{"ecosystem": r["ecosystem"], "package": r["package"], "version": r["version"]} for r in pkgs],
            "last_scan_day": d["last_scan_day"]}


def advisory_json(advisory_id):
    r = db().execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
    if not r:
        return None
    return {"advisory_id": r["advisory_id"], "ecosystem": r["ecosystem"], "package": r["package"], "ranges": json.loads(r["ranges_json"]),
            "severity": r["severity"], "likelihood": r["likelihood"],
            "published_day": r["published_day"], "exploited_day": r["exploited_day"]}


def validate_windows(w):
    if not isinstance(w, list) or len(w) == 0:
        return False
    if any(type(x) is not int or x < 0 or x > 6 for x in w):
        return False
    return len(set(w)) == len(w)


def validate_ranges(eco, ranges):
    if not isinstance(ranges, list) or len(ranges) < 1 or len(ranges) > 10:
        return False
    for r in ranges:
        if not isinstance(r, dict) or set(r.keys()) != {"introduced", "fixed"}:
            return False
        a, b = r["introduced"], r["fixed"]
        for v in (a, b):
            if v is not None and not is_valid_version(eco, v):
                return False
        if a is not None and b is not None and not (order_key(eco, a) < order_key(eco, b)):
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


def frozen_on(deployment_id, day):
    r = db().execute("SELECT 1 FROM freezes WHERE deployment_id=? AND ffrom<=? AND funtil>=? LIMIT 1", (deployment_id, day, day)).fetchone()
    return r is not None


def compute_plan_slots(day, slots):
    c = db()
    rows = c.execute("SELECT e.deployment_id, e.advisory_id, e.version, a.ecosystem, a.package, a.ranges_json, a.severity, a.exploited_day, e.fix_by, d.criticality, d.windows_json FROM exposures e JOIN advisories a ON a.advisory_id=e.advisory_id JOIN deployments d ON d.deployment_id=e.deployment_id").fetchall()
    ranked = []
    for r in rows:
        win = json.loads(r["windows_json"])
        if (day % 7) not in win:
            continue
        if frozen_on(r["deployment_id"], day):
            continue
        eco = r["ecosystem"]
        rels = c.execute("SELECT version FROM releases WHERE ecosystem=? AND package=? AND yanked=0", (eco, r["package"])).fetchall()
        closings = [x["version"] for x in rels if order_key(eco, x["version"]) > order_key(eco, r["version"]) and not in_ranges(eco, json.loads(r["ranges_json"]), x["version"])]
        closings.sort(key=lambda t: order_key(eco, t))
        if not closings:
            continue
        w = weight(r["criticality"], r["severity"], r["exploited_day"], r["fix_by"], day)
        ranked.append((w, r["deployment_id"], r["advisory_id"], eco, r["package"], closings))
    ranked.sort(key=lambda t: (-t[0], t[1], t[2]))
    upgrades, used, groups = [], 0, set()
    seen = set()
    for _w, dep, _adv, eco, pkg, closings in ranked:
        if (dep, eco, pkg) in seen:
            continue
        picked = None
        for cand in closings:
            g = (eco, pkg, order_key(eco, cand)) if eco != "plain" else None
            extra = 1 if eco == "plain" else (0 if g in groups else 1)
            if used + extra <= slots:
                picked = cand
                break
        if picked is None:
            continue
        seen.add((dep, eco, pkg))
        if eco == "plain":
            used += 1
        else:
            g = (eco, pkg, order_key(eco, picked))
            if g not in groups:
                groups.add(g)
                used += 1
        upgrades.append({"deployment_id": dep, "ecosystem": eco, "package": pkg, "version": picked})
    return upgrades


DASHBOARD_HTML = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Exposure Dashboard</title><style>body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:900px;margin:24px auto;padding:0 16px;color:#111}h1{font-size:22px}.card{border:1px solid #ddd;border-radius:10px;padding:16px;margin:14px 0}input[type=text]{width:100%;max-width:420px;padding:8px;border:1px solid #bbb;border-radius:6px}button{padding:8px 14px;border:1px solid #333;border-radius:6px;background:#111;color:#fff;cursor:pointer;margin-right:8px}button.secondary{background:#fff;color:#111}select{padding:8px;border-radius:6px;border:1px solid #bbb}.grid{display:flex;gap:16px;flex-wrap:wrap}.stat{border:1px solid #eee;border-radius:8px;padding:10px 14px;min-width:140px;background:#fafafa}.stat b{display:block;font-size:22px}.row{display:flex;gap:14px;flex-wrap:wrap;border-top:1px solid #eee;padding:10px 0;align-items:center}.pill{font-size:13px;padding:2px 8px;border-radius:999px;background:#eee}#dashboard-error{color:#b00020;border:1px solid #b00020;border-radius:8px;padding:10px 12px;margin:12px 0}</style></head><body><h1>Exposure dashboard</h1><div class="card"><p><label for="dashboard-token">Ops token</label></p><input type="text" id="dashboard-token" data-testid="dashboard-token" autocomplete="off"><p><button type="button" id="dashboard-open" data-testid="dashboard-open">Open</button><button type="button" id="dashboard-refresh" data-testid="dashboard-refresh" class="secondary">Refresh</button></p><div id="dashboard-error" data-testid="dashboard-error" style="display:none"></div></div><div id="fleet" style="display:none"><div class="card"><div class="grid"><div class="stat"><span>Day</span><b data-testid="summary-day"></b></div><div class="stat"><span>Open</span><b data-testid="summary-open-exposures"></b></div><div class="stat"><span>Overdue</span><b data-testid="summary-overdue"></b></div><div class="stat"><span>Exploited</span><b data-testid="summary-exploited-open"></b></div><div class="stat"><span>Risk</span><b data-testid="summary-risk"></b></div></div></div><div class="card"><p><label for="exposures-ecosystem">Ecosystem</label></p><select id="exposures-ecosystem" data-testid="exposures-ecosystem"><option value="">All</option><option value="plain">plain</option><option value="wren">wren</option><option value="heron">heron</option><option value="crane">crane</option></select><div id="exposures" data-testid="exposures"></div></div></div><script>const tok=document.getElementById('dashboard-token'),err=document.getElementById('dashboard-error'),fleet=document.getElementById('fleet'),sel=document.getElementById('exposures-ecosystem');let opened=false;async function hdrs(){return{Authorization:'Bearer '+tok.value.trim()}}async function loadFleet(fresh){const t=(tok.value||'').trim();if(!t||!fresh&& !opened){return}const sr=await fetch('/summary',{headers:await hdrs()});if(sr.status!==200){opened=false;fleet.style.display='none';err.style.display='block';err.textContent='Invalid ops token';return}const sum=await sr.json();err.style.display='none';fleet.style.display='block';opened=true;document.querySelector('[data-testid="summary-day"]').textContent=String(sum.day);document.querySelector('[data-testid="summary-open-exposures"]').textContent=String(sum.open_exposures);document.querySelector('[data-testid="summary-overdue"]').textContent=String(sum.overdue);document.querySelector('[data-testid="summary-exploited-open"]').textContent=String(sum.exploited_open);document.querySelector('[data-testid="summary-risk"]').textContent=String(sum.risk);await loadExposures()}async function loadExposures(){const eco=sel.value;const url='/exposures?limit=50'+(eco?'&ecosystem='+encodeURIComponent(eco):'');const r=await fetch(url,{headers:await hdrs()});if(r.status!==200){opened=false;fleet.style.display='none';err.style.display='block';err.textContent='Invalid ops token';return}const data=await r.json();const box=document.getElementById('exposures');box.innerHTML='';for(const e of (data.exposures||[])){const row=document.createElement('div');row.className='row';row.setAttribute('data-testid','exposure-'+e.deployment_id+'/'+e.advisory_id);const p=document.createElement('span');p.setAttribute('data-testid','exposure-'+e.deployment_id+'/'+e.advisory_id+'-package');p.textContent=e.ecosystem+' '+e.package;const v=document.createElement('span');v.setAttribute('data-testid','exposure-'+e.deployment_id+'/'+e.advisory_id+'-version');v.textContent=e.version;const d=document.createElement('span');d.setAttribute('data-testid','exposure-'+e.deployment_id+'/'+e.advisory_id+'-due');d.textContent=String(e.fix_by);const s=document.createElement('span');s.setAttribute('data-testid','exposure-'+e.deployment_id+'/'+e.advisory_id+'-state');s.className='pill';s.textContent=e.exploited?'exploited':(e.overdue?'overdue':'open');row.appendChild(p);row.appendChild(v);row.appendChild(d);row.appendChild(s);box.appendChild(row)}}document.getElementById('dashboard-open').addEventListener('click',()=>loadFleet(true));document.getElementById('dashboard-refresh').addEventListener('click',()=>loadFleet(true));sel.addEventListener('change',()=>{if(opened){loadExposures()}});</script></body></html>"""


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

    def send_html(self, status, html):
        body = html.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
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
                try:
                    db().execute("ROLLBACK")
                except Exception:
                    pass
                status, payload = 500, {"error": {"code": "internal", "message": "internal"}}
        if isinstance(payload, str):
            self.send_html(status, payload)
        else:
            self.send_json(status, payload)

    def dispatch(self, method, path, query, raw):
        if method == "GET" and path == "/health":
            return 200, {"status": "ok"}
        if method == "GET" and path == "/dashboard":
            return self.h_dashboard()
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
        if method == "POST" and path == "/yanks":
            return self.h_yanks(raw, path)
        if method == "POST" and path == "/freezes":
            return self.h_freezes(raw, path)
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
            c.execute("DELETE FROM freezes")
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
        doc = {"format": "exposure-stage2-v1", "highest_day": highest_day(),
               "feed_token": fed["v"] if fed else None, "scanner_token": sca["v"] if sca else None,
               "ops_token": op["v"] if op else None,
               "teams": [{"team_id": r["team_id"], "token": r["token"]} for r in c.execute("SELECT * FROM teams ORDER BY team_id").fetchall()],
               "deployments": [{"deployment_id": r["deployment_id"], "team_id": r["team_id"], "criticality": r["criticality"], "windows": json.loads(r["windows_json"]), "last_scan_day": r["last_scan_day"]} for r in c.execute("SELECT * FROM deployments ORDER BY deployment_id").fetchall()],
               "current_packages": [{"deployment_id": r["deployment_id"], "ecosystem": r["ecosystem"], "package": r["package"], "version": r["version"]} for r in c.execute("SELECT * FROM current_packages ORDER BY deployment_id, ecosystem, package").fetchall()],
               "releases": [{"ecosystem": r["ecosystem"], "package": r["package"], "version": r["version"], "day": r["day"], "yanked": bool(r["yanked"])} for r in c.execute("SELECT * FROM releases ORDER BY ecosystem, package, version").fetchall()],
               "advisories": [{"advisory_id": r["advisory_id"], "ecosystem": r["ecosystem"], "package": r["package"], "ranges": json.loads(r["ranges_json"]), "severity": r["severity"], "likelihood": r["likelihood"], "published_day": r["published_day"], "exploited_day": r["exploited_day"]} for r in c.execute("SELECT * FROM advisories ORDER BY advisory_id").fetchall()],
               "freezes": [{"deployment_id": r["deployment_id"], "from": r["ffrom"], "until": r["funtil"], "day": r["day"]} for r in c.execute("SELECT * FROM freezes ORDER BY deployment_id, ffrom").fetchall()],
               "exposures": [{"deployment_id": r["deployment_id"], "advisory_id": r["advisory_id"], "opened_day": r["opened_day"], "fix_by": r["fix_by"], "version": r["version"]} for r in c.execute("SELECT * FROM exposures ORDER BY deployment_id, advisory_id").fetchall()],
               "plans": [{"day": r["day"], "slots": r["slots"], "upgrades": json.loads(r["upgrades_json"])} for r in c.execute("SELECT * FROM plans ORDER BY day").fetchall()],
               "idem": [{"caller": r["caller"], "key": r["key"], "path": r["path"], "body": r["body"], "status": r["status"], "response": r["response"]} for r in c.execute("SELECT * FROM idem ORDER BY caller, key").fetchall()],
               "ever_tokens": [r["token"] for r in c.execute("SELECT * FROM ever_tokens ORDER BY token").fetchall()],
               "change_log": [{"deployment_id": r["deployment_id"], "day": r["day"], "criticality": r["criticality"], "windows": json.loads(r["windows_json"]) if r["windows_json"] else None} for r in c.execute("SELECT * FROM change_log ORDER BY day").fetchall()],
               "scan_log": [{"deployment_id": r["deployment_id"], "day": r["day"], "packages": json.loads(r["packages_json"])} for r in c.execute("SELECT * FROM scan_log ORDER BY day").fetchall()]}
        return 200, doc

    def h_import(self, raw):
        body = self.parse_json(raw)
        if body is None or body.get("format") not in ("exposure-stage1-v1", "exposure-stage2-v1"):
            return 422, err_body("validation_failed")
        try:
            if body.get("format") == "exposure-stage1-v1":
                body = self._s1_to_s2(body)
                body["format"] = "exposure-stage2-v1"
            hd = body["highest_day"]
            if not is_int(hd) or hd < 0:
                return 422, err_body("validation_failed")
            for k in ("feed_token", "scanner_token", "ops_token", "teams", "deployments", "current_packages", "releases", "advisories", "exposures", "plans", "idem", "ever_tokens"):
                if k not in body:
                    return 422, err_body("validation_failed")
            if set(body.keys()) != {"format", "highest_day", "feed_token", "scanner_token", "ops_token", "teams", "deployments", "current_packages", "releases", "advisories", "freezes", "exposures", "plans", "idem", "ever_tokens", "change_log", "scan_log"}:
                return 422, err_body("validation_failed")
            for k in ("feed_token", "scanner_token", "ops_token"):
                if body[k] is not None and not is_token(body[k]):
                    return 422, err_body("validation_failed")
            adv_eco = {a["advisory_id"]: a.get("ecosystem", "plain") for a in body["advisories"]}
            c = db()
            c.execute("BEGIN")
            c.execute("DELETE FROM freezes")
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
                if set(p.keys()) != {"deployment_id", "ecosystem", "package", "version"} or not is_id(p["deployment_id"]) or p["ecosystem"] not in ECOS or not is_pkg(p["package"]) or not is_valid_version(p["ecosystem"], p["version"]):
                    raise ValueError("pkg")
                c.execute("INSERT INTO current_packages(deployment_id,ecosystem,package,version) VALUES(?,?,?,?)", (p["deployment_id"], p["ecosystem"], p["package"], p["version"]))
            for r in body["releases"]:
                if set(r.keys()) != {"ecosystem", "package", "version", "day", "yanked"} or r["ecosystem"] not in ECOS or not is_pkg(r["package"]) or not is_valid_version(r["ecosystem"], r["version"]) or not is_int(r["day"]) or not isinstance(r["yanked"], bool):
                    raise ValueError("rel")
                c.execute("INSERT INTO releases(ecosystem,package,version,day,yanked) VALUES(?,?,?,?,?)", (r["ecosystem"], r["package"], r["version"], r["day"], 1 if r["yanked"] else 0))
            for a in body["advisories"]:
                if set(a.keys()) != {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"}:
                    raise ValueError("adv")
                if not is_id(a["advisory_id"]) or a["ecosystem"] not in ECOS or not is_pkg(a["package"]) or not validate_ranges(a["ecosystem"], a["ranges"]):
                    raise ValueError("adv")
                if not is_int(a["severity"]) or not (0 <= a["severity"] <= 100) or not is_int(a["likelihood"]) or not (0 <= a["likelihood"] <= 1000):
                    raise ValueError("adv")
                if not is_int(a["published_day"]) or (a["exploited_day"] is not None and not is_int(a["exploited_day"])):
                    raise ValueError("adv")
                c.execute("INSERT INTO advisories(advisory_id,ecosystem,package,ranges_json,severity,likelihood,published_day,exploited_day) VALUES(?,?,?,?,?,?,?,?)",
                          (a["advisory_id"], a["ecosystem"], a["package"], json.dumps(a["ranges"]), a["severity"], a["likelihood"], a["published_day"], a["exploited_day"]))
            for fz in body["freezes"]:
                if set(fz.keys()) != {"deployment_id", "from", "until", "day"} or not is_id(fz["deployment_id"]) or not is_int(fz["from"]) or not is_int(fz["until"]) or not is_int(fz["day"]):
                    raise ValueError("freeze")
                c.execute("INSERT INTO freezes(deployment_id,ffrom,funtil,day) VALUES(?,?,?,?)", (fz["deployment_id"], fz["from"], fz["until"], fz["day"]))
            for e in body["exposures"]:
                eco = adv_eco.get(e["advisory_id"], "plain")
                if set(e.keys()) != {"deployment_id", "advisory_id", "opened_day", "fix_by", "version"} or not is_id(e["deployment_id"]) or not is_id(e["advisory_id"]) or not is_valid_version(eco, e["version"]):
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

    def _s1_to_s2(self, b):
        out = dict(b)
        out["current_packages"] = [{"deployment_id": p["deployment_id"], "ecosystem": "plain", "package": p["package"], "version": p["version"]} for p in b.get("current_packages", [])]
        out["releases"] = [{"ecosystem": "plain", "package": r["package"], "version": r["version"], "day": r["day"], "yanked": False} for r in b.get("releases", [])]
        out["advisories"] = [{"advisory_id": a["advisory_id"], "ecosystem": "plain", "package": a["package"], "ranges": a["ranges"], "severity": a["severity"], "likelihood": a["likelihood"], "published_day": a["published_day"], "exploited_day": a["exploited_day"]} for a in b.get("advisories", [])]
        out["freezes"] = []
        plans = []
        for p in b.get("plans", []):
            ups = [{"deployment_id": u["deployment_id"], "ecosystem": "plain", "package": u["package"], "version": u["version"]} for u in p.get("upgrades", [])]
            plans.append({"day": p["day"], "slots": p["slots"], "upgrades": ups})
        out["plans"] = plans
        logs = []
        for s in b.get("scan_log", []):
            logs.append({"deployment_id": s["deployment_id"], "day": s["day"], "packages": [{"ecosystem": "plain", "package": x["package"], "version": x["version"]} for x in s.get("packages", [])]})
        out["scan_log"] = logs
        return out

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
        if body is None or set(body.keys()) not in ({"package", "version", "day"}, {"ecosystem", "package", "version", "day"}):
            return 422, err_body("validation_failed")
        eco = parse_eco(body)
        if eco is None or not is_pkg(body["package"]) or not is_valid_version(eco, body["version"]) or not is_int(body["day"]) or body["day"] < 0:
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
        ok = order_key(eco, body["version"])
        for r in c.execute("SELECT version FROM releases WHERE ecosystem=? AND package=?", (eco, body["package"])).fetchall():
            if order_key(eco, r["version"]) == ok:
                resp = err_body("already_released")
                c.execute("BEGIN")
                idem_put(scope, key, path, cb, 409, resp)
                c.execute("COMMIT")
                return 409, resp
        resp = {"release": {"ecosystem": eco, "package": body["package"], "version": body["version"], "day": body["day"]}}
        c.execute("BEGIN")
        c.execute("INSERT INTO releases(ecosystem,package,version,day,yanked) VALUES(?,?,?, ?,0)", (eco, body["package"], body["version"], body["day"]))
        set_meta("highest_day", body["day"] if body["day"] > cur else cur)
        idem_put(scope, key, path, cb, 201, resp)
        c.execute("COMMIT")
        return 201, resp

    def h_advisories(self, raw, path):
        caller, team, e = self.auth({"feed"})
        if e:
            return e
        body = self.parse_json(raw)
        if body is None or set(body.keys()) not in ({"advisory_id", "package", "ranges", "severity", "likelihood", "day"}, {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "day"}):
            return 422, err_body("validation_failed")
        eco = parse_eco(body)
        if not is_id(body["advisory_id"]) or eco is None or not is_pkg(body["package"]) or not validate_ranges(eco, body["ranges"]):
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
        resp = {"advisory": {"advisory_id": body["advisory_id"], "ecosystem": eco, "package": body["package"], "ranges": body["ranges"],
              "severity": body["severity"], "likelihood": body["likelihood"],
              "published_day": body["day"], "exploited_day": None}}
        c.execute("BEGIN")
        c.execute("INSERT INTO advisories(advisory_id,ecosystem,package,ranges_json,severity,likelihood,published_day,exploited_day) VALUES(?,?,?,?,?,?,?,NULL)",
                  (body["advisory_id"], eco, body["package"], json.dumps(body["ranges"]), body["severity"], body["likelihood"], body["day"]))
        fb = body["day"] + fix_delta(body["severity"])
        for r in c.execute("SELECT deployment_id, version FROM current_packages WHERE ecosystem=? AND package=?", (eco, body["package"])).fetchall():
            if in_ranges(eco, body["ranges"], r["version"]):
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
        norm = []
        for p in pkgs:
            if not isinstance(p, dict) or set(p.keys()) not in ({"package", "version"}, {"ecosystem", "package", "version"}):
                return 422, err_body("validation_failed")
            eco = parse_eco(p)
            if eco is None or not is_pkg(p["package"]) or not is_valid_version(eco, p["version"]):
                return 422, err_body("validation_failed")
            if (eco, p["package"]) in seen:
                return 422, err_body("validation_failed")
            seen.add((eco, p["package"]))
            norm.append({"ecosystem": eco, "package": p["package"], "version": p["version"]})
        pkgs = norm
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
            hit = False
            for r in c.execute("SELECT version FROM releases WHERE ecosystem=? AND package=?", (p["ecosystem"], p["package"])).fetchall():
                if order_key(p["ecosystem"], r["version"]) == order_key(p["ecosystem"], p["version"]):
                    hit = True
                    break
            if not hit:
                resp = err_body("unknown_release")
                c.execute("BEGIN")
                idem_put(scope, key, path, cb, 409, resp)
                c.execute("COMMIT")
                return 409, resp
        day = body["day"]
        newmap = {(p["ecosystem"], p["package"]): p["version"] for p in pkgs}
        oldrows = c.execute("SELECT ecosystem, package, version FROM current_packages WHERE deployment_id=?", (did,)).fetchall()
        oldmap = {(r["ecosystem"], r["package"]): r["version"] for r in oldrows}
        rel_pkgs = set(oldmap) | set(newmap)
        advs = []
        for eco, pk in rel_pkgs:
            advs.extend(c.execute("SELECT * FROM advisories WHERE ecosystem=? AND package=?", (eco, pk)).fetchall())
        openmap = {r["advisory_id"]: r for r in c.execute("SELECT * FROM exposures WHERE deployment_id=?", (did,)).fetchall()}
        c.execute("BEGIN")
        c.execute("DELETE FROM current_packages WHERE deployment_id=?", (did,))
        for (eco, pk), ver in newmap.items():
            c.execute("INSERT INTO current_packages(deployment_id,ecosystem,package,version) VALUES(?,?,?,?)", (did, eco, pk, ver))
        c.execute("UPDATE deployments SET last_scan_day=? WHERE deployment_id=?", (day, did))
        c.execute("INSERT INTO scan_log(deployment_id,day,packages_json) VALUES(?,?,?)", (did, day, json.dumps(pkgs)))
        for a in advs:
            holding = (a["ecosystem"], a["package"]) in newmap and in_ranges(a["ecosystem"], json.loads(a["ranges_json"]), newmap[(a["ecosystem"], a["package"])])
            if holding and a["advisory_id"] not in openmap:
                fb = day + fix_delta(a["severity"])
                c.execute("INSERT INTO exposures(deployment_id,advisory_id,opened_day,fix_by,version) VALUES(?,?,?,?,?)",
                          (did, a["advisory_id"], day, fb, newmap[(a["ecosystem"], a["package"])]))
            elif not holding and a["advisory_id"] in openmap:
                c.execute("DELETE FROM exposures WHERE deployment_id=? AND advisory_id=?", (did, a["advisory_id"]))
            elif holding:
                c.execute("UPDATE exposures SET version=? WHERE deployment_id=? AND advisory_id=?", (newmap[(a["ecosystem"], a["package"])], did, a["advisory_id"]))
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
        eco_filter = query.get("ecosystem")
        if eco_filter is not None and eco_filter not in ECOS:
            return 422, err_body("validation_failed")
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
        rows = c.execute("SELECT e.deployment_id, e.advisory_id, e.opened_day, e.fix_by, e.version, a.ecosystem, a.package, a.exploited_day, d.team_id FROM exposures e JOIN advisories a ON a.advisory_id=e.advisory_id JOIN deployments d ON d.deployment_id=e.deployment_id ORDER BY e.deployment_id, e.advisory_id").fetchall()
        out = []
        for r in rows:
            if caller == "team" and r["team_id"] != team:
                continue
            if dep_filter is not None and r["deployment_id"] != dep_filter:
                continue
            if eco_filter is not None and r["ecosystem"] != eco_filter:
                continue
            if after_t is not None and not ((r["deployment_id"], r["advisory_id"]) > after_t):
                continue
            out.append({"deployment_id": r["deployment_id"], "advisory_id": r["advisory_id"], "ecosystem": r["ecosystem"], "package": r["package"],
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

    def h_yanks(self, raw, path):
        caller, team, e = self.auth({"feed"})
        if e:
            return e
        body = self.parse_json(raw)
        if body is None or set(body.keys()) not in ({"package", "version", "day"}, {"ecosystem", "package", "version", "day"}):
            return 422, err_body("validation_failed")
        eco = parse_eco(body)
        if eco is None or not is_pkg(body["package"]) or not is_valid_version(eco, body["version"]) or not is_int(body["day"]) or body["day"] < 0:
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
        ok = order_key(eco, body["version"])
        target = None
        for r in c.execute("SELECT version, yanked FROM releases WHERE ecosystem=? AND package=?", (eco, body["package"])).fetchall():
            if order_key(eco, r["version"]) == ok:
                target = r
                break
        if target is None:
            resp = err_body("unknown_release")
            c.execute("BEGIN")
            idem_put(scope, key, path, cb, 409, resp)
            c.execute("COMMIT")
            return 409, resp
        if target["yanked"]:
            resp = err_body("already_yanked")
            c.execute("BEGIN")
            idem_put(scope, key, path, cb, 409, resp)
            c.execute("COMMIT")
            return 409, resp
        resp = {"yank": {"ecosystem": eco, "package": body["package"], "version": target["version"], "day": body["day"]}}
        c.execute("BEGIN")
        c.execute("UPDATE releases SET yanked=1 WHERE ecosystem=? AND package=? AND version=?", (eco, body["package"], target["version"]))
        set_meta("highest_day", body["day"] if body["day"] > cur else cur)
        idem_put(scope, key, path, cb, 200, resp)
        c.execute("COMMIT")
        return 200, resp

    def h_freezes(self, raw, path):
        caller, team, e = self.auth({"team", "ops"})
        if e:
            return e
        body = self.parse_json(raw)
        if body is None or set(body.keys()) != {"deployment_id", "from", "until", "day"}:
            return 422, err_body("validation_failed")
        if not is_id(body["deployment_id"]) or not is_int(body["from"]) or not is_int(body["until"]) or not is_int(body["day"]):
            return 422, err_body("validation_failed")
        if body["from"] < 0 or body["until"] < 0 or body["day"] < 0 or body["from"] < body["day"] or body["until"] < body["from"]:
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
        d = c.execute("SELECT team_id FROM deployments WHERE deployment_id=?", (body["deployment_id"],)).fetchone()
        if not d:
            resp = err_body("not_found")
            c.execute("BEGIN")
            idem_put(scope, key, path, cb, 404, resp)
            c.execute("COMMIT")
            return 404, resp
        if caller == "team" and d["team_id"] != team:
            resp = err_body("not_found")
            c.execute("BEGIN")
            idem_put(scope, key, path, cb, 404, resp)
            c.execute("COMMIT")
            return 404, resp
        resp = {"freeze": {"deployment_id": body["deployment_id"], "from": body["from"], "until": body["until"], "day": body["day"]}}
        c.execute("BEGIN")
        c.execute("INSERT INTO freezes(deployment_id,ffrom,funtil,day) VALUES(?,?,?,?)", (body["deployment_id"], body["from"], body["until"], body["day"]))
        set_meta("highest_day", body["day"] if body["day"] > cur else cur)
        idem_put(scope, key, path, cb, 201, resp)
        c.execute("COMMIT")
        return 201, resp

    def h_dashboard(self):
        return 200, DASHBOARD_HTML


class Server(ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True


def main():
    db()
    port = int(os.environ.get("PORT", "8080"))
    print(f"exposure stage-2 listening on 0.0.0.0:{port}", flush=True)
    Server(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
