"""PY Host 24/7 — ONE server for everything (Railway-ready).
  /        home page with the two links        /app    user panel
  /admin   admin panel                          /api/*  backend
"""
import os, io, re, sys, stat, time, json, base64, shutil, zipfile, hmac, secrets, signal, threading, subprocess
from functools import wraps
from pathlib import Path
from flask import Flask, request, jsonify, send_file, abort
from itsdangerous import URLSafeTimedSerializer, BadSignature
from werkzeug.security import generate_password_hash, check_password_hash
try: import psutil
except ImportError: psutil = None

BASE = Path(__file__).parent; WEB = BASE / "web" if (BASE / "web").is_dir() else BASE
_envf = next((f for f in (BASE / ".env", BASE / "server.env") if f.exists()), None)      # optional local settings file
if _envf:
    for _l in _envf.read_text().splitlines():
        _l = _l.strip()
        if _l and not _l.startswith("#") and "=" in _l:
            _k, _v = _l.split("=", 1); os.environ.setdefault(_k.strip(), _v.split(" #")[0].strip().strip("\"'"))
E = os.environ.get
VOLUME = E("DATA_DIR") or E("RAILWAY_VOLUME_MOUNT_PATH") or ""
ON_RAILWAY = bool(E("RAILWAY_ENVIRONMENT") or E("RAILWAY_PROJECT_ID"))
DATA = Path(VOLUME or BASE / "data"); BOTS, BAK = DATA / "bots", DATA / "backups"
for d in (BOTS, BAK): d.mkdir(parents=True, exist_ok=True)
RUN_AS = os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0     # root -> every bot runs as its own unprivileged user
if RUN_AS:
    for d, m in ((DATA, 0o755), (BOTS, 0o755), (BAK, 0o700)): os.chmod(d, m)
SECRET = E("SECRET_KEY") or secrets.token_hex(32)
BOT_RAM_MB, MAX_BOTS, BOT_NPROC = int(E("BOT_RAM_MB", "512")), int(E("MAX_BOTS", "5")), int(E("BOT_NPROC", "512"))
ORIGINS = [o.strip().rstrip("/") for o in E("CORS_ORIGINS", "*").split(",") if o.strip()]

# ------------------------------------------------------------------ firebase (never crash: show a clear message instead)
FB_OK, FB_ISSUE, fa, rdb = False, "", None, None
try:
    import firebase_admin
    from firebase_admin import credentials, auth as fa, db as rdb
    raw = (E("FIREBASE_KEY_JSON") or "").strip()
    if not raw and E("FIREBASE_KEY_B64"): raw = base64.b64decode(E("FIREBASE_KEY_B64")).decode()
    kf = E("FIREBASE_KEY_FILE", str(BASE / "serviceAccountKey.json"))
    if raw: cred = credentials.Certificate(json.loads(raw))
    elif Path(kf).exists(): cred = credentials.Certificate(kf)
    else: raise RuntimeError("Variable FIREBASE_KEY_JSON is missing. In Railway → Variables, add it and paste the whole text of your Firebase serviceAccountKey.json.")
    firebase_admin.initialize_app(cred, {"databaseURL": E("FIREBASE_DB_URL", "https://py-host-default-rtdb.firebaseio.com")})
    FB_OK = True
except Exception as e:
    FB_ISSUE = (str(e) or e.__class__.__name__)[:300]; print("FIREBASE NOT READY:", FB_ISSUE, flush=True)

app = Flask(__name__); app.config["MAX_CONTENT_LENGTH"] = 60 * 1024 * 1024
signer = URLSafeTimedSerializer(SECRET, salt="admin")
ref = lambda p: rdb.reference(p)
now = time.time
bearer = lambda: request.headers.get("Authorization", "")[7:] if request.headers.get("Authorization", "").startswith("Bearer ") else ""
HIDE = ("libs", "out.log")
_cc = [0, None]
def cfg():
    if now() - _cc[0] < 5 and _cc[1]: return _cc[1]
    s = ref("settings").get() or {}
    _cc[:] = [now(), {"free_mb": s.get("free_mb", 512), "free_days": s.get("free_days", 30), "signup": s.get("signup", True), "maint": s.get("maint", False)}]
    return _cc[1]

@app.errorhandler(404)
def _404(e): return jsonify(error="not found"), 404
@app.errorhandler(413)
def _413(e): return jsonify(error="Upload too large (max 60 MB)"), 413
@app.errorhandler(400)
def _400(e): return jsonify(error="bad request"), 400
@app.errorhandler(405)
def _405(e): return jsonify(error="method not allowed"), 405

@app.before_request
def need_firebase():
    if not FB_OK and request.path.startswith("/api/") and request.path != "/api/ping" and request.method != "OPTIONS":
        return jsonify(error="Server is not set up yet: " + FB_ISSUE), 503

@app.after_request
def headers(r):
    o = request.headers.get("Origin", "").rstrip("/")
    if o and ("*" in ORIGINS or o in ORIGINS):
        r.headers.update({"Access-Control-Allow-Origin": o, "Vary": "Origin", "Access-Control-Allow-Headers": "Authorization, Content-Type",
                          "Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS", "Access-Control-Max-Age": "600"})
    if r.mimetype == "text/html":
        r.headers.update({"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin", "Cache-Control": "no-cache"})
    return r

# ------------------------------------------------------------------ bot isolation (each bot = its own Linux user when running as root)
bdir = lambda bid: BOTS / bid
buid = lambda bid: 100000 + int(bid)
def _chown(p, u):
    try: os.chown(p, u, u, follow_symlinks=False)
    except OSError: pass
def chown_tree(path, u):
    _chown(path, u)
    if os.path.isdir(path) and not os.path.islink(path):
        for r, ds, fs in os.walk(path):
            for n in ds + fs: _chown(os.path.join(r, n), u)
def prep(bid):
    if RUN_AS: chown_tree(bdir(bid), buid(bid)); os.chmod(bdir(bid), 0o700)
def prep_path(bid, p):
    if not RUN_AS: return
    u, d, q = buid(bid), bdir(bid).resolve(), Path(p)
    chown_tree(q, u); q = q.parent
    while q != d and d in q.parents: _chown(q, u); q = q.parent
def _nproc():
    import resource; resource.setrlimit(resource.RLIMIT_NPROC, (BOT_NPROC, BOT_NPROC))
def run_as(bid): return {"user": buid(bid), "group": buid(bid), "extra_groups": [], "preexec_fn": _nproc} if RUN_AS else {}
def benv(bid):
    d = bdir(bid); env = {"PATH": E("PATH", ""), "PYTHONPATH": str(d / "libs"), "PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8", "HOME": str(d), "TMPDIR": str(d)}
    env.update({k: v for k, v in os.environ.items() if k in ("PIP_RETRIES", "PIP_TIMEOUT")}); return env

# ------------------------------------------------------------------ bot runner
want, procs, last, started, loops = set(), {}, {}, {}, {}
def log(bid, msg):
    with open(bdir(bid) / "out.log", "a") as f: f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
def alive(bid): p = procs.get(bid); return bool(p and p.poll() is None)
def status(bid):
    if alive(bid): return "running"
    if bid in want: return "restarting"
    return "error" if last.get(bid) not in (None, 0) else "stopped"

def loop(bid):
    d = bdir(bid)
    while bid in want:
        lg = d / "out.log"
        if lg.exists() and lg.stat().st_size > 3_000_000: lg.write_text("")
        if not (d / "bot.py").exists():
            log(bid, "bot.py not found — create it in Files."); last[bid] = 1; want.discard(bid); break
        prep(bid); log(bid, "Starting bot.py...")
        try:
            with open(lg, "ab") as f:
                p = subprocess.Popen([sys.executable, "bot.py"], cwd=d, env=benv(bid), stdout=f, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                     start_new_session=(os.name == "posix"), **run_as(bid))
                procs[bid] = p; started[bid] = now(); code = p.wait()
        except Exception as e:
            log(bid, f"Could not start: {e}"); code = 1
        last[bid] = code; started.pop(bid, None)
        if bid not in want: log(bid, "Bot stopped."); break
        log(bid, f"Bot stopped (exit code {code}). Restarting in 10 seconds.")
        for _ in range(10):
            if bid not in want: break
            time.sleep(1)

def start_bot(bid):
    t = loops.get(bid)
    if t and t.is_alive() and bid in want: return
    want.add(bid); last[bid] = None; ref(f"bots/{bid}/run").set(True)
    loops[bid] = threading.Thread(target=loop, args=(bid,), daemon=True); loops[bid].start()

def stop_bot(bid, persist=True):
    want.discard(bid)
    if persist:
        try: ref(f"bots/{bid}/run").set(False)
        except Exception: pass
    p = procs.get(bid)
    if p and p.poll() is None:
        try: os.killpg(p.pid, signal.SIGTERM) if os.name == "posix" else p.terminate()
        except Exception: p.terminate()
        def hard():
            if p.poll() is None:
                try: os.killpg(p.pid, signal.SIGKILL) if os.name == "posix" else p.kill()
                except Exception: p.kill()
        threading.Timer(5, hard).start()

def restart_bot(bid):
    stop_bot(bid)
    for _ in range(80):
        t = loops.get(bid)
        if not t or not t.is_alive(): break
        time.sleep(.1)
    start_bot(bid)

def dir_mb(bid):
    t = 0
    for r, ds, fs in os.walk(bdir(bid)):
        for n in fs:
            try: st = os.lstat(os.path.join(r, n)); t += st.st_size if stat.S_ISREG(st.st_mode) else 0
            except OSError: pass
    return t / 1048576
def user_bots(uid): return {k: v for k, v in (ref("bots").get() or {}).items() if v.get("owner") == uid}
def user_used(uid): return sum(dir_mb(b) for b in user_bots(uid))
def listed(bid):
    d, out = bdir(bid), {}
    for r, ds, fs in os.walk(d):
        rel = Path(r).relative_to(d)
        if rel == Path("."): ds[:] = [x for x in ds if x != "libs"]
        for n in fs:
            if rel == Path(".") and n == "out.log": continue
            try: st = os.lstat(os.path.join(r, n))
            except OSError: continue
            if stat.S_ISREG(st.st_mode): out[(rel / n).as_posix()] = st.st_size
    return out
def safe(bid, name):
    d = bdir(bid).resolve(); p = (d / name).resolve()
    if p != d and d not in p.parents: abort(400)
    return p
def planname(mb): return "Free" if mb <= cfg()["free_mb"] else "Premium"
def ago(t):
    s = int(now() - t)
    for n, u in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if s >= n: return f"{s // n} {u}{'s' if s // n > 1 else ''} ago"
    return "Just now"

def watch():                                    # RAM / log size / disk limits for running bots
    tick = 0
    while True:
        time.sleep(15); tick += 1
        for bid in list(procs):
            if not alive(bid): continue
            try:
                lg = bdir(bid) / "out.log"
                if lg.exists() and lg.stat().st_size > 5_000_000:
                    with open(lg, "r+") as f: f.truncate(0)
                if psutil:
                    pr = psutil.Process(procs[bid].pid); mb = sum(x.memory_info().rss for x in [pr] + pr.children(recursive=True)) / 1048576
                    if mb > BOT_RAM_MB * 1.2: log(bid, f"Stopped: used {int(mb)} MB RAM (limit {BOT_RAM_MB} MB)."); last[bid] = 137; stop_bot(bid); continue
                if tick % 4 == 0:
                    b = ref(f"bots/{bid}").get() or {}; u = ref(f"users/{b.get('owner')}").get() or {}
                    if u and user_used(b["owner"]) > u.get("plan_mb", 512) * 1.5: log(bid, "Stopped: storage limit exceeded."); last[bid] = 1; stop_bot(bid)
            except Exception: pass

def sweep():                                    # stop bots of banned / expired users
    while True:
        time.sleep(60)
        try:
            users, bots = ref("users").get() or {}, ref("bots").get() or {}
            for bid, b in bots.items():
                u = users.get(b.get("owner"))
                if bid in want and (not u or u.get("banned") or u.get("expires", 0) < now()):
                    stop_bot(bid); log(bid, "Stopped: plan expired or account disabled.")
        except Exception as e: print("sweep error", e, flush=True)

# ------------------------------------------------------------------ users
def new_profile(uid, email, first, last, prov):
    c = cfg(); p = {"first": first, "last": last, "email": email, "plan_mb": c["free_mb"], "expires": now() + c["free_days"] * 86400,
                    "banned": False, "created": now(), "provider": prov}
    ref(f"users/{uid}").set(p); return p

def user_req(f):
    @wraps(f)
    def w(*a, **k):
        try: uid = fa.verify_id_token(bearer())["uid"]
        except Exception: return jsonify(error="login required"), 401
        p = ref(f"users/{uid}").get()
        if not p or p.get("banned"): return jsonify(error="login required"), 401
        if cfg()["maint"]: return jsonify(error="Maintenance mode — try again soon."), 503
        request.uid, request.profile = uid, p
        return f(*a, **k)
    return w

def own(bid):
    b = ref(f"bots/{bid}").get()
    if not b or b.get("owner") != request.uid: abort(404)
    return b

# ------------------------------------------------------------------ pages
def page(name): return send_file(WEB / name, mimetype="text/html")
@app.get("/")
def home(): return page("home.html")
@app.get("/app", strict_slashes=False)
@app.get("/user", strict_slashes=False)
def user_page(): return page("user.html")
@app.get("/admin", strict_slashes=False)
def admin_page():
    r = page("admin.html"); r.headers["Cache-Control"] = "no-store"; return r
@app.get("/api/ping")
def ping():
    w = []
    if ON_RAILWAY and not VOLUME: w.append("No Volume is attached, so bot files are erased on every deploy. Add a Volume in Railway (mount path /data).")
    return jsonify(ok=True, configured=FB_OK, issue=FB_ISSUE, warnings=w)

# ------------------------------------------------------------------ user API
@app.post("/api/session")
def make_session():
    j = request.json or {}
    try: t = fa.verify_id_token(j.get("idToken", "") or bearer(), check_revoked=True)
    except Exception: return jsonify(error="Login expired. Try again."), 401
    uid = t["uid"]; p = ref(f"users/{uid}").get()
    if not p:
        if not cfg()["signup"]: return jsonify(error="New signups are closed right now."), 403
        prov = t.get("firebase", {}).get("sign_in_provider", "password")
        if prov == "password" and j.get("first"): first, last = j["first"].strip()[:40], j.get("last", "").strip()[:40]
        else:
            n = (t.get("name") or t.get("email", "User").split("@")[0]).split(" ", 1); first, last = n[0][:40], (n[1] if len(n) > 1 else "")[:40]
        p = new_profile(uid, t.get("email", ""), first, last, prov)
    if p.get("banned"): return jsonify(error="This account is banned"), 403
    return jsonify(ok=True)

@app.post("/api/logout")
def logout(): return jsonify(ok=True)

@app.get("/api/state")
@user_req
def state():
    uid, p = request.uid, request.profile
    bots = [{"id": k, "name": v["name"], "tag": v.get("tag", "Python"), "st": status(k)} for k, v in sorted(user_bots(uid).items(), key=lambda x: x[1].get("created", 0))]
    ups = [now() - started[b["id"]] for b in bots if b["id"] in started and alive(b["id"])]
    notes, reads, out = ref("notes").get() or {}, ref(f"reads/{uid}").get() or {}, []
    prem = p["plan_mb"] > cfg()["free_mb"]
    for k, n in sorted(notes.items(), key=lambda x: -x[1].get("time", 0))[:30]:
        if n["aud"] == "all" or (n["aud"] == "prem") == prem:
            out.append({"id": k, "title": n["title"], "body": n["body"], "t": n["type"], "time": ago(n["time"]), "read": bool(reads.get(k))})
    return jsonify(user=dict(p, plan=planname(p["plan_mb"])), bots=bots, up=int(max(ups)) if ups else 0, notes=out,
                   usage={"used_mb": round(user_used(uid), 2), "quota_mb": p["plan_mb"]})

@app.post("/api/notes/read")
@user_req
def notes_read():
    j = request.json or {}; ids = list((ref("notes").get() or {}).keys()) if j.get("all") else [j.get("id")]
    ref(f"reads/{request.uid}").update({i: True for i in ids if i}); return jsonify(ok=True)

@app.post("/api/profile")
@user_req
def profile():
    j = request.json or {}; first, last, email = j.get("first", "").strip()[:40], j.get("last", "").strip()[:40], j.get("email", "").strip().lower()
    if not first or "@" not in email: return jsonify(error="Enter your name and a valid email"), 400
    if email != request.profile["email"]:
        if request.profile.get("provider") == "google.com": return jsonify(error="Email is managed by Google"), 400
        try: fa.update_user(request.uid, email=email)
        except Exception: return jsonify(error="That email is already in use"), 400
    ref(f"users/{request.uid}").update({"first": first, "last": last, "email": email}); return jsonify(ok=True)

@app.post("/api/bots")
@user_req
def create_bot():
    j = request.json or {}; name = j.get("name", "").strip()[:40]
    if not name: return jsonify(error="Enter a bot name"), 400
    if len(user_bots(request.uid)) >= MAX_BOTS: return jsonify(error=f"Bot limit reached ({MAX_BOTS})"), 400
    bid = str(secrets.randbelow(900000) + 100000)
    (bdir(bid) / "libs").mkdir(parents=True)
    (bdir(bid) / "bot.py").write_text(f'print("Hello from {name.replace(chr(34), "")}")\nimport time\nwhile True:\n    time.sleep(60)\n')
    (bdir(bid) / "requirements.txt").write_text(""); prep(bid)
    ref(f"bots/{bid}").set({"owner": request.uid, "name": name, "tag": j.get("tag", "Python")[:20], "created": now(), "run": False})
    return jsonify(id=bid)

@app.post("/api/bots/<bid>/<act>")
@user_req
def bot_action(bid, act):
    own(bid)
    if act in ("start", "restart"):
        if request.profile["expires"] < now(): return jsonify(error="Your plan has expired. Contact support to renew."), 402
        restart_bot(bid) if act == "restart" else start_bot(bid)
    elif act == "stop": stop_bot(bid)
    elif act == "delete":
        stop_bot(bid, False); ref(f"bots/{bid}").delete(); shutil.rmtree(bdir(bid), ignore_errors=True); shutil.rmtree(BAK / bid, ignore_errors=True)
    elif act == "clearlogs": (bdir(bid) / "out.log").write_text("")
    else: abort(404)
    return jsonify(ok=True)

@app.get("/api/bots/<bid>/logs")
@user_req
def logs(bid):
    own(bid); p = bdir(bid) / "out.log"
    lines = p.read_text(errors="replace").splitlines()[-300:] if p.exists() else []
    return jsonify(lines=lines, st=status(bid))

@app.post("/api/bots/<bid>/install")
@user_req
def install(bid):
    own(bid); pkg = (request.json or {}).get("package", "").strip(); d = bdir(bid)
    cmd = [sys.executable, "-m", "pip", "install", "--no-cache-dir", "--disable-pip-version-check", "--no-input", "--target", str(d / "libs")]
    if pkg:
        if any(c in pkg for c in ";|&`$<>\n"): return jsonify(error="Invalid package name"), 400
        if any(t.startswith("-") for t in pkg.split()): return jsonify(error="Only package names are allowed (e.g. aiogram==3.0.0)"), 400
        cmd += pkg.split()
    elif (d / "requirements.txt").exists() and (d / "requirements.txt").read_text().strip(): cmd += ["-r", "requirements.txt"]
    else: return jsonify(error="requirements.txt is empty"), 400
    uid, quota = request.uid, request.profile["plan_mb"]
    def work():
        prep(bid); log(bid, "pip install " + (pkg or "-r requirements.txt"))
        try: r = subprocess.run(cmd, cwd=d, env=benv(bid), capture_output=True, text=True, timeout=900, **run_as(bid)); out, ok = (r.stdout + r.stderr)[-1500:], r.returncode == 0
        except Exception as e: out, ok = str(e), False
        if ok and user_used(uid) > quota: shutil.rmtree(d / "libs", ignore_errors=True); (d / "libs").mkdir(); out, ok = "Storage limit exceeded — packages removed.", False
        prep(bid); log(bid, out + ("\nInstall OK ✔" if ok else "\nInstall FAILED"))
    threading.Thread(target=work, daemon=True).start(); return jsonify(ok=True)

@app.get("/api/bots/<bid>/files")
@user_req
def files(bid): own(bid); return jsonify(files=listed(bid))

@app.route("/api/bots/<bid>/file", methods=["GET", "PUT", "DELETE"])
@user_req
def file(bid):
    own(bid); p = safe(bid, request.args.get("name", ""))
    if request.method == "GET":
        if not p.exists() or not p.is_file(): return jsonify(content="")
        if p.stat().st_size > 1_000_000: return jsonify(error="File too large to edit here"), 400
        return jsonify(content=p.read_text(errors="replace"))
    if request.method == "DELETE":
        shutil.rmtree(p) if p.is_dir() else p.unlink(missing_ok=True); return jsonify(ok=True)
    c = (request.json or {}).get("content", "")
    if user_used(request.uid) + len(c.encode()) / 1048576 > request.profile["plan_mb"]: return jsonify(error="Storage limit reached"), 413
    p.parent.mkdir(parents=True, exist_ok=True); p.write_text(c); prep_path(bid, p); return jsonify(ok=True)

@app.post("/api/bots/<bid>/rename")
@user_req
def rename(bid):
    own(bid); j = request.json or {}; a, b = safe(bid, j.get("from", "")), safe(bid, j.get("to", ""))
    if not a.exists() or b.exists(): return jsonify(error="Cannot rename"), 400
    b.parent.mkdir(parents=True, exist_ok=True); a.rename(b); prep_path(bid, b); return jsonify(ok=True)

@app.post("/api/bots/<bid>/upload")
@user_req
def upload(bid):
    own(bid); pre = request.args.get("dir", ""); room = (request.profile["plan_mb"] - user_used(request.uid)) * 1048576; n = 0
    for f in request.files.getlist("files"):
        name, data = os.path.basename(f.filename or ""), f.read()
        if name.lower().endswith(".zip"):
            try: z = zipfile.ZipFile(io.BytesIO(data))
            except zipfile.BadZipFile: return jsonify(error="Bad ZIP file"), 400
            tot = sum(m.file_size for m in z.infolist())
            if tot > room or tot > 300 * 1048576: return jsonify(error="Storage limit reached"), 413
            for m in z.infolist():
                if m.is_dir(): continue
                t = safe(bid, f"{pre}/{m.filename}".lstrip("/")); t.parent.mkdir(parents=True, exist_ok=True); t.write_bytes(z.read(m)); prep_path(bid, t); n += 1
            room -= tot
        elif name:
            if len(data) > room: return jsonify(error="Storage limit reached"), 413
            t = safe(bid, f"{pre}/{name}".lstrip("/")); t.parent.mkdir(parents=True, exist_ok=True); t.write_bytes(data); prep_path(bid, t); room -= len(data); n += 1
    return jsonify(ok=True, count=n)

@app.route("/api/bots/<bid>/backups", methods=["GET", "POST"])
@user_req
def backups(bid):
    own(bid); d = BAK / bid; d.mkdir(parents=True, exist_ok=True)
    if request.method == "POST":
        with zipfile.ZipFile(d / f"{time.strftime('%Y%m%d-%H%M%S')}.zip", "w", zipfile.ZIP_DEFLATED) as z:
            for r in listed(bid): z.write(bdir(bid) / r, r)
        for old in sorted(d.glob("*.zip"))[:-3]: old.unlink()
    return jsonify(list=[p.name for p in sorted(d.glob("*.zip"), reverse=True)])

@app.post("/api/bots/<bid>/restore")
@user_req
def restore(bid):
    own(bid); z = BAK / bid / os.path.basename((request.json or {}).get("name", ""))
    if not z.exists(): abort(404)
    for r in listed(bid): (bdir(bid) / r).unlink()
    with zipfile.ZipFile(z) as zf:
        for m in zf.infolist():
            if not m.is_dir(): t = safe(bid, m.filename); t.parent.mkdir(parents=True, exist_ok=True); t.write_bytes(zf.read(m))
    prep(bid); return jsonify(ok=True)

@app.get("/api/resources")
@user_req
def resources():
    ram = cpu = run = 0
    for b in user_bots(request.uid):
        if alive(b):
            run += 1
            if psutil:
                try:
                    pr = psutil.Process(procs[b].pid); ps = [pr] + pr.children(recursive=True)
                    ram += sum(x.memory_info().rss for x in ps) / 1048576; cpu += sum(x.cpu_percent(None) for x in ps)
                except Exception: pass
    return jsonify(used_mb=round(user_used(request.uid), 2), quota_mb=request.profile["plan_mb"], ram_mb=round(ram), ram_limit=BOT_RAM_MB * max(run, 1), cpu=round(cpu), running=run,
                   expires=request.profile["expires"])

# ------------------------------------------------------------------ admin
ALPHA = "".join(c for c in "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789")
def admin_account():                            # (username, password-hash, managed-by-variables?)
    if E("ADMIN_PASS"): return E("ADMIN_USER", "admin"), None, True
    a = ref("admin").get() or {}; return a.get("user"), a.get("hash"), False

def ensure_admin():
    if E("ADMIN_PASS"): return
    a = ref("admin").get()
    if not a or not a.get("hash"):
        pw = "".join(secrets.choice(ALPHA) for _ in range(16)); ref("admin").set({"user": "admin", "hash": generate_password_hash(pw)})
        print("\n" + "=" * 62 + f"\n  ADMIN LOGIN (shown only once)\n  Username: admin\n  Password: {pw}\n  Change it later: Admin panel -> Settings\n" + "=" * 62 + "\n", flush=True)

def client_ip():
    x = request.headers.get("X-Real-Ip") or ""
    if not x:
        f = request.headers.get("X-Forwarded-For", ""); x = f.split(",")[-1].strip() if f else ""
    return x or request.remote_addr or "?"

def admin_req(f):
    @wraps(f)
    def w(*a, **k):
        try: signer.loads(bearer(), max_age=12 * 3600)
        except BadSignature: return jsonify(error="admin login required"), 401
        return f(*a, **k)
    return w

fails = {}
@app.post("/api/admin/login")
def admin_login():
    ip = client_ip(); c, t = fails.get(ip, (0, now()))
    if now() - t > 300: c = 0
    if c >= 5: return jsonify(error="Too many attempts. Wait 5 minutes."), 429
    j = request.json or {}; user, h, env = admin_account(); u, p = str(j.get("username", "")), str(j.get("password", ""))
    ok = bool(user) and hmac.compare_digest(u.encode(), user.encode()) and (hmac.compare_digest(p.encode(), E("ADMIN_PASS").encode()) if env else bool(h) and check_password_hash(h, p))
    if not ok:
        if len(fails) > 1000: fails.clear()
        fails[ip] = (c + 1, now()); return jsonify(error="Wrong username or password"), 400
    fails.pop(ip, None); return jsonify(ok=True, token=signer.dumps({"a": 1}))

@app.post("/api/admin/logout")
def admin_logout(): return jsonify(ok=True)

@app.post("/api/admin/account")
@admin_req
def admin_account_change():
    user, h, env = admin_account()
    if env: return jsonify(error="The admin login is set by ADMIN_USER / ADMIN_PASS in Railway Variables. Change it there."), 400
    j = request.json or {}
    if not h or not check_password_hash(h, str(j.get("current", ""))): return jsonify(error="Current password is wrong"), 400
    nu, npw = str(j.get("username", "")).strip() or user, str(j.get("password", ""))
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", nu): return jsonify(error="Username: 3-30 letters, numbers or _ . -"), 400
    if npw and len(npw) < 8: return jsonify(error="New password must be at least 8 characters"), 400
    upd = {"user": nu}
    if npw: upd["hash"] = generate_password_hash(npw)
    ref("admin").update(upd); return jsonify(ok=True)

AUD = {"all": "All users", "prem": "Premium only", "free": "Free only"}
@app.get("/api/admin/data")
@admin_req
def admin_data():
    users, bots, notes = ref("users").get() or {}, ref("bots").get() or {}, ref("notes").get() or {}
    bl = []
    for bid, b in bots.items():
        u = users.get(b.get("owner"), {}); fl = listed(bid) if bdir(bid).exists() else {}
        bl.append({"id": bid, "uid": b.get("owner"), "name": b["name"], "st": status(bid), "files": len([k for k in fl if not k.endswith(".keep")]),
                   "mb": round(dir_mb(bid)) if bdir(bid).exists() else 0, "owner_email": u.get("email", "?")})
    ul = [dict(u, id=uid, used_mb=sum(b["mb"] for b in bl if b["uid"] == uid), bots=sum(1 for b in bl if b["uid"] == uid),
               files=sum(b["files"] for b in bl if b["uid"] == uid)) for uid, u in users.items()]
    nl = [{"id": k, "t": n["type"], "title": n["title"], "body": n["body"], "aud": AUD[n["aud"]], "time": time.strftime("%d %b %H:%M", time.localtime(n["time"])), "n": n.get("n", 0)}
          for k, n in sorted(notes.items(), key=lambda x: -x[1]["time"])]
    user, h, env = admin_account()
    return jsonify(users=ul, bots=bl, notes=nl, settings=cfg(), admin={"user": user, "env": env})

def disable(uid, flag):
    ref(f"users/{uid}").update({"banned": flag})
    try: fa.update_user(uid, disabled=flag); fa.revoke_refresh_tokens(uid)
    except Exception as e: print("firebase:", e, flush=True)
    if flag:
        for b in user_bots(uid): stop_bot(b)

@app.post("/api/admin/users/<uid>/<act>")
@admin_req
def admin_user(uid, act):
    j = request.json or {}
    if not ref(f"users/{uid}").get(): abort(404)
    if act == "grant":
        try: mb, days = int(j.get("mb", 0)), int(j.get("days", 0))
        except (TypeError, ValueError): return jsonify(error="Enter valid MB and days"), 400
        if mb < 1 or days < 1: return jsonify(error="Enter valid MB and days"), 400
        ref(f"users/{uid}").update({"plan_mb": mb, "expires": now() + days * 86400})
    elif act == "ban": disable(uid, bool(j.get("ban")))
    elif act == "password":
        if len(j.get("password", "")) < 6: return jsonify(error="Min 6 characters"), 400
        fa.update_user(uid, password=j["password"]); fa.revoke_refresh_tokens(uid)
    else: abort(404)
    return jsonify(ok=True)

@app.delete("/api/admin/users/<uid>")
@admin_req
def admin_del_user(uid):
    for b in user_bots(uid): stop_bot(b, False); ref(f"bots/{b}").delete(); shutil.rmtree(bdir(b), ignore_errors=True)
    ref(f"users/{uid}").delete(); ref(f"reads/{uid}").delete()
    try: fa.delete_user(uid)
    except Exception: pass
    return jsonify(ok=True)

@app.post("/api/admin/ban-email")
@admin_req
def admin_ban_email():
    try: u = fa.get_user_by_email((request.json or {}).get("email", "").strip().lower())
    except Exception: return jsonify(error="No user with that email"), 404
    disable(u.uid, True); return jsonify(ok=True)

@app.post("/api/admin/bots/<bid>/<act>")
@admin_req
def admin_bot(bid, act):
    if not ref(f"bots/{bid}").get(): abort(404)
    if act == "start": start_bot(bid)
    elif act == "stop": stop_bot(bid)
    else: abort(404)
    return jsonify(ok=True)

@app.delete("/api/admin/bots/<bid>")
@admin_req
def admin_del_bot(bid): stop_bot(bid, False); ref(f"bots/{bid}").delete(); shutil.rmtree(bdir(bid), ignore_errors=True); return jsonify(ok=True)

@app.post("/api/admin/notes")
@admin_req
def admin_note():
    j = request.json or {}; aud, typ = j.get("aud", "all"), j.get("type", "update")
    if aud not in AUD or typ not in ("update", "msg", "warn") or not j.get("title", "").strip() or not j.get("body", "").strip(): return jsonify(error="Fill title and message"), 400
    c = cfg()["free_mb"]; us = (ref("users").get() or {}).values()
    n = sum(1 for u in us if aud == "all" or (aud == "prem") == (u["plan_mb"] > c))
    ref("notes").push({"title": j["title"].strip()[:100], "body": j["body"].strip()[:1000], "type": typ, "aud": aud, "time": now(), "n": n})
    return jsonify(ok=True, n=n)

@app.delete("/api/admin/notes/<nid>")
@admin_req
def admin_del_note(nid): ref(f"notes/{nid}").delete(); return jsonify(ok=True)

@app.post("/api/admin/settings")
@admin_req
def admin_settings():
    j = request.json or {}; s = {}
    for k in ("free_mb", "free_days"):
        if k in j: s[k] = max(1, int(j[k]))
    for k in ("signup", "maint"):
        if k in j: s[k] = bool(j[k])
    ref("settings").update(s); _cc[0] = 0; return jsonify(ok=True)

# ------------------------------------------------------------------ boot
def boot():
    if not FB_OK: return
    try:
        ensure_admin()
        for bid, b in (ref("bots").get() or {}).items():
            if b.get("run") and bdir(bid).exists(): start_bot(bid)
    except Exception as e: print("startup error:", e, flush=True)
    threading.Thread(target=sweep, daemon=True).start(); threading.Thread(target=watch, daemon=True).start()
boot()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(E("PORT", 8000)), threaded=True)
