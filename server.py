#!/usr/bin/env python3
"""Кабинет репетитора: веб-сервис без внешних зависимостей (нужен только Python 3.8+)."""
import json, os, re, sqlite3, hashlib, hmac, secrets, time, uuid
import urllib.request, urllib.parse, urllib.error
from datetime import datetime, timedelta
from http.cookies import SimpleCookie
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse, parse_qs, quote

ROOT = Path(__file__).resolve().parent
DB_PATH = os.environ.get("DB_PATH", str(ROOT / "data" / "tutor.db"))
HOST = os.environ.get("HOST", "127.0.0.1")   # для доступа из интернета: HOST=0.0.0.0
PORT = int(os.environ.get("PORT", "8000"))
SECURE = os.environ.get("COOKIE_SECURE") == "1"  # включить, если сайт работает по https
ALLOW_REGISTER = os.environ.get("ALLOW_REGISTER") == "1"
COLLS = {"subjects", "students", "lessons", "settings"}
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
SESSION_DAYS = 30
MAX_MB = int(os.environ.get("MAX_UPLOAD_MB", "50"))
FILES_DIR = Path(DB_PATH).parent / "files"
BASE_URL = os.environ.get("BASE_URL", f"http://localhost:{PORT}").rstrip("/")
G_AUTH = os.environ.get("G_AUTH_URL", "https://accounts.google.com/o/oauth2/v2/auth")
G_TOKEN = os.environ.get("G_TOKEN_URL", "https://oauth2.googleapis.com/token")
G_INFO = os.environ.get("G_INFO_URL", "https://openidconnect.googleapis.com/v1/userinfo")
G_API = os.environ.get("G_API_URL", "https://www.googleapis.com/calendar/v3")
G_SCOPE = "openid email https://www.googleapis.com/auth/calendar.events"
oauth_states = {}

def google_cfg():
    cid, sec = os.environ.get("GOOGLE_CLIENT_ID", ""), os.environ.get("GOOGLE_CLIENT_SECRET", "")
    if cid and sec: return cid, sec
    try:
        d = json.loads((Path(DB_PATH).parent / "google.json").read_text(encoding="utf-8"))
        return str(d.get("client_id", "")).strip(), str(d.get("client_secret", "")).strip()
    except Exception:
        return "", ""
fails = {}  # ip -> [timestamps]

Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)

def db():
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    return c

with db() as c:
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, login TEXT UNIQUE, salt BLOB, hash BLOB);
    CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER, expires REAL);
    CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY, user_id INTEGER, student_id TEXT, lesson_id TEXT, name TEXT, mime TEXT, size INTEGER, created REAL);
    CREATE TABLE IF NOT EXISTS google(user_id INTEGER PRIMARY KEY, email TEXT, refresh TEXT, access TEXT, expires REAL);
    CREATE TABLE IF NOT EXISTS docs(user_id INTEGER, coll TEXT, id TEXT, data TEXT, PRIMARY KEY(user_id, coll, id));
    """)

def hash_pw(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000)

def http(method, url, data=None, headers=None, form=False):
    body, h = None, dict(headers or {})
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode(); h["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            body = json.dumps(data).encode(); h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, {"error": raw.decode("utf-8", "ignore")[:300]}
    except Exception as e:
        return 0, {"error": str(e)}

def g_token(uid):
    """Действующий access-токен Google или None (если нужно подключить заново)."""
    with db() as c: r = c.execute("SELECT * FROM google WHERE user_id=?", (uid,)).fetchone()
    if not r: return None
    if r["access"] and r["expires"] and r["expires"] > time.time() + 60: return r["access"]
    cid, sec = google_cfg()
    st, j = http("POST", G_TOKEN, {"client_id": cid, "client_secret": sec, "refresh_token": r["refresh"], "grant_type": "refresh_token"}, form=True)
    if st != 200 or "access_token" not in j: return None
    with db() as c: c.execute("UPDATE google SET access=?, expires=? WHERE user_id=?", (j["access_token"], time.time() + int(j.get("expires_in", 3600)), uid))
    return j["access_token"]

def ev_body(p):
    dur = int(p.get("dur") or 60) or 60
    tz = str(p.get("tz") or "UTC")
    start = datetime.strptime(f"{p['date']} {p['time']}", "%Y-%m-%d %H:%M")
    end = start + timedelta(minutes=dur)
    b = {"summary": str(p.get("summary") or "Занятие")[:200], "description": str(p.get("description") or "")[:2000],
         "start": {"dateTime": start.strftime("%Y-%m-%dT%H:%M:00"), "timeZone": tz},
         "end": {"dateTime": end.strftime("%Y-%m-%dT%H:%M:00"), "timeZone": tz}}
    em = str(p.get("email") or "").strip()
    if em: b["attendees"] = [{"email": em}]
    return b

def meet_link(j):
    if j.get("hangoutLink"): return j["hangoutLink"]
    for e in (j.get("conferenceData") or {}).get("entryPoints", []):
        if e.get("entryPointType") == "video" and e.get("uri"): return e["uri"]
    return ""

def g_err(j):
    e = j.get("error")
    return (e.get("message") if isinstance(e, dict) else e) or "Ошибка Google"

class H(BaseHTTPRequestHandler):
    server_version = "Tutor"
    def log_message(self, *a): pass

    def out(self, code, obj, extra=None):
        data = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or []): self.send_header(k, v)
        self.end_headers(); self.wfile.write(data)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 200_000: raise ValueError("Слишком большой запрос")
        return json.loads(self.rfile.read(n) or b"{}")

    def token(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return c["sid"].value if "sid" in c else None

    def user(self):
        t = self.token()
        if not t: return None
        with db() as c:
            r = c.execute("SELECT user_id FROM sessions WHERE token=? AND expires>?", (t, time.time())).fetchone()
        return r["user_id"] if r else None

    def start_session(self, uid):
        t = secrets.token_urlsafe(32)
        with db() as c:
            c.execute("DELETE FROM sessions WHERE expires<?", (time.time(),))
            c.execute("INSERT INTO sessions VALUES(?,?,?)", (t, uid, time.time() + SESSION_DAYS * 86400))
        ck = f"sid={t}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_DAYS*86400}" + ("; Secure" if SECURE else "")
        return [("Set-Cookie", ck)]

    def all_data(self, uid):
        res = {k: [] for k in COLLS}
        with db() as c:
            for r in c.execute("SELECT coll,id,data FROM docs WHERE user_id=?", (uid,)):
                if r["coll"] in res: res[r["coll"]].append({"id": r["id"], **json.loads(r["data"])})
        return res

    def do_GET(self):
        p = self.path.split("?")[0]
        if p in ("/", "/index.html"):
            data = (ROOT / "public" / "index.html").read_bytes()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data); return
        if not p.startswith("/api/"): return self.out(404, {"error": "Не найдено"})
        if p == "/api/me":
            uid = self.user()
            if uid:
                with db() as c: login = c.execute("SELECT login FROM users WHERE id=?", (uid,)).fetchone()["login"]
                return self.out(200, {"login": login})
            with db() as c: n = c.execute("SELECT COUNT(*) n FROM users").fetchone()["n"]
            return self.out(401, {"error": "Нужен вход", "noUsers": n == 0, "canRegister": n == 0 or ALLOW_REGISTER})
        uid = self.user()
        if p == "/api/google/callback": return self.g_callback(uid, parse_qs(urlparse(self.path).query))
        if not uid: return self.out(401, {"error": "Нужен вход"})
        if p == "/api/google/status": return self.g_status(uid)
        if p == "/api/google/connect": return self.g_connect(uid)
        if p == "/api/data": return self.out(200, self.all_data(uid))
        if p == "/api/files":
            with db() as c:
                rows = c.execute("SELECT * FROM files WHERE user_id=?", (uid,)).fetchall()
            return self.out(200, {"files": [{"id": r["id"], "name": r["name"], "mime": r["mime"], "size": r["size"],
                                             "studentId": r["student_id"], "lessonId": r["lesson_id"], "created": r["created"]} for r in rows]})
        m = re.match(r"^/api/file/([A-Za-z0-9]{1,40})$", p)
        if m: return self.send_file(uid, m.group(1))
        if p == "/api/export":
            return self.out(200, self.all_data(uid), [("Content-Disposition", 'attachment; filename="tutor-backup.json"')])
        self.out(404, {"error": "Не найдено"})

    def do_POST(self):
        p = self.path.split("?")[0]
        if p == "/api/upload": return self.upload()
        try: b = self.body()
        except Exception as e: return self.out(400, {"error": str(e)})
        if p == "/api/logout":
            t = self.token()
            if t:
                with db() as c: c.execute("DELETE FROM sessions WHERE token=?", (t,))
            return self.out(200, {"ok": True}, [("Set-Cookie", "sid=; Path=/; Max-Age=0")])
        if p.startswith("/api/google/"):
            uid = self.user()
            if not uid: return self.out(401, {"error": "Нужен вход"})
            if p == "/api/google/event": return self.g_event(uid, b)
            if p == "/api/google/config": return self.g_config(b)
            if p == "/api/google/disconnect":
                with db() as c: c.execute("DELETE FROM google WHERE user_id=?", (uid,))
                return self.out(200, {"ok": True})
            return self.out(404, {"error": "Не найдено"})
        if p not in ("/api/login", "/api/register"): return self.out(404, {"error": "Не найдено"})
        ip = self.client_address[0]
        recent = [t for t in fails.get(ip, []) if t > time.time() - 600]
        if len(recent) >= 10: return self.out(429, {"error": "Слишком много попыток, подождите 10 минут"})
        login, pw = str(b.get("login", "")).strip().lower(), str(b.get("password", ""))
        if p == "/api/register":
            with db() as c: n = c.execute("SELECT COUNT(*) n FROM users").fetchone()["n"]
            if n > 0 and not ALLOW_REGISTER: return self.out(403, {"error": "Регистрация закрыта"})
            if not (3 <= len(login) <= 40) or len(pw) < 6:
                return self.out(400, {"error": "Логин от 3 символов, пароль от 6"})
            salt = secrets.token_bytes(16)
            try:
                with db() as c:
                    cur = c.execute("INSERT INTO users(login,salt,hash) VALUES(?,?,?)", (login, salt, hash_pw(pw, salt)))
                    uid = cur.lastrowid
            except sqlite3.IntegrityError:
                return self.out(400, {"error": "Такой логин уже есть"})
            return self.out(200, {"ok": True}, self.start_session(uid))
        with db() as c: r = c.execute("SELECT * FROM users WHERE login=?", (login,)).fetchone()
        if not r or not hmac.compare_digest(r["hash"], hash_pw(pw, r["salt"])):
            fails[ip] = recent + [time.time()]
            return self.out(401, {"error": "Неверный логин или пароль"})
        self.out(200, {"ok": True}, self.start_session(r["id"]))

    def redirect(self, url):
        self.send_response(302); self.send_header("Location", url); self.send_header("Content-Length", "0"); self.end_headers()

    def g_status(self, uid):
        cid, sec = google_cfg()
        with db() as c: r = c.execute("SELECT email FROM google WHERE user_id=?", (uid,)).fetchone()
        self.out(200, {"configured": bool(cid and sec), "connected": bool(r), "email": r["email"] if r else "", "redirect": BASE_URL + "/api/google/callback"})

    def g_config(self, b):
        cid, sec = str(b.get("client_id", "")).strip(), str(b.get("client_secret", "")).strip()
        if not cid or not sec: return self.out(400, {"error": "Заполните оба поля"})
        f = Path(DB_PATH).parent / "google.json"
        f.write_text(json.dumps({"client_id": cid, "client_secret": sec}), encoding="utf-8")
        try: os.chmod(f, 0o600)
        except OSError: pass
        self.out(200, {"ok": True})

    def g_connect(self, uid):
        cid, sec = google_cfg()
        if not (cid and sec): return self.out(400, {"error": "Сначала сохраните Client ID и Client Secret в настройках"})
        st = secrets.token_urlsafe(16); oauth_states[st] = (uid, time.time() + 600)
        q = urllib.parse.urlencode({"client_id": cid, "redirect_uri": BASE_URL + "/api/google/callback", "response_type": "code",
                                    "scope": G_SCOPE, "access_type": "offline", "prompt": "consent", "state": st})
        self.redirect(G_AUTH + "?" + q)

    def g_callback(self, uid, qs):
        st, code = qs.get("state", [""])[0], qs.get("code", [""])[0]
        info = oauth_states.pop(st, None)
        if not uid or not info or info[0] != uid or info[1] < time.time() or not code: return self.redirect("/?g=err")
        cid, sec = google_cfg()
        s, j = http("POST", G_TOKEN, {"code": code, "client_id": cid, "client_secret": sec, "redirect_uri": BASE_URL + "/api/google/callback", "grant_type": "authorization_code"}, form=True)
        if s != 200 or "access_token" not in j: return self.redirect("/?g=err")
        s2, ui = http("GET", G_INFO, headers={"Authorization": "Bearer " + j["access_token"]})
        email = ui.get("email", "") if s2 == 200 else ""
        with db() as c:
            old = c.execute("SELECT refresh FROM google WHERE user_id=?", (uid,)).fetchone()
            refresh = j.get("refresh_token") or (old["refresh"] if old else "")
            if not refresh: return self.redirect("/?g=err")
            c.execute("INSERT OR REPLACE INTO google VALUES(?,?,?,?,?)", (uid, email, refresh, j["access_token"], time.time() + int(j.get("expires_in", 3600))))
        self.redirect("/?g=ok")

    def g_event(self, uid, p):
        tok = g_token(uid)
        if not tok: return self.out(400, {"error": "Google не подключён или доступ истёк. Подключите заново в Настройках."})
        try: body = ev_body(p)
        except Exception: return self.out(400, {"error": "Неверная дата или время"})
        eid = str(p.get("eventId") or "")
        if eid and not re.match(r"^[A-Za-z0-9_-]{1,100}$", eid): return self.out(400, {"error": "Неверные данные"})
        h, qs = {"Authorization": "Bearer " + tok}, "?conferenceDataVersion=1&sendUpdates=all"
        meet = {"createRequest": {"requestId": uuid.uuid4().hex, "conferenceSolutionKey": {"type": "hangoutsMeet"}}}
        def create():
            return http("POST", f"{G_API}/calendars/primary/events{qs}", {**body, "conferenceData": meet}, h)
        if eid:
            patch = {**body, "conferenceData": meet} if p.get("addMeet") else body
            s, j = http("PATCH", f"{G_API}/calendars/primary/events/{eid}{qs}", patch, h)
            if s in (404, 410) or (s == 200 and j.get("status") == "cancelled"): s, j = create()
        else:
            s, j = create()
        if s not in (200, 201): return self.out(502, {"error": g_err(j)})
        link = meet_link(j)
        if not link and j.get("id") and (not eid or p.get("addMeet")):
            time.sleep(1.5)
            s2, j2 = http("GET", f"{G_API}/calendars/primary/events/{j['id']}", headers=h)
            if s2 == 200: link = meet_link(j2)
        self.out(200, {"eventId": j.get("id", ""), "meetLink": link, "htmlLink": j.get("htmlLink", "")})

    def g_delete(self, uid, eid):
        tok = g_token(uid)
        if not tok: return self.out(400, {"error": "Google не подключён или доступ истёк. Подключите заново в Настройках."})
        s, j = http("DELETE", f"{G_API}/calendars/primary/events/{eid}?sendUpdates=all", headers={"Authorization": "Bearer " + tok})
        if s in (200, 204, 404, 410): return self.out(200, {"ok": True})
        self.out(502, {"error": g_err(j)})

    def drop_files(self, c, uid, col, val):
        for r in c.execute(f"SELECT id FROM files WHERE user_id=? AND {col}=?", (uid, val)).fetchall():
            try: (FILES_DIR / r["id"]).unlink()
            except OSError: pass
        c.execute(f"DELETE FROM files WHERE user_id=? AND {col}=?", (uid, val))

    def upload(self):
        uid = self.user()
        if not uid: return self.out(401, {"error": "Нужен вход"})
        qs = parse_qs(urlparse(self.path).query)
        name = (qs.get("name", [""])[0] or "файл")[:200].replace("/", "_").replace("\\", "_")
        sid, lid = qs.get("student", [""])[0], qs.get("lesson", [""])[0]
        if any(v and not ID_RE.match(v) for v in (sid, lid)): return self.out(400, {"error": "Неверные данные"})
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > MAX_MB * 1048576: return self.out(413, {"error": f"Файл пустой или больше {MAX_MB} МБ"})
        fid = secrets.token_hex(12); FILES_DIR.mkdir(parents=True, exist_ok=True)
        left = n
        with open(FILES_DIR / fid, "wb") as f:
            while left > 0:
                ch = self.rfile.read(min(65536, left))
                if not ch: break
                f.write(ch); left -= len(ch)
        mime, created = (self.headers.get("Content-Type") or "application/octet-stream")[:100], time.time() * 1000
        with db() as c: c.execute("INSERT INTO files VALUES(?,?,?,?,?,?,?,?)", (fid, uid, sid, lid, name, mime, n, created))
        self.out(200, {"id": fid, "name": name, "mime": mime, "size": n, "studentId": sid, "lessonId": lid, "created": created})

    def send_file(self, uid, fid):
        with db() as c: r = c.execute("SELECT * FROM files WHERE id=? AND user_id=?", (fid, uid)).fetchone()
        path = FILES_DIR / fid
        if not r or not path.exists(): return self.out(404, {"error": "Файл не найден"})
        mime = r["mime"]
        safe = mime == "application/pdf" or (mime.startswith(("image/", "audio/", "video/")) and "svg" not in mime)
        self.send_response(200)
        self.send_header("Content-Type", mime if safe else "application/octet-stream")
        self.send_header("Content-Length", str(path.stat().st_size))
        self.send_header("Content-Disposition", ("inline" if safe else "attachment") + "; filename*=UTF-8''" + quote(r["name"]))
        self.send_header("X-Content-Type-Options", "nosniff")
        if mime != "application/pdf": self.send_header("Content-Security-Policy", "sandbox")
        self.send_header("Cache-Control", "private, max-age=3600"); self.end_headers()
        with open(path, "rb") as f:
            while True:
                ch = f.read(65536)
                if not ch: break
                self.wfile.write(ch)

    def item(self):
        m = re.match(r"^/api/([a-z]+)/([^/]+)$", self.path.split("?")[0])
        if not m or m.group(1) not in COLLS or not ID_RE.match(m.group(2)): return None
        return m.group(1), m.group(2)

    def do_PUT(self):
        uid, it = self.user(), self.item()
        if not uid: return self.out(401, {"error": "Нужен вход"})
        if not it: return self.out(404, {"error": "Не найдено"})
        try: d = self.body(); assert isinstance(d, dict)
        except Exception: return self.out(400, {"error": "Неверные данные"})
        d.pop("id", None)
        with db() as c:
            c.execute("INSERT OR REPLACE INTO docs VALUES(?,?,?,?)", (uid, it[0], it[1], json.dumps(d, ensure_ascii=False)))
        self.out(200, {"ok": True})

    def do_DELETE(self):
        uid, it = self.user(), self.item()
        if not uid: return self.out(401, {"error": "Нужен вход"})
        gm = re.match(r"^/api/google/event/([A-Za-z0-9_-]{1,100})$", self.path.split("?")[0])
        if gm: return self.g_delete(uid, gm.group(1))
        fm = re.match(r"^/api/file/([A-Za-z0-9]{1,40})$", self.path.split("?")[0])
        if fm:
            with db() as c: self.drop_files(c, uid, "id", fm.group(1))
            return self.out(200, {"ok": True})
        if not it: return self.out(404, {"error": "Не найдено"})
        with db() as c:
            c.execute("DELETE FROM docs WHERE user_id=? AND coll=? AND id=?", (uid, it[0], it[1]))
            if it[0] == "students": self.drop_files(c, uid, "student_id", it[1])
            if it[0] == "lessons": self.drop_files(c, uid, "lesson_id", it[1])
        self.out(200, {"ok": True})

if __name__ == "__main__":
    print(f"Кабинет репетитора запущен: http://{'localhost' if HOST=='127.0.0.1' else HOST}:{PORT}")
    print("База данных:", DB_PATH, "\nОстановить: Ctrl+C")
    ThreadingHTTPServer((HOST, PORT), H).serve_forever()
