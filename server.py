#!/usr/bin/env python3
"""Кабинет репетитора: веб-сервис без внешних зависимостей (нужен только Python 3.8+)."""
import json, os, re, sqlite3, hashlib, hmac, secrets, time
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
    CREATE TABLE IF NOT EXISTS docs(user_id INTEGER, coll TEXT, id TEXT, data TEXT, PRIMARY KEY(user_id, coll, id));
    """)

def hash_pw(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000)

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
        if not uid: return self.out(401, {"error": "Нужен вход"})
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
