#!/usr/bin/env python3
"""
server.py - เซิร์ฟเวอร์ HTTP แบบครบเครื่อง ใช้เฉพาะ standard library ของ Python

ฟีเจอร์:
  - Routing แบบกำหนดเองรองรับ path parameter (เช่น /api/todos/<id>)
  - REST API จัดการ Todo (CRUD) เก็บข้อมูลใน SQLite
  - ระบบสมาชิกอย่างง่าย: register / login ด้วย token
  - Rate limiting ต่อ IP
  - Middleware: logging, CORS, security headers
  - เสิร์ฟไฟล์ static จากโฟลเดอร์ ./static
  - Endpoint สถานะระบบ /health และ /api/stats
  - รองรับหลาย thread (ThreadingHTTPServer)
  - ปิดเซิร์ฟเวอร์อย่างสุภาพเมื่อกด Ctrl+C

วิธีรัน:
    python server.py --host 127.0.0.1 --port 8000

ตัวอย่างการเรียกใช้:
    curl http://localhost:8000/health
    curl -X POST http://localhost:8000/api/register \
         -H "Content-Type: application/json" \
         -d '{"username":"somchai","password":"secret123"}'
"""

import argparse
import hashlib
import hmac
import json
import logging
import mimetypes
import os
import re
import secrets
import signal
import sqlite3
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# ---------------------------------------------------------------------------
# การตั้งค่า
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
DB_PATH = os.path.join(BASE_DIR, "app.db")
MAX_BODY_SIZE = 1024 * 1024  # 1 MB
RATE_LIMIT_REQUESTS = 60  # จำนวนคำขอสูงสุด
RATE_LIMIT_WINDOW = 60  # ภายในกี่วินาที
TOKEN_TTL_SECONDS = 60 * 60 * 24  # token อายุ 24 ชั่วโมง

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("server")


# ---------------------------------------------------------------------------
# ฐานข้อมูล
# ---------------------------------------------------------------------------
class Database:
    """ตัวห่อ SQLite ที่ปลอดภัยกับหลาย thread (ใช้ lock + connection ต่อครั้ง)"""

    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self._init_schema()

    def _connect(self):
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init_schema(self):
        with self.lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tokens (
                    token TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    expires_at REAL NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS todos (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT DEFAULT '',
                    done INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_todos_user ON todos(user_id);
                """
            )

    def execute(self, sql, params=()):
        with self.lock, self._connect() as conn:
            cur = conn.execute(sql, params)
            return cur.lastrowid, cur.rowcount

    def query(self, sql, params=()):
        with self.lock, self._connect() as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def query_one(self, sql, params=()):
        rows = self.query(sql, params)
        return rows[0] if rows else None


db = Database(DB_PATH)


# ---------------------------------------------------------------------------
# เครื่องมือช่วย: รหัสผ่าน, เวลา, rate limiter
# ---------------------------------------------------------------------------
def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), 120_000
    ).hex()


def verify_password(password, salt, expected_hash):
    return hmac.compare_digest(hash_password(password, salt), expected_hash)


class RateLimiter:
    """Sliding window rate limiter ต่อ key (เช่น IP)"""

    def __init__(self, limit, window):
        self.limit = limit
        self.window = window
        self.hits = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key):
        now = time.time()
        with self.lock:
            q = self.hits[key]
            while q and q[0] <= now - self.window:
                q.popleft()
            if len(q) >= self.limit:
                retry_after = int(q[0] + self.window - now) + 1
                return False, retry_after
            q.append(now)
            return True, 0


limiter = RateLimiter(RATE_LIMIT_REQUESTS, RATE_LIMIT_WINDOW)


class Metrics:
    """เก็บสถิติการใช้งานแบบง่ายๆ"""

    def __init__(self):
        self.started = time.time()
        self.requests = 0
        self.by_status = defaultdict(int)
        self.by_path = defaultdict(int)
        self.lock = threading.Lock()

    def record(self, path, status):
        with self.lock:
            self.requests += 1
            self.by_status[str(status)] += 1
            self.by_path[path] += 1

    def snapshot(self):
        with self.lock:
            top = sorted(self.by_path.items(), key=lambda x: -x[1])[:10]
            return {
                "uptime_seconds": int(time.time() - self.started),
                "total_requests": self.requests,
                "by_status": dict(self.by_status),
                "top_paths": dict(top),
            }


metrics = Metrics()


# ---------------------------------------------------------------------------
# ข้อผิดพลาดและ Router
# ---------------------------------------------------------------------------
class HTTPError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


class Router:
    """Router ที่รองรับ path เช่น /api/todos/<id> และ /files/<path:rest>"""

    def __init__(self):
        self.routes = []

    def add(self, method, pattern, handler, auth=False):
        regex = re.sub(r"<(\w+)>", r"(?P<\1>[^/]+)", pattern)
        regex = re.sub(r"<path:(\w+)>", r"(?P<\1>.+)", regex)
        self.routes.append((method, re.compile(f"^{regex}$"), handler, auth))

    def route(self, method, pattern, auth=False):
        def decorator(func):
            self.add(method, pattern, func, auth)
            return func

        return decorator

    def resolve(self, method, path):
        path_matched = False
        for m, regex, handler, auth in self.routes:
            match = regex.match(path)
            if match:
                path_matched = True
                if m == method:
                    return handler, match.groupdict(), auth
        if path_matched:
            raise HTTPError(HTTPStatus.METHOD_NOT_ALLOWED, "Method not allowed")
        return None, {}, False


router = Router()


class Request:
    """ข้อมูลคำขอที่ส่งให้ handler"""

    def __init__(self, handler, params, query, user=None):
        self.handler = handler
        self.params = params
        self.query = query
        self.user = user
        self._json = None

    @property
    def headers(self):
        return self.handler.headers

    def json(self):
        if self._json is not None:
            return self._json
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY_SIZE:
            raise HTTPError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Body too large")
        if length == 0:
            raise HTTPError(HTTPStatus.BAD_REQUEST, "Empty body")
        raw = self.handler.rfile.read(length)
        try:
            self._json = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise HTTPError(HTTPStatus.BAD_REQUEST, "Invalid JSON")
        if not isinstance(self._json, dict):
            raise HTTPError(HTTPStatus.BAD_REQUEST, "JSON body must be an object")
        return self._json


# ---------------------------------------------------------------------------
# Handlers: ระบบ / สถานะ
# ---------------------------------------------------------------------------
@router.route("GET", "/")
def index(req):
    return {
        "name": "server.py",
        "message": "สวัสดี! เซิร์ฟเวอร์ทำงานอยู่",
        "endpoints": [
            "GET  /health",
            "GET  /api/stats",
            "POST /api/register",
            "POST /api/login",
            "POST /api/logout",
            "GET  /api/me",
            "GET  /api/todos?done=true&q=keyword&limit=20&offset=0",
            "POST /api/todos",
            "GET  /api/todos/<id>",
            "PUT  /api/todos/<id>",
            "DELETE /api/todos/<id>",
            "GET  /static/<file>",
        ],
    }


@router.route("GET", "/health")
def health(req):
    return {"status": "ok", "time": now_iso()}


@router.route("GET", "/api/stats")
def stats(req):
    return metrics.snapshot()


# ---------------------------------------------------------------------------
# Handlers: ระบบสมาชิก
# ---------------------------------------------------------------------------
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")


@router.route("POST", "/api/register")
def register(req):
    body = req.json()
    username = str(body.get("username", "")).strip()
    password = str(body.get("password", ""))
    if not USERNAME_RE.match(username):
        raise HTTPError(400, "username ต้องเป็น a-z, 0-9, _ ยาว 3-32 ตัว")
    if len(password) < 8:
        raise HTTPError(400, "password ต้องยาวอย่างน้อย 8 ตัวอักษร")
    if db.query_one("SELECT id FROM users WHERE username = ?", (username,)):
        raise HTTPError(HTTPStatus.CONFLICT, "username นี้ถูกใช้แล้ว")
    salt = secrets.token_hex(16)
    user_id, _ = db.execute(
        "INSERT INTO users (username, password_hash, salt, created_at) VALUES (?,?,?,?)",
        (username, hash_password(password, salt), salt, now_iso()),
    )
    log.info("สมัครสมาชิกใหม่: %s (id=%s)", username, user_id)
    return (HTTPStatus.CREATED, {"id": user_id, "username": username})


@router.route("POST", "/api/login")
def login(req):
    body = req.json()
    username = str(body.get("username", "")).strip()
    password = str(body.get("password", ""))
    user = db.query_one("SELECT * FROM users WHERE username = ?", (username,))
    if not user or not verify_password(password, user["salt"], user["password_hash"]):
        raise HTTPError(HTTPStatus.UNAUTHORIZED, "username หรือ password ไม่ถูกต้อง")
    token = secrets.token_urlsafe(32)
    expires = time.time() + TOKEN_TTL_SECONDS
    db.execute(
        "INSERT INTO tokens (token, user_id, expires_at) VALUES (?,?,?)",
        (token, user["id"], expires),
    )
    return {"token": token, "expires_in": TOKEN_TTL_SECONDS}


@router.route("POST", "/api/logout", auth=True)
def logout(req):
    token = req.headers.get("Authorization", "")[7:]
    db.execute("DELETE FROM tokens WHERE token = ?", (token,))
    return {"message": "ออกจากระบบแล้ว"}


@router.route("GET", "/api/me", auth=True)
def me(req):
    return {"id": req.user["id"], "username": req.user["username"]}


def authenticate(headers):
    """ตรวจ Bearer token แล้วคืนข้อมูลผู้ใช้ ถ้าไม่ผ่านจะโยน 401"""
    header = headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        raise HTTPError(HTTPStatus.UNAUTHORIZED, "ต้องใส่ Authorization: Bearer <token>")
    token = header[7:]
    row = db.query_one(
        """SELECT u.id, u.username, t.expires_at FROM tokens t
           JOIN users u ON u.id = t.user_id WHERE t.token = ?""",
        (token,),
    )
    if not row or row["expires_at"] < time.time():
        raise HTTPError(HTTPStatus.UNAUTHORIZED, "token ไม่ถูกต้องหรือหมดอายุ")
    return row


# ---------------------------------------------------------------------------
# Handlers: Todo CRUD
# ---------------------------------------------------------------------------
def serialize_todo(row):
    row = dict(row)
    row["done"] = bool(row["done"])
    return row


def get_owned_todo(todo_id, user_id):
    if not todo_id.isdigit():
        raise HTTPError(400, "id ต้องเป็นตัวเลข")
    todo = db.query_one(
        "SELECT * FROM todos WHERE id = ? AND user_id = ?", (int(todo_id), user_id)
    )
    if not todo:
        raise HTTPError(HTTPStatus.NOT_FOUND, "ไม่พบรายการนี้")
    return todo


def first(query, key, default=None):
    values = query.get(key)
    return values[0] if values else default


@router.route("GET", "/api/todos", auth=True)
def list_todos(req):
    sql = "SELECT * FROM todos WHERE user_id = ?"
    params = [req.user["id"]]

    done = first(req.query, "done")
    if done is not None:
        sql += " AND done = ?"
        params.append(1 if done.lower() in ("1", "true", "yes") else 0)

    keyword = first(req.query, "q")
    if keyword:
        sql += " AND (title LIKE ? OR description LIKE ?)"
        params += [f"%{keyword}%", f"%{keyword}%"]

    try:
        limit = min(max(int(first(req.query, "limit", 20)), 1), 100)
        offset = max(int(first(req.query, "offset", 0)), 0)
    except ValueError:
        raise HTTPError(400, "limit/offset ต้องเป็นตัวเลข")

    total = db.query_one(
        sql.replace("SELECT *", "SELECT COUNT(*) AS c", 1), params
    )["c"]
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    params += [limit, offset]
    items = [serialize_todo(r) for r in db.query(sql, params)]
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@router.route("POST", "/api/todos", auth=True)
def create_todo(req):
    body = req.json()
    title = str(body.get("title", "")).strip()
    if not title or len(title) > 200:
        raise HTTPError(400, "title ต้องมี 1-200 ตัวอักษร")
    description = str(body.get("description", ""))[:2000]
    ts = now_iso()
    todo_id, _ = db.execute(
        """INSERT INTO todos (user_id, title, description, done, created_at, updated_at)
           VALUES (?,?,?,?,?,?)""",
        (req.user["id"], title, description, 0, ts, ts),
    )
    todo = get_owned_todo(str(todo_id), req.user["id"])
    return (HTTPStatus.CREATED, serialize_todo(todo))


@router.route("GET", "/api/todos/<id>", auth=True)
def get_todo(req):
    return serialize_todo(get_owned_todo(req.params["id"], req.user["id"]))


@router.route("PUT", "/api/todos/<id>", auth=True)
def update_todo(req):
    todo = get_owned_todo(req.params["id"], req.user["id"])
    body = req.json()
    title = str(body.get("title", todo["title"])).strip()
    if not title or len(title) > 200:
        raise HTTPError(400, "title ต้องมี 1-200 ตัวอักษร")
    description = str(body.get("description", todo["description"]))[:2000]
    done = 1 if body.get("done", bool(todo["done"])) else 0
    db.execute(
        "UPDATE todos SET title=?, description=?, done=?, updated_at=? WHERE id=?",
        (title, description, done, now_iso(), todo["id"]),
    )
    return serialize_todo(get_owned_todo(req.params["id"], req.user["id"]))


@router.route("DELETE", "/api/todos/<id>", auth=True)
def delete_todo(req):
    todo = get_owned_todo(req.params["id"], req.user["id"])
    db.execute("DELETE FROM todos WHERE id = ?", (todo["id"],))
    return {"deleted": todo["id"]}


# ---------------------------------------------------------------------------
# Static files
# ---------------------------------------------------------------------------
def serve_static(handler, rel_path):
    """เสิร์ฟไฟล์จาก ./static พร้อมป้องกัน path traversal"""
    full = os.path.realpath(os.path.join(STATIC_DIR, rel_path))
    if not full.startswith(os.path.realpath(STATIC_DIR) + os.sep):
        raise HTTPError(HTTPStatus.FORBIDDEN, "ห้ามเข้าถึง")
    if not os.path.isfile(full):
        raise HTTPError(HTTPStatus.NOT_FOUND, "ไม่พบไฟล์")
    ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
    with open(full, "rb") as f:
        data = f.read()
    return data, ctype


# ---------------------------------------------------------------------------
# HTTP Handler หลัก
# ---------------------------------------------------------------------------
class AppHandler(BaseHTTPRequestHandler):
    server_version = "PyServer/1.0"
    protocol_version = "HTTP/1.1"

    # ปิด log เริ่มต้นของ http.server แล้วใช้ log ของเราเอง
    def log_message(self, fmt, *args):
        pass

    # ---- ส่งผลลัพธ์ ----
    def _send(self, status, body=b"", content_type="application/json; charset=utf-8",
              extra_headers=None):
        self.send_response(int(status))
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        # CORS
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        # Security headers
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self._status = int(status)

    def _send_json(self, status, payload, extra_headers=None):
        body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self._send(status, body, extra_headers=extra_headers)

    # ---- ตัวประมวลผลหลัก ----
    def _dispatch(self):
        start = time.time()
        self._status = 500
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        client_ip = self.client_address[0]

        try:
            allowed, retry_after = limiter.allow(client_ip)
            if not allowed:
                raise HTTPError(HTTPStatus.TOO_MANY_REQUESTS,
                                f"เรียกถี่เกินไป ลองใหม่ใน {retry_after} วินาที")

            if self.command == "OPTIONS":
                self._send(HTTPStatus.NO_CONTENT)
                return

            # Static files
            if path.startswith("/static/") and self.command in ("GET", "HEAD"):
                data, ctype = serve_static(self, path[len("/static/"):])
                self._send(HTTPStatus.OK, data, content_type=ctype)
                return

            handler, params, needs_auth = router.resolve(self.command, path)
            if handler is None:
                raise HTTPError(HTTPStatus.NOT_FOUND, f"ไม่พบ path: {path}")

            req = Request(self, params, parse_qs(parsed.query))
            if needs_auth:
                req.user = authenticate(self.headers)

            result = handler(req)
            status = HTTPStatus.OK
            if isinstance(result, tuple):
                status, result = result
            self._send_json(status, result)

        except HTTPError as e:
            self._send_json(e.status, {"error": e.message})
        except (BrokenPipeError, ConnectionResetError):
            log.warning("ไคลเอนต์ตัดการเชื่อมต่อ: %s", client_ip)
        except Exception:
            log.exception("เกิดข้อผิดพลาดที่ไม่คาดคิด")
            try:
                self._send_json(500, {"error": "Internal server error"})
            except Exception:
                pass
        finally:
            elapsed = (time.time() - start) * 1000
            metrics.record(path, self._status)
            log.info("%s %s %s -> %s (%.1f ms)",
                     client_ip, self.command, self.path, self._status, elapsed)

    do_GET = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_HEAD = _dispatch


# ---------------------------------------------------------------------------
# งานเบื้องหลัง: ลบ token ที่หมดอายุ
# ---------------------------------------------------------------------------
def cleanup_loop(stop_event, interval=300):
    while not stop_event.wait(interval):
        _, removed = db.execute("DELETE FROM tokens WHERE expires_at < ?", (time.time(),))
        if removed:
            log.info("ลบ token ที่หมดอายุ %d รายการ", removed)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def parse_args():
    parser = argparse.ArgumentParser(description="Simple full-featured HTTP server")
    parser.add_argument("--host", default="127.0.0.1", help="ที่อยู่ที่จะ bind (ค่าเริ่มต้น 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="พอร์ต (ค่าเริ่มต้น 8000)")
    return parser.parse_args()


def main():
    args = parse_args()
    os.makedirs(STATIC_DIR, exist_ok=True)

    # สร้างไฟล์ตัวอย่างใน static ถ้ายังไม่มี
    sample = os.path.join(STATIC_DIR, "hello.html")
    if not os.path.exists(sample):
        with open(sample, "w", encoding="utf-8") as f:
            f.write("<!doctype html><meta charset='utf-8'>"
                    "<h1>สวัสดีจาก server.py 👋</h1>")

    httpd = ThreadingHTTPServer((args.host, args.port), AppHandler)
    httpd.daemon_threads = True

    stop_event = threading.Event()
    threading.Thread(target=cleanup_loop, args=(stop_event,), daemon=True).start()

    def shutdown(signum, frame):
        log.info("กำลังปิดเซิร์ฟเวอร์...")
        stop_event.set()
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    log.info("เซิร์ฟเวอร์เริ่มทำงานที่ http://%s:%d", args.host, args.port)
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
        log.info("ปิดเซิร์ฟเวอร์เรียบร้อย")


if __name__ == "__main__":
    main()
