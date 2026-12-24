#!/usr/bin/env python31
"""
LAN Chat - a tiny shared-password chat room for your local network.

Run:      python3 lan_chat.py
Then open the printed http://<your-LAN-IP>:8000 address on any device on the same network.

No third-party packages needed (Python 3.8+).

Optional environment variables:
    CHAT_PASSWORD   shared password (default: Fun@Mirox)
    CHAT_PORT       port to listen on (default: 8000)
"""

import hmac
import json
import os
import queue
import re
import secrets
import socket
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PASSWORD = os.environ.get("CHAT_PASSWORD", "Fun@Mirox")
PORT = int(os.environ.get("CHAT_PORT", "8000"))
HOST = "0.0.0.0"

MAX_NAME = 24
MAX_TEXT = 2000
HISTORY_SIZE = 500
MAX_BODY = 16 * 1024
LOGIN_MAX_FAILS = 5
LOGIN_WINDOW = 60  # seconds

lock = threading.Lock()
sessions = {}                      # token -> display name
clients = []                       # list of dicts: {"q": Queue, "name": str}
history = deque(maxlen=HISTORY_SIZE)
failed_logins = {}                 # ip -> [timestamps]
next_id = 0

CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean(s, limit):
    return CTRL.sub("", str(s)).strip()[:limit]


def online_names():
    return sorted({c["name"] for c in clients})


def broadcast(event, data):
    payload = (event, data)
    for c in list(clients):
        try:
            c["q"].put_nowait(payload)
        except queue.Full:
            pass


def rate_limited(ip):
    now = time.time()
    attempts = [t for t in failed_logins.get(ip, []) if now - t < LOGIN_WINDOW]
    failed_logins[ip] = attempts
    return len(attempts) >= LOGIN_MAX_FAILS


def lan_ips():
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    return sorted(i for i in ips if not i.startswith("127."))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LANChat"

    def log_message(self, fmt, *args):
        pass  # keep the console quiet

    # ---------- helpers ----------
    def _send(self, code, body=b"", ctype="application/json", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj, extra=None):
        self._send(code, json.dumps(obj), extra=extra)

    def _read_json(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if n <= 0 or n > MAX_BODY:
            return None
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None

    def _token(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "lc_session":
                return v
        return None

    def _user(self):
        tok = self._token()
        with lock:
            return sessions.get(tok) if tok else None

    # ---------- routes ----------
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send(200, PAGE, "text/html; charset=utf-8")
        elif path == "/api/me":
            name = self._user()
            if name:
                self._json(200, {"name": name})
            else:
                self._json(401, {"error": "not logged in"})
        elif path == "/api/stream":
            self._stream()
        else:
            self._send(404, b"Not found", "text/plain")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/api/login":
            self._login()
        elif path == "/api/logout":
            self._logout()
        elif path == "/api/send":
            self._post_message()
        else:
            self._send(404, b"Not found", "text/plain")

    def _login(self):
        ip = self.client_address[0]
        with lock:
            if rate_limited(ip):
                return self._json(429, {"error": "Too many attempts. Wait a minute and retry."})
        body = self._read_json() or {}
        name = clean(body.get("name", ""), MAX_NAME)
        pw = str(body.get("password", ""))
        if not name:
            return self._json(400, {"error": "Please enter a display name."})
        ok = hmac.compare_digest(pw.encode("utf-8"), PASSWORD.encode("utf-8"))
        if not ok:
            with lock:
                failed_logins.setdefault(ip, []).append(time.time())
            time.sleep(0.5)
            return self._json(401, {"error": "Wrong password."})
        token = secrets.token_urlsafe(32)
        with lock:
            sessions[token] = name
            failed_logins.pop(ip, None)
        cookie = f"lc_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400"
        self._json(200, {"name": name}, extra={"Set-Cookie": cookie})

    def _logout(self):
        tok = self._token()
        with lock:
            sessions.pop(tok, None)
        cookie = "lc_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
        self._json(200, {"ok": True}, extra={"Set-Cookie": cookie})

    def _post_message(self):
        global next_id
        name = self._user()
        if not name:
            return self._json(401, {"error": "not logged in"})
        body = self._read_json() or {}
        text = clean(body.get("text", ""), MAX_TEXT)
        if not text:
            return self._json(400, {"error": "empty message"})
        with lock:
            next_id += 1
            msg = {"id": next_id, "name": name, "text": text, "ts": int(time.time() * 1000)}
            history.append(msg)
            broadcast("message", msg)
        self._json(200, {"ok": True})

    def _stream(self):
        name = self._user()
        if not name:
            return self._json(401, {"error": "not logged in"})
        client = {"q": queue.Queue(maxsize=1000), "name": name}
        with lock:
            clients.append(client)
            snapshot = list(history)
            broadcast("presence", online_names())
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        try:
            self._sse("history", snapshot)
            with lock:
                self._sse("presence", online_names())
            while True:
                try:
                    event, data = client["q"].get(timeout=15)
                    self._sse(event, data)
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            with lock:
                if client in clients:
                    clients.remove(client)
                broadcast("presence", online_names())
            self.close_connection = True

    def _sse(self, event, data):
        self.wfile.write(f"event: {event}\ndata: {json.dumps(data)}\n\n".encode("utf-8"))
        self.wfile.flush()


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LAN Chat</title>
<style>
  :root {
    --bg:#0f1420; --panel:#171e2e; --panel2:#1e2740; --text:#e8ecf5; --muted:#8793ad;
    --accent:#4f8cff; --mine:#2b4fa8; --theirs:#232d47; --err:#ff6b6b; --ok:#3ddc97;
  }
  @media (prefers-color-scheme: light) {
    :root { --bg:#eef1f7; --panel:#fff; --panel2:#f2f5fb; --text:#18202f; --muted:#68738c;
            --accent:#2f6bff; --mine:#d6e4ff; --theirs:#ffffff; }
  }
  * { box-sizing:border-box; }
  html,body { height:100%; margin:0; }
  body { background:var(--bg); color:var(--text);
         font:15px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }
  .hidden { display:none !important; }

  /* login */
  #login { height:100%; display:grid; place-items:center; padding:16px; }
  .card { width:100%; max-width:360px; background:var(--panel); border-radius:16px;
          padding:28px; box-shadow:0 10px 40px rgba(0,0,0,.25); }
  .card h1 { margin:0 0 4px; font-size:22px; }
  .card p { margin:0 0 20px; color:var(--muted); }
  label { display:block; font-size:13px; color:var(--muted); margin:12px 0 4px; }
  input[type=text], input[type=password] {
    width:100%; padding:11px 12px; border-radius:10px; border:1px solid transparent;
    background:var(--panel2); color:var(--text); font:inherit; outline:none; }
  input:focus { border-color:var(--accent); }
  button { font:inherit; cursor:pointer; border:0; border-radius:10px; }
  .primary { width:100%; margin-top:18px; padding:12px; background:var(--accent); color:#fff; font-weight:600; }
  .primary:disabled { opacity:.6; cursor:default; }
  #err { color:var(--err); min-height:20px; margin-top:12px; font-size:14px; }

  /* chat */
  #app { height:100%; display:flex; flex-direction:column; max-width:900px; margin:0 auto; }
  header { display:flex; align-items:center; gap:12px; padding:12px 16px; background:var(--panel);
           border-bottom:1px solid rgba(128,128,128,.15); }
  header h2 { margin:0; font-size:17px; }
  #status { width:9px; height:9px; border-radius:50%; background:var(--muted); }
  #status.on { background:var(--ok); }
  #online { margin-left:auto; color:var(--muted); font-size:13px; text-align:right;
            max-width:55%; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  #logout { background:transparent; color:var(--muted); padding:6px 10px; border:1px solid rgba(128,128,128,.3); }
  #msgs { flex:1; overflow-y:auto; padding:16px; display:flex; flex-direction:column; gap:6px; }
  .row { display:flex; flex-direction:column; max-width:78%; }
  .row.me { align-self:flex-end; align-items:flex-end; }
  .meta { font-size:12px; color:var(--muted); margin:6px 4px 2px; }
  .bubble { padding:8px 12px; border-radius:14px; background:var(--theirs); white-space:pre-wrap;
            overflow-wrap:anywhere; box-shadow:0 1px 2px rgba(0,0,0,.12); }
  .row.me .bubble { background:var(--mine); }
  form#send { display:flex; gap:8px; padding:12px; background:var(--panel);
              border-top:1px solid rgba(128,128,128,.15); }
  #text { flex:1; resize:none; max-height:120px; padding:10px 12px; border-radius:12px; border:1px solid transparent;
          background:var(--panel2); color:var(--text); font:inherit; outline:none; }
  #text:focus { border-color:var(--accent); }
  #sendBtn { padding:0 20px; background:var(--accent); color:#fff; font-weight:600; }
</style>
</head>
<body>

<div id="login">
  <form class="card" id="loginForm" autocomplete="off">
    <h1>LAN Chat</h1>
    <p>Enter a display name and the shared password to join.</p>
    <label for="name">Display name</label>
    <input type="text" id="name" maxlength="24" required autofocus>
    <label for="pw">Password</label>
    <input type="password" id="pw" required>
    <button class="primary" id="loginBtn" type="submit">Join chat</button>
    <div id="err"></div>
  </form>
</div>

<div id="app" class="hidden">
  <header>
    <span id="status" title="connection"></span>
    <h2>LAN Chat</h2>
    <div id="online"></div>
    <button id="logout">Leave</button>
  </header>
  <div id="msgs"></div>
  <form id="send">
    <textarea id="text" rows="1" maxlength="2000" placeholder="Type a message... (Enter to send, Shift+Enter for newline)"></textarea>
    <button id="sendBtn" type="submit">Send</button>
  </form>
</div>

<script>
(function () {
  var $ = function (id) { return document.getElementById(id); };
  var me = null, es = null, lastDay = "";

  function show(loggedIn) {
    $("login").classList.toggle("hidden", loggedIn);
    $("app").classList.toggle("hidden", !loggedIn);
    if (loggedIn) $("text").focus(); else $("name").focus();
  }

  function api(path, body) {
    return fetch(path, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {})
    });
  }

  $("loginForm").addEventListener("submit", function (e) {
    e.preventDefault();
    $("err").textContent = "";
    $("loginBtn").disabled = true;
    api("/api/login", { name: $("name").value, password: $("pw").value })
      .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
      .then(function (res) {
        if (!res.ok) { $("err").textContent = res.j.error || "Login failed."; return; }
        $("pw").value = "";
        enter(res.j.name);
      })
      .catch(function () { $("err").textContent = "Cannot reach the server."; })
      .then(function () { $("loginBtn").disabled = false; });
  });

  function enter(name) {
    me = name;
    show(true);
    connect();
  }

  function connect() {
    if (es) es.close();
    es = new EventSource("/api/stream");
    es.onopen = function () { $("status").classList.add("on"); };
    es.onerror = function () {
      $("status").classList.remove("on");
      // if our session died (server restarted), go back to login
      fetch("/api/me", { credentials: "same-origin" }).then(function (r) {
        if (r.status === 401) { es.close(); me = null; show(false); }
      });
    };
    es.addEventListener("history", function (ev) {
      $("msgs").innerHTML = ""; lastDay = "";
      JSON.parse(ev.data).forEach(addMessage);
      scrollDown(true);
    });
    es.addEventListener("message", function (ev) {
      var near = nearBottom();
      var m = JSON.parse(ev.data);
      addMessage(m);
      if (near || m.name === me) scrollDown(true);
    });
    es.addEventListener("presence", function (ev) {
      var names = JSON.parse(ev.data);
      $("online").textContent = names.length + " online: " + names.join(", ");
    });
  }

  function addMessage(m) {
    var box = $("msgs");
    var d = new Date(m.ts);
    var day = d.toDateString();
    if (day !== lastDay) {
      lastDay = day;
      var sep = document.createElement("div");
      sep.className = "meta"; sep.style.textAlign = "center";
      sep.textContent = day;
      box.appendChild(sep);
    }
    var row = document.createElement("div");
    row.className = "row" + (m.name === me ? " me" : "");
    var meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent = (m.name === me ? "You" : m.name) + " · " +
      d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    var bub = document.createElement("div");
    bub.className = "bubble";
    bub.textContent = m.text;          // textContent => no HTML injection
    row.appendChild(meta); row.appendChild(bub);
    box.appendChild(row);
  }

  function nearBottom() {
    var b = $("msgs");
    return b.scrollHeight - b.scrollTop - b.clientHeight < 120;
  }
  function scrollDown() { var b = $("msgs"); b.scrollTop = b.scrollHeight; }

  function sendMsg() {
    var t = $("text");
    var v = t.value.trim();
    if (!v) return;
    t.value = ""; t.style.height = "auto";
    api("/api/send", { text: v }).then(function (r) {
      if (r.status === 401) { me = null; show(false); }
    });
  }
  $("send").addEventListener("submit", function (e) { e.preventDefault(); sendMsg(); });
  $("text").addEventListener("keydown", function (e) {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); sendMsg(); }
  });
  $("text").addEventListener("input", function () {
    this.style.height = "auto";
    this.style.height = Math.min(this.scrollHeight, 120) + "px";
  });

  $("logout").addEventListener("click", function () {
    if (es) es.close();
    api("/api/logout").then(function () { me = null; show(false); });
  });

  // resume an existing session after a page reload
  fetch("/api/me", { credentials: "same-origin" })
    .then(function (r) { return r.ok ? r.json() : null; })
    .then(function (j) { if (j) enter(j.name); else show(false); })
    .catch(function () { show(false); });
})();
</script>
</body>
</html>
"""


def main():
    srv = Server((HOST, PORT), Handler)
    print("LAN Chat is running. Share one of these addresses on your network:\n")
    ips = lan_ips()
    for ip in ips:
        print(f"    http://{ip}:{PORT}")
    if not ips:
        print(f"    http://<this-computer-ip>:{PORT}")
    print(f"\n  Local:  http://localhost:{PORT}")
    print("  Press Ctrl+C to stop.\n")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
