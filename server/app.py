import hmac, json, os, re, socket, subprocess, threading, time, uuid
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import unquote

TOKEN = os.environ.get("TOKEN", "")
PORT = int(os.environ.get("PORT", "8090"))
DATA = os.environ.get("DATA", "/data/data.json")
HERE = os.path.dirname(os.path.abspath(__file__))
lock = threading.Lock()
fails = {}

def load():
    try:
        with open(DATA, encoding="utf-8") as f: return json.load(f)
    except FileNotFoundError: return {"devices": [], "logs": []}

def save(d):
    with open(DATA + ".tmp", "w", encoding="utf-8") as f: json.dump(d, f, ensure_ascii=False)
    os.replace(DATA + ".tmp", DATA)

def ping(ip):
    return bool(ip) and subprocess.run(["ping", "-c1", "-W1", ip], capture_output=True).returncode == 0

def wake(dev, source):
    pkt = b"\xff" * 6 + bytes.fromhex(dev["mac"].replace(":", "")) * 16
    targets = ["255.255.255.255"]
    if dev["ip"]: targets.append(dev["ip"].rsplit(".", 1)[0] + ".255")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for t in targets:
            for p in (9, 7):
                try: s.sendto(pkt, (t, p))
                except OSError: pass
    with lock:
        d = load()
        d["logs"] = [{"t": time.strftime("%m-%d %H:%M"), "name": dev["name"], "by": source}] + d["logs"][:29]
        save(d)

def scan():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("10.255.255.255", 1))
        base = s.getsockname()[0].rsplit(".", 1)[0]
    with ThreadPoolExecutor(64) as ex: list(ex.map(ping, [f"{base}.{i}" for i in range(1, 255)]))
    out = []
    with open("/proc/net/arp") as f:
        for line in f.readlines()[1:]:
            c = line.split()
            if c[0].startswith(base + ".") and c[2] != "0x0": out.append({"ip": c[0], "mac": c[3]})
    return out

def scheduler():
    last = ""
    while True:
        now = time.strftime("%H:%M")
        if now != last:
            last = now
            for dev in load()["devices"]:
                if dev.get("time") == now: wake(dev, "定时")
        time.sleep(10)

class H(BaseHTTPRequestHandler):
    def reply(self, code, body, ctype="application/json"):
        raw = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def authed(self):
        ip = self.client_address[0]
        if ip == "127.0.0.1": ip = self.headers.get("X-Real-IP", ip)  # 反向代理
        n, since = fails.get(ip, (0, time.time()))
        if time.time() - since > 600: n, since = 0, time.time()
        if n >= 10:
            self.reply(429, {"error": "尝试次数过多，请 10 分钟后再试"}); return False
        got = unquote(self.headers.get("Authorization", "").removeprefix("Bearer "))
        if hmac.compare_digest(got.encode(), TOKEN.encode()):
            fails.pop(ip, None); return True
        fails[ip] = (n + 1, since)
        self.reply(401, {"error": "访问密钥不正确"}); return False

    def do_GET(self):
        if self.path == "/":
            with open(os.path.join(HERE, "static/index.html"), "rb") as f: return self.reply(200, f.read(), "text/html")
        if not self.authed(): return
        if self.path == "/api/state":
            d = load()
            with ThreadPoolExecutor(16) as ex:
                for dev, on in zip(d["devices"], ex.map(ping, [x["ip"] for x in d["devices"]])): dev["online"] = on
            return self.reply(200, d)
        if self.path == "/api/scan": return self.reply(200, scan())
        self.reply(404, {"error": "不存在"})

    def do_POST(self):
        if not self.authed(): return
        if self.path.startswith("/api/wake/"):
            dev = next((x for x in load()["devices"] if x["id"] == self.path[10:]), None)
            if not dev: return self.reply(404, {"error": "设备不存在"})
            wake(dev, "手动"); return self.reply(200, {"ok": True})
        if self.path == "/api/devices":
            try:
                b = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 4096)))
                mac = re.sub(r"[:\-. ]", "", b["mac"]).lower()
                name, ip, at = b["name"].strip()[:40], b.get("ip", "").strip(), b.get("time", "")
                if ip: socket.inet_aton(ip)
                assert name and re.fullmatch(r"[0-9a-f]{12}", mac) and (not ip or ip.count(".") == 3)
                assert re.fullmatch(r"(\d\d:\d\d)?", at)
            except Exception:
                return self.reply(400, {"error": "请检查名称、MAC 地址和 IP"})
            with lock:
                d = load()
                d["devices"].append({"id": uuid.uuid4().hex[:8], "name": name, "ip": ip, "time": at,
                                     "mac": ":".join(mac[i:i+2] for i in range(0, 12, 2))})
                save(d)
            return self.reply(200, {"ok": True})
        self.reply(404, {"error": "不存在"})

    def do_DELETE(self):
        if not self.authed(): return
        with lock:
            d = load()
            d["devices"] = [x for x in d["devices"] if "/api/devices/" + x["id"] != self.path]
            save(d)
        self.reply(200, {"ok": True})

if __name__ == "__main__":
    if len(TOKEN) < 8 or TOKEN.startswith("请改"): raise SystemExit("请把 TOKEN 改成至少 8 位的密钥")
    threading.Thread(target=scheduler, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
