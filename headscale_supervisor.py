"""Headscale supervisor for Omeganodes: headscale on 18080, python proxy on PORT.
Admin endpoints (mesh token): /mesh-admin/preauth, /mesh-admin/nodes
"""
import hashlib, json, os, platform, subprocess, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

TOKEN_HASH = "9e484f521e54369e0639a3f550e74b1334bbe7406c61b59ac3ae4a0121527853"
PUBLIC_URL = "https://elowenheartbeat.apps.omeganodes.com"
HS = os.path.join(os.getcwd(), "hs")
os.makedirs(HS, exist_ok=True)
BIN = os.path.join(os.getcwd(), "headscale")

def ensure_binary():
    if os.path.exists(BIN) and os.path.getsize(BIN) > 10_000_000:
        return
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    url = f"https://github.com/juanfont/headscale/releases/download/v0.26.1/headscale_0.26.1_linux_{arch}"
    data = urllib.request.urlopen(url, timeout=180).read()
    open(BIN, "wb").write(data); os.chmod(BIN, 0o755)
    print("headscale downloaded", len(data), flush=True)

def write_config():
    cfg = os.path.join(HS, "config.yaml")
    open(cfg, "w").write(f"""server_url: {PUBLIC_URL}
listen_addr: 127.0.0.1:18080
metrics_listen_addr: 127.0.0.1:19090
grpc_listen_addr: 127.0.0.1:15043
private_key_path: {HS}/private.key
noise:
  private_key_path: {HS}/noise.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
derp:
  server:
    enabled: true
    region_id: 999
    region_code: mesh
    region_name: Mesh DERP
    stun_listen_addr: 0.0.0.0:3478
    private_key_path: {HS}/derp.key
  urls:
    - https://controlplane.tailscale.com/derpmap/default
  auto_update_enabled: true
  update_frequency: 24h
database:
  type: sqlite
  sqlite:
    path: {HS}/db.sqlite
dns:
  magic_dns: true
  base_domain: mesh.internal
  nameservers:
    global: [1.1.1.1]
log:
  level: info
""")
    return cfg

CFG = None
def cli(*args):
    r = subprocess.run([BIN] + list(args) + ["-c", CFG], capture_output=True, text=True, timeout=60)
    return r.returncode, (r.stdout + r.stderr).strip()

def bootstrap_user():
    for _ in range(30):
        time.sleep(2)
        try:
            with urllib.request.urlopen("http://127.0.0.1:18080/health", timeout=3) as resp:
                if resp.status == 200:
                    break
        except Exception:
            continue
    rc, out = cli("users", "create", "mesh")
    print("users create", rc, out[:200], flush=True)

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a):
        pass
    def _send(self, code, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def _admin(self, path, q):
        k = (q.get("k") or [""])[0]
        if hashlib.sha256(k.encode()).hexdigest() != TOKEN_HASH:
            return self._send(401, {"error": "unauthorized"})
        if path == "/mesh-admin/preauth":
            rc, out = cli("preauthkeys", "create", "--user", "1", "--reusable",
                          "--expiration", "2160h")
            key = out.splitlines()[0].strip() if rc == 0 and out else ""
            return self._send(200 if rc == 0 else 500, {"rc": rc, "authkey": key, "raw": out[:200]})
        if path == "/mesh-admin/nodes":
            rc, out = cli("nodes", "list")
            return self._send(200, {"rc": rc, "out": out[:4000]})
        if path == "/mesh-admin/users":
            rc, out = cli("users", "list")
            return self._send(200, {"rc": rc, "out": out[:2000]})
        return self._send(404, {"error": "not found"})
    def _proxy(self):
        u = urlparse(self.path)
        if u.path.startswith("/mesh-admin/"):
            return self._admin(u.path, parse_qs(u.query))
        if u.path in ("/", "/healthz"):
            return self._send(200, {"status": "ok", "service": "headscale-hub",
                                    "probe": "mesh-v1"})
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in ("host", "content-length", "connection")}
        req = urllib.request.Request("http://127.0.0.1:18080" + self.path,
                                     data=body, headers=headers, method=self.command)
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                data = resp.read()
                self.send_response(resp.status)
                for k, v in resp.headers.items():
                    if k.lower() not in ("content-length", "transfer-encoding", "connection"):
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        except urllib.error.HTTPError as e:
            data = e.read()
            self.send_response(e.code)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except Exception as e:
            self._send(502, {"error": f"{type(e).__name__}: {e}"})
    do_GET = _proxy
    do_POST = _proxy
    do_PUT = _proxy
    do_DELETE = _proxy
    do_HEAD = _proxy

if __name__ == "__main__":
    ensure_binary()
    CFG = write_config()
    proc = subprocess.Popen([BIN, "serve", "-c", CFG])
    threading.Thread(target=bootstrap_user, daemon=True).start()
    port = int(os.environ.get("PORT", "8000"))
    print(f"headscale supervisor proxy on 0.0.0.0:{port}, headscale pid {proc.pid}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
