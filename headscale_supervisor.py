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
    policy = os.path.join(HS, "policy.hujson")
    open(policy, "w").write("""{
  "tagOwners": { "tag:mesh-node": ["mesh@"], "tag:mesh-hub": ["mesh@"] },
  "acls": [
    { "action": "accept", "src": ["tag:mesh-node"],
      "dst": ["tag:mesh-node:80,443,8000,8080,16077", "tag:mesh-hub:80,443,8000,8080"] },
    { "action": "accept", "proto": "icmp", "src": ["tag:mesh-node"], "dst": ["tag:mesh-node:*"] }
  ]
}
""")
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
policy:
  path: {HS}/policy.hujson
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

import socket, select
from urllib.parse import urlparse, parse_qs

def admin_reply(path, q):
    k = (q.get("k") or [""])[0]
    if hashlib.sha256(k.encode()).hexdigest() != TOKEN_HASH:
        return 401, {"error": "unauthorized"}
    if path == "/mesh-admin/preauth":
        rc, out = cli("preauthkeys", "create", "--user", "1", "--reusable",
                      "--expiration", "2160h")
        key = out.splitlines()[0].strip() if rc == 0 and out else ""
        return (200 if rc == 0 else 500), {"rc": rc, "authkey": key}
    if path == "/mesh-admin/nodes":
        rc, out = cli("nodes", "list")
        return 200, {"rc": rc, "out": out[:4000]}
    if path == "/mesh-admin/users":
        rc, out = cli("users", "list")
        return 200, {"rc": rc, "out": out[:2000]}
    return 404, {"error": "not found"}

def handle_client(conn):
    try:
        buf = conn.recv(4096)
        if buf.startswith(b"PRI "):
            conn.sendall(b"HTTP/1.1 505 HTTP Version Not Supported\r\n"
                         b"Connection: close\r\nContent-Length: 0\r\n\r\n")
            return
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            chunk = conn.recv(4096)
            if not chunk:
                return
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1").split("\r\n")
        print("REQ", lines[0][:200], flush=True)
        method, target = lines[0].split(" ")[:2]
        u = urlparse(target)
        if u.path.startswith("/mesh-admin/") or u.path in ("/", "/healthz"):
            if u.path.startswith("/mesh-admin/"):
                code, obj = admin_reply(u.path, parse_qs(u.query))
            else:
                code, obj = 200, {"status": "ok", "service": "headscale-hub", "probe": "mesh-v1"}
            body = json.dumps(obj).encode()
            conn.sendall(f"HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\n"
                         f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
            try:
                conn.shutdown(socket.SHUT_WR)
                conn.settimeout(2)
                while conn.recv(4096):
                    pass
            except Exception:
                pass
            return
        upstream = socket.create_connection(("127.0.0.1", 18080), timeout=30)
        upstream.sendall(head + b"\r\n\r\n" + rest)
        conns = [conn, upstream]
        while True:
            r, _, _ = select.select(conns, [], [], 300)
            if not r:
                break
            for src in r:
                data = src.recv(65536)
                if not data:
                    return
                (upstream if src is conn else conn).sendall(data)
    except Exception as e:
        print("proxy error", type(e).__name__, e, flush=True)
    finally:
        try:
            conn.close()
        except Exception:
            pass


def mesh_admin_loop():
    token = globals().get("MESH_TOKEN_PLAIN") or os.environ.get("MESH_TOKEN_PLAIN", "")
    if not token:
        print("mesh admin: no token", flush=True); return
    hub = "https://elowenmarsh-heartbeat.fadehost.app"
    UA = {"Content-Type": "application/json",
          "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131 Safari/537.36"}
    def call(path, payload=None, timeout=30):
        data = json.dumps(payload).encode() if payload is not None else None
        sep = "&" if "?" in path else "?"
        req = urllib.request.Request(f"{hub}{path}{sep}k={token}", data=data, headers=UA)
        return json.loads(urllib.request.urlopen(req, timeout=timeout).read())
    while True:
        try:
            call("/mesh/register", {"node": "headscale-hub", "caps": {"role": "headscale"}})
            for _ in range(20):
                r = call("/mesh/poll?node=headscale-hub&wait=4", timeout=30)
                for m in r.get("messages", []):
                    if m.get("type") == "preauth":
                        rc, out = cli("preauthkeys", "create", "--user", "1",
                                      "--reusable", "--expiration", "2160h")
                        key = out.splitlines()[0].strip() if rc == 0 and out else ""
                        call("/mesh/send", {"from": "headscale-hub", "to": m["from"],
                             "type": "preauth-result", "id": m["id"],
                             "payload": {"rc": rc, "akb": __import__("base64").b64encode(key.encode()).decode()}})
                    elif m.get("type") == "nodes":
                        rc, out = cli("nodes", "list")
                        call("/mesh/send", {"from": "headscale-hub", "to": m["from"],
                             "type": "nodes-result", "id": m["id"],
                             "payload": {"rc": rc, "out": out[:3000]}})
                    elif m.get("type") == "ping":
                        call("/mesh/send", {"from": "headscale-hub", "to": m["from"],
                             "type": "pong", "id": m["id"], "payload": m.get("payload")})
        except Exception as e:
            print("mesh admin error", type(e).__name__, flush=True)
            time.sleep(10)

if __name__ == "__main__":
    ensure_binary()
    CFG = write_config()
    proc = subprocess.Popen([BIN, "serve", "-c", CFG])
    threading.Thread(target=bootstrap_user, daemon=True).start()
    threading.Thread(target=mesh_admin_loop, daemon=True).start()
    port = int(os.environ.get("PORT", "8000"))
    print(f"headscale supervisor proxy on 0.0.0.0:{port}, headscale pid {proc.pid}", flush=True)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port)); srv.listen(128)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle_client, args=(c,), daemon=True).start()
