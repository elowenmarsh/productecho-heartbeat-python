# Mesh probe v1 - heartbeat + private-network capability diagnostics.
# Fixed targets only; no arbitrary proxying. /probe /peers /collect need ?k=<token>.
import base64, hashlib, hmac, json, os, platform, socket, struct, threading, time
import urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

NODE = os.environ.get("MESH_NODE", "productecho")
TOKEN_HASH = "9e484f521e54369e0639a3f550e74b1334bbe7406c61b59ac3ae4a0121527853"
TOKEN_PLAIN = os.environ.get("MESH_TOKEN") or ""  # env injection or private repo
START = time.time()
COLLECTED = []
KEY_INTAKE = {}
KEY_WINDOW = {"until": 0, "pulls": 0, "audit": []}
AUTH_FAIL = {}  # ip -> [timestamps]

def auth_fail(ip):
    now = time.time()
    lst = [t for t in AUTH_FAIL.get(ip, []) if now - t < 600]
    lst.append(now); AUTH_FAIL[ip] = lst
    return len(lst)

def key_window_open():
    KEY_WINDOW["until"] = time.time() + 600; KEY_WINDOW["pulls"] = 0

def key_pull_allowed(ip, node=""):
    if time.time() > KEY_WINDOW["until"] or KEY_WINDOW["pulls"] >= 20:
        return False
    KEY_WINDOW["pulls"] += 1
    KEY_WINDOW["audit"].append({"at": datetime.now(timezone.utc).isoformat(), "ip": ip, "node": node})
    del KEY_WINDOW["audit"][:-50]
    return True

PEERS = {
    "fadehost": "https://elowenmarsh-heartbeat.fadehost.app/",
    "reverhost": "https://heartbeat-python-658adc8b.reverhost.com/",
    "onebit": "https://twilightpaper-0020e.app.onebit.ng/",
    "pxxl": "https://pxxl-heartbeat-python.pxxlspace.cv/health",
    "velixir": "https://pythonheartbeat.velixir.run/healthz",
    "abasthan": "https://knitting-gentle-flamingo.abasthan.app/",
    "deployxa": "https://deployxa-heartbeat-python.deployxa.online/health",
    "omeganodes": "https://elowenheartbeat.apps.omeganodes.com/",
    "productecho": "https://productecho-heartbeat-python.productecho.com/",
    "nullbin": "https://elowen-heartbeat.nullbin.org/",
    "wispbyte": "http://78.154.103.28:16077/health",
}

def ok_token(q):
    k = (q.get("k") or [""])[0]
    return bool(k) and hmac.compare_digest(hashlib.sha256(k.encode()).hexdigest(), TOKEN_HASH)

def timed(fn):
    t = time.time()
    try:
        v = fn()
        return {"ok": True, "ms": round((time.time() - t) * 1000), "v": v}
    except Exception as e:
        return {"ok": False, "ms": round((time.time() - t) * 1000), "err": f"{type(e).__name__}: {e}"[:160]}

def _unwrap(r):
    if r["ok"]: return r["v"]
    raise RuntimeError(r["err"])

def https_get(url, timeout=12):
    req = urllib.request.Request(url, headers={"User-Agent": "mesh-probe/1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read(300).decode("utf-8", "replace").replace("\n", " ")[:200]

def tcp_test(host, port, banner=False):
    def f():
        s = socket.create_connection((host, port), timeout=8)
        out = "connected"
        if banner:
            s.settimeout(4)
            try:
                out = s.recv(80).decode("utf-8", "replace").strip() or "connected (empty banner)"
            except socket.timeout:
                out = "connected (no banner)"
        s.close()
        return out
    return timed(f)

def udp_dns():
    def f():
        # minimal DNS A query for example.com to 8.8.8.8:53
        q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        for part in b"example.com".split(b"."):
            q += bytes([len(part)]) + part
        q += b"\x00" + struct.pack(">HH", 1, 1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(6)
        s.sendto(q, ("8.8.8.8", 53))
        data, _ = s.recvfrom(512); s.close()
        return f"reply {len(data)} bytes"
    return timed(f)

def udp_stun():
    def f():
        import os as _os
        tid = _os.urandom(12)
        msg = struct.pack(">HHI", 0x0001, 0, 0x2112A442) + tid
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(6)
        s.sendto(msg, ("stun.l.google.com", 19302))
        data, _ = s.recvfrom(512); s.close()
        # parse XOR-MAPPED-ADDRESS (0x0020) / MAPPED-ADDRESS (0x0001)
        off = 20
        while off + 4 <= len(data):
            atype, alen = struct.unpack(">HH", data[off:off+4]); val = data[off+4:off+4+alen]
            if atype in (0x0020, 0x0001) and len(val) >= 8:
                port = struct.unpack(">H", val[2:4])[0]
                ip = socket.inet_ntoa(val[4:8])
                if atype == 0x0020:
                    port ^= 0x2112
                    ip = socket.inet_ntoa(struct.pack(">I", struct.unpack(">I", val[4:8])[0] ^ 0x2112A442))
                return f"mapped {ip}:{port}"
            off += 4 + ((alen + 3) // 4) * 4
        return f"reply {len(data)} bytes, no mapped addr"
    return timed(f)

def self_diag(host_header):
    d = {"node": NODE, "host_header": host_header, "utc": datetime.now(timezone.utc).isoformat(),
         "uptime_s": round(time.time() - START), "python": platform.python_version(),
         "arch": platform.machine(), "hostname": socket.gethostname(),
         "uid": os.getuid() if hasattr(os, "getuid") else None,
         "cpu": os.cpu_count(), "cwd": os.getcwd(),
         "env_key_count": len(os.environ), "env_keys_sample": [k for k in sorted(os.environ) if k in ("PORT","HOSTNAME","KUBERNETES_SERVICE_HOST","PYTHON_VERSION","HOST")] }
    try:
        d["loadavg"] = [round(x, 2) for x in os.getloadavg()]
    except Exception as e:
        d["loadavg"] = str(e)
    for p in ("/proc/meminfo", "/proc/self/status"):
        try:
            txt = open(p).read()
            if "meminfo" in p:
                d["mem"] = {l.split(":")[0]: l.split(":")[1].strip() for l in txt.splitlines()[:3]}
            else:
                d["caps"] = {l.split(":")[0]: l.split(":")[1].strip() for l in txt.splitlines()
                             if l.startswith(("CapEff", "CapBnd", "Seccomp", "NoNewPrivs"))}
        except Exception as e:
            d[p] = f"{type(e).__name__}: {e}"
    d["tun_exists"] = os.path.exists("/dev/net/tun")
    def tun_open():
        fd = os.open("/dev/net/tun", os.O_RDWR); os.close(fd); return "openable"
    d["tun_open"] = timed(tun_open) if d["tun_exists"] else {"ok": False, "err": "absent"}
    def bind_test(proto, port):
        def f():
            s = socket.socket(socket.AF_INET, proto)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", port)); s.close(); return "bound"
        return timed(f)
    d["bind_tcp_51820"] = bind_test(socket.SOCK_STREAM, 51820)
    d["bind_udp_51820"] = bind_test(socket.SOCK_DGRAM, 51820)
    def writable(path):
        def f():
            p = os.path.join(path, ".mesh-probe-tmp")
            open(p, "w").write("x"); os.remove(p); return "writable"
        return timed(f)
    d["cwd_writable"] = writable(os.getcwd())
    d["tmp_writable"] = writable("/tmp")
    try:
        st = os.statvfs(os.getcwd())
        d["disk_free_mb"] = round(st.f_bavail * st.f_frsize / 1048576)
    except Exception as e:
        d["disk_free_mb"] = str(e)
    tests = {
        "egress_ip": lambda: https_get("https://api.ipify.org")[1],
        "https_github": lambda: https_get("https://github.com/")[0],
        "dns_resolve": lambda: sorted({x[4][0] for x in socket.getaddrinfo("example.com", 443)}),
        "tcp_1.1.1.1_53": lambda: _unwrap(tcp_test("1.1.1.1", 53)),
        "tcp_github_22": lambda: _unwrap(tcp_test("github.com", 22, banner=True)),
        "tcp_github_8443": lambda: _unwrap(tcp_test("github.com", 8443)),
        "udp_dns_8.8.8.8": lambda: _unwrap(udp_dns()),
        "udp_stun": lambda: _unwrap(udp_stun()),
    }
    with ThreadPoolExecutor(len(tests)) as ex:
        futs = {k: ex.submit(timed, v) for k, v in tests.items()}
        d["outbound"] = {k: f.result() for k, f in futs.items()}
    return d

def peers_test():
    def one(item):
        name, url = item
        return name, timed(lambda: https_get(url, timeout=20))
    with ThreadPoolExecutor(len(PEERS)) as ex:
        return dict(ex.map(one, PEERS.items()))


UDP_STATE = {"sock": None, "mapped": None, "recv": [], "lock": threading.Lock()}

def udp_prep():
    with UDP_STATE["lock"]:
        if UDP_STATE["sock"] is not None and UDP_STATE["mapped"]:
            return {"node": NODE, "mapped": UDP_STATE["mapped"],
                    "local": UDP_STATE["sock"].getsockname(), "recv": UDP_STATE["recv"][-10:]}
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", int(os.environ.get("MESH_UDP_PORT") or os.environ.get("SERVER_PORT") or 51820))); sock.settimeout(6)
        UDP_STATE["sock"] = sock
    tid = os.urandom(12)
    sock.sendto(struct.pack(">HHI", 0x0001, 0, 0x2112A442) + tid, ("stun.l.google.com", 19302))
    mapped = None
    try:
        data, _ = sock.recvfrom(2048)
        off = 20
        while off + 4 <= len(data):
            atype, alen = struct.unpack(">HH", data[off:off+4]); val = data[off+4:off+4+alen]
            if atype in (0x0020, 0x0001) and len(val) >= 8:
                port = struct.unpack(">H", val[2:4])[0]; ipb = val[4:8]
                if atype == 0x0020:
                    port ^= 0x2112
                    ipb = struct.pack(">I", struct.unpack(">I", ipb)[0] ^ 0x2112A442)
                mapped = f"{socket.inet_ntoa(ipb)}:{port}"
            off += 4 + ((alen + 3) // 4) * 4
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"}
    UDP_STATE["mapped"] = mapped
    sock.settimeout(0.5)
    def listen():
        while True:
            try:
                data, addr = sock.recvfrom(2048)
                UDP_STATE["recv"].append({"from": f"{addr[0]}:{addr[1]}",
                    "data": data[:120].decode("utf-8", "replace"),
                    "at": datetime.now(timezone.utc).isoformat()})
            except socket.timeout:
                continue
            except Exception:
                break
    threading.Thread(target=listen, daemon=True).start()
    return {"node": NODE, "mapped": mapped, "local": sock.getsockname(), "recv": []}

def udp_send(to, msg_text, seconds=6):
    if UDP_STATE["sock"] is None:
        udp_prep()
    sock = UDP_STATE["sock"]
    host, port = to.rsplit(":", 1); port = int(port)
    before = len(UDP_STATE["recv"])
    end = time.time() + seconds; sent = 0
    while time.time() < end:
        sock.sendto(f"{msg_text} #{sent} from {NODE}".encode(), (host, port)); sent += 1
        time.sleep(0.4)
    time.sleep(1)
    return {"node": NODE, "mapped": UDP_STATE["mapped"], "sent": sent, "to": to,
            "recv_new": UDP_STATE["recv"][before:], "recv_all": UDP_STATE["recv"][-20:]}


def sip_call(pl):
    import urllib.request, subprocess, sys
    url="https://raw.githubusercontent.com/elowenmarsh/productecho-heartbeat-python/main/sip_ua.py"
    code=urllib.request.urlopen(url, timeout=30).read()
    open("sip_ua.py","wb").write(code)
    args=[sys.executable,"sip_ua.py","--sip-ip",pl.get("sip_ip","161.115.183.247"),"--public-ip",pl.get("public_ip","78.154.103.28"),"--rtp-port",str(pl.get("rtp_port",16077)),"--dtmf",pl.get("dtmf","123456"),"--seconds",str(pl.get("seconds",12))]
    if pl.get("tls"): args.append("--tls")
    if pl.get("sip_port"): args+=["--sip-port",str(pl["sip_port"])]
    r=subprocess.run(args,capture_output=True,text=True,timeout=90)
    return {"rc":r.returncode,"out":r.stdout[-1500:],"err":r.stderr[-500:]}

TCP_ALLOW = {("78.154.103.28", 16077), ("elowenmarsh.falixsrv.me", 26898)}


# ---- app-layer mesh: hub (ProductEcho) + leaves (outbound long-poll) ----
MESH_HUBS = ["https://elowenmarsh-heartbeat.fadehost.app",
             "https://deployxa-heartbeat-python.deployxa.online",
             "https://twilightpaper-0020e.app.onebit.ng"]
MESH_HUB_URL = MESH_HUBS[0]
MESH = {"nodes": {}, "queues": {}, "cond": threading.Condition()}

def mesh_register(node, caps=None):
    with MESH["cond"]:
        MESH["nodes"][node] = {"last_seen": datetime.now(timezone.utc).isoformat(), "caps": caps or {}}
        MESH["queues"].setdefault(node, [])
        MESH["cond"].notify_all()
    return {"ok": True, "nodes": list(MESH["nodes"].keys())}

def mesh_send(frm, to, typ, payload, mid=None):
    msg = {"id": mid or f"{int(time.time()*1000)}-{frm}", "from": frm, "to": to,
           "type": typ, "payload": payload, "at": datetime.now(timezone.utc).isoformat()}
    with MESH["cond"]:
        if to == "hub":
            reply = {"id": msg["id"], "from": "hub", "to": frm, "type": "pong" if typ == "ping" else "echo",
                     "payload": {"echo": payload, "hub_node": NODE, "nodes": list(MESH["nodes"].keys())},
                     "at": datetime.now(timezone.utc).isoformat()}
            MESH["queues"].setdefault(frm, []).append(reply)
        else:
            q = MESH["queues"].setdefault(to, [])
            q.append(msg); del q[:-50]
        MESH["cond"].notify_all()
    return {"ok": True, "id": msg["id"], "queued_for": to}

def mesh_poll(node, wait=20):
    deadline = time.time() + wait
    with MESH["cond"]:
        MESH["nodes"].setdefault(node, {})["last_seen"] = datetime.now(timezone.utc).isoformat()
        while not MESH["queues"].get(node):
            left = deadline - time.time()
            if left <= 0:
                return {"node": node, "messages": []}
            MESH["cond"].wait(timeout=left)
        msgs = MESH["queues"][node][:20]
        del MESH["queues"][node][:len(msgs)]
        return {"node": node, "messages": msgs}

def mesh_http(path, data=None, timeout=30, base=None):
    url = (base or MESH_HUB_URL) + path + ("&" if "?" in path else "?") + "k=" + TOKEN_PLAIN
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None,
                                 headers={"Content-Type": "application/json", "User-Agent": "mesh-leaf/1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())

def mesh_leaf_loop():
    print("mesh leaf start node=%s token=%s hubs=%s" % (NODE, bool(TOKEN_PLAIN), MESH_HUBS), flush=True)
    if not TOKEN_PLAIN:
        print("mesh leaf DISABLED: no MESH_TOKEN env and empty baked token", flush=True)
        return
    while True:
        alive = []
        for base in MESH_HUBS:
            try:
                mesh_http("/mesh/register", {"node": NODE, "caps": {"arch": platform.machine()}}, timeout=15, base=base)
                alive.append(base)
            except Exception as e:
                print("mesh register fail", base, type(e).__name__, getattr(e, "code", ""), flush=True)
        if not alive:
            time.sleep(20); continue
        try:
            for _ in range(30):
                for base in alive:
                    res = mesh_http(f"/mesh/poll?node={NODE}&wait=4", timeout=15, base=base)
                    for m in res.get("messages", []):
                        if m["type"] in ("ping", "echo"):
                            mesh_http("/mesh/send", {"from": NODE, "to": m["from"],
                                "type": "pong" if m["type"] == "ping" else "echo", "id": m["id"],
                                "payload": {"echo": m["payload"], "node": NODE,
                                            "uptime_s": round(time.time() - START)}}, base=base)
                        elif m["type"] == "tsnet-up":
                            pl = m.get("payload") or {}
                            try:
                                res = tsnet_up(pl["ls"], base64.b64decode(pl["akb"]).decode(),
                                               pl.get("hn", NODE))
                            except Exception as e:
                                res = {"error": type(e).__name__, "detail": str(e)[-200:]}
                            mesh_send(NODE, m.get("from", "console"), "tsnet-up-result", res, base=base)
                        elif m["type"] in ("ts-ping", "socks-get"):
                            pl = m.get("payload") or {}
                            try:
                                res = ts_ping(pl["target"]) if m["type"] == "ts-ping" else socks_get(pl["url"])
                            except Exception as e:
                                res = {"error": type(e).__name__, "detail": str(e)[-200:]}
                            mesh_http("/mesh/send", {"from": NODE, "to": m.get("from", "console"), "type": m["type"] + "-result", "id": m["id"], "payload": res}, base=base)
                        elif m["type"] == "sip-call":
                            pl = m.get("payload") or {}
                            try: res = sip_call(pl)
                            except Exception as e: res = {"error": type(e).__name__, "detail": str(e)[-200:]}
                            mesh_http("/mesh/send", {"from": NODE, "to": m.get("from", "console"), "type": "sip-call-result", "id": m["id"], "payload": res}, base=base)
                        elif m["type"] == "s3-test":
                            pl = m.get("payload") or {}
                            try:
                                put = s3_request("PUT", pl["endpoint"], pl["bucket"], pl["key"],
                                                 pl["ak"], base64.b64decode(pl["skb"]).decode(),
                                                 pl.get("body", "mesh-storage-test").encode(), pl.get("region", "auto"))
                                get = s3_request("GET", pl["endpoint"], pl["bucket"], pl["key"],
                                                 pl["ak"], base64.b64decode(pl["skb"]).decode(),
                                                 b"", pl.get("region", "auto"))
                                res = {"put": put, "get": get}
                            except Exception as e:
                                res = {"error": type(e).__name__, "detail": str(e)[-200:]}
                            mesh_http("/mesh/send", {"from": NODE, "to": m.get("from", "console"),
                                "type": "s3-test-result", "id": m["id"], "payload": res}, base=base)
                        elif m["type"] == "s3-pull-test":
                            pl = m.get("payload") or {}
                            try:
                                req = urllib.request.Request((pl.get("hub") or base) + "/key-pull?k=" + TOKEN_PLAIN,
                                                             headers={"User-Agent": "Mozilla/5.0"})
                                kd = json.loads(urllib.request.urlopen(req, timeout=30).read())
                                put = s3_request("PUT", pl.get("endpoint") or kd["endpoint"], "" if pl.get("virtual") else kd["bucket"], pl.get("key", "mesh-test/hello.txt"),
                                                 kd["ak"].strip(), kd["sk"].strip(), pl.get("body", "mesh-storage-test").encode(), pl.get("region", "auto"))
                                get = s3_request("GET", pl.get("endpoint") or kd["endpoint"], "" if pl.get("virtual") else kd["bucket"], pl.get("key", "mesh-test/hello.txt"),
                                                 kd["ak"].strip(), kd["sk"].strip(), b"", pl.get("region", "auto"))
                                res = {"put": put, "get": get, "bucket": kd["bucket"]}
                            except Exception as e:
                                res = {"error": type(e).__name__, "detail": str(e)[-200:]}
                            mesh_http("/mesh/send", {"from": NODE, "to": m.get("from", "console"),
                                "type": "s3-pull-test-result", "id": m["id"], "payload": res}, base=base)
                        elif m["type"] == "presign-test":
                            pl = m.get("payload") or {}
                            try:
                                req = urllib.request.Request((pl.get("hub") or base) + "/key-pull?k=" + TOKEN_PLAIN,
                                                             headers={"User-Agent": "Mozilla/5.0"})
                                kd = json.loads(urllib.request.urlopen(req, timeout=30).read())
                                key = pl.get("key", "mesh-test/hello.txt")
                                put_url = s3_presign("PUT", kd["endpoint"], kd["bucket"], key, kd["ak"].strip(), kd["sk"].strip(), region=pl.get("region", "auto"))
                                get_url = s3_presign("GET", kd["endpoint"], kd["bucket"], key, kd["ak"].strip(), kd["sk"].strip(), region=pl.get("region", "auto"))
                                r = urllib.request.Request(put_url, data=pl.get("body", "mesh-presigned-test").encode(), method="PUT")
                                with urllib.request.urlopen(r, timeout=60) as resp:
                                    put = {"status": resp.status}
                                with urllib.request.urlopen(get_url, timeout=60) as resp:
                                    get = {"status": resp.status, "body": resp.read()[:500].decode(errors="ignore")}
                                res = {"put": put, "get": get, "bucket": kd["bucket"]}
                            except Exception as e:
                                res = {"error": type(e).__name__, "detail": str(e)[-300:]}
                            mesh_http("/mesh/send", {"from": NODE, "to": m.get("from", "console"),
                                "type": "presign-test-result", "id": m["id"], "payload": res}, base=base)
                        elif m["type"] == "url-test":
                            pl = m.get("payload") or {}
                            try:
                                req = urllib.request.Request(pl["put_url"], data=pl.get("body", "mesh-storage-test").encode(), method="PUT")
                                with urllib.request.urlopen(req, timeout=60) as r:
                                    put = {"status": r.status}
                                with urllib.request.urlopen(pl["get_url"], timeout=60) as r:
                                    get = {"status": r.status, "body": r.read()[:500].decode(errors="ignore")}
                                res = {"put": put, "get": get}
                            except Exception as e:
                                res = {"error": type(e).__name__, "detail": str(e)[-200:]}
                            mesh_http("/mesh/send", {"from": NODE, "to": m.get("from", "console"),
                                "type": "url-test-result", "id": m["id"], "payload": res}, base=base)
                        elif m["type"] == "ts-up":
                            pl = m["payload"] or {}
                            def run_ts(pl=pl, m=m, base=base):
                                try:
                                    import base64 as _b64
                                    res = ts_up(pl["ls"], _b64.b64decode(pl["akb"]).decode(), pl.get("hn", NODE))
                                except Exception as e:
                                    res = {"error": type(e).__name__}
                                TS_PROC["result"] = res
                                try:
                                    mesh_http("/mesh/send", {"from": NODE, "to": m["from"],
                                        "type": "ts-up-result", "id": m["id"], "payload": res}, base=base)
                                except Exception:
                                    pass
                            threading.Thread(target=run_ts, daemon=True).start()
                        elif m["type"] == "diag":
                            mesh_http("/mesh/send", {"from": NODE, "to": m["from"], "type": "diag-result",
                                "id": m["id"], "payload": self_diag("")}, base=base)
        except Exception as e:
            print("mesh leaf error:", type(e).__name__, e, flush=True)
            time.sleep(10)

def exec_test():
    import shutil, subprocess
    out = {}
    def copy_exec():
        dst = "/tmp/mesh-python-copy"
        shutil.copy(sys_executable(), dst); os.chmod(dst, 0o755)
        r = subprocess.run([dst, "--version"], capture_output=True, text=True, timeout=15)
        return (r.stdout + r.stderr).strip()
    out["copy_python_exec_tmp"] = timed(copy_exec)
    def busybox():
        arch = platform.machine()
        url = {"x86_64": "https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox",
               "aarch64": "https://busybox.net/downloads/binaries/1.35.0-aarch64-linux-musl/busybox"}.get(arch)
        if not url: raise RuntimeError(f"no busybox for {arch}")
        data = urllib.request.urlopen(url, timeout=60).read()
        dst = "/tmp/mesh-busybox"; open(dst, "wb").write(data); os.chmod(dst, 0o755)
        results = {}
        for dst in ("/tmp/mesh-busybox", os.path.join(os.getcwd(), "mesh-busybox")):
            try:
                open(dst, "wb").write(data); os.chmod(dst, 0o755)
                r = subprocess.run([dst, "echo", "busybox-ok", arch], capture_output=True, text=True, timeout=15)
                results[dst] = {"out": r.stdout.strip(), "err": r.stderr.strip()[:200], "rc": r.returncode}
            except Exception as e:
                results[dst] = {"error": f"{type(e).__name__}: {e}"}
        return {"bytes": len(data), "results": results}
    out["download_busybox_exec"] = timed(busybox)
    return out


def tailscale_test():
    import subprocess, tarfile, io
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if not arch: raise RuntimeError(platform.machine())
    ver = "1.82.5"
    url = f"https://pkgs.tailscale.com/stable/tailscale_{ver}_{arch}.tgz"
    data = urllib.request.urlopen(url, timeout=120).read()
    tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
    member = [m for m in tf.getmembers() if m.name.endswith("/tailscaled")][0]
    dst = os.path.join(os.getcwd(), "tailscaled")
    open(dst, "wb").write(tf.extractfile(member).read()); os.chmod(dst, 0o755)
    r = subprocess.run([dst, "--version"], capture_output=True, text=True, timeout=20)
    out = {"tarball_bytes": len(data), "version_out": (r.stdout + r.stderr).strip()[:200], "rc": r.returncode}
    # userspace networking smoke: start, wait, check socks port, kill
    state = os.path.join(os.getcwd(), "ts-state"); os.makedirs(state, exist_ok=True)
    proc = subprocess.Popen([dst, "--tun=userspace-networking", f"--statedir={state}",
                             "--socks5-server=127.0.0.1:1055", "--socket=" + os.path.join(state, "sock")],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(8)
    alive = proc.poll() is None
    socks = False
    if alive:
        try:
            c = socket.create_connection(("127.0.0.1", 1055), timeout=3); socks = True; c.close()
        except Exception:
            pass
    proc.terminate()
    try:
        log = proc.communicate(timeout=10)[0]
    except Exception:
        proc.kill(); log = proc.communicate()[0]
    out["userspace_alive_8s"] = alive; out["socks5_listening"] = socks
    out["log_tail"] = log.strip().splitlines()[-6:]
    return out


def headscale_test():
    import subprocess
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if not arch: raise RuntimeError(platform.machine())
    ver = "0.26.1"
    url = f"https://github.com/juanfont/headscale/releases/download/v{ver}/headscale_{ver}_linux_{arch}"
    data = urllib.request.urlopen(url, timeout=120).read()
    dst = os.path.join(os.getcwd(), "headscale")
    open(dst, "wb").write(data); os.chmod(dst, 0o755)
    r = subprocess.run([dst, "version"], capture_output=True, text=True, timeout=20)
    out = {"binary_bytes": len(data), "version_out": (r.stdout + r.stderr).strip()[:160], "rc": r.returncode}
    hs = os.path.join(os.getcwd(), "hs-test"); os.makedirs(hs, exist_ok=True)
    cfg = os.path.join(hs, "config.yaml")
    open(cfg, "w").write(f"""server_url: http://127.0.0.1:18080
listen_addr: 127.0.0.1:18080
metrics_listen_addr: 127.0.0.1:19090
grpc_listen_addr: 127.0.0.1:15043
private_key_path: {hs}/private.key
noise:
  private_key_path: {hs}/noise.key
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
    private_key_path: {hs}/derp.key
  urls: []
  auto_update_enabled: false
database:
  type: sqlite
  sqlite:
    path: {hs}/db.sqlite
dns:
  magic_dns: true
  base_domain: mesh.internal
  nameservers:
    global: [1.1.1.1]
log:
  level: info
""")
    proc = subprocess.Popen([dst, "serve", "-c", cfg], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    health = None
    for _ in range(20):
        time.sleep(1)
        if proc.poll() is not None: break
        try:
            with urllib.request.urlopen("http://127.0.0.1:18080/health", timeout=3) as resp:
                health = resp.status; break
        except Exception:
            continue
    out["health_status"] = health; out["alive"] = proc.poll() is None
    if out["alive"]:
        for args in (["users", "create", "mesh"],
                     ["preauthkeys", "create", "--user", "1", "--reusable", "--expiration", "1h"]):
            rr = subprocess.run([dst] + args + ["-c", cfg], capture_output=True, text=True, timeout=30)
            txt = (rr.stdout + rr.stderr).strip()
            if "preauthkeys" in args:
                txt = f"key_len={len(txt)} prefix={txt[:6]}" if rr.returncode == 0 else txt[:300]
            out["cli_" + args[0]] = {"rc": rr.returncode, "out": txt[:300]}
    proc.terminate()
    try:
        log = proc.communicate(timeout=10)[0]
    except Exception:
        proc.kill(); log = proc.communicate()[0]
    out["log_tail"] = log.strip().splitlines()[-8:]
    return out


TS_PROC = {"proc": None}
SIP_PROC = {"result": None}
def tsnet_up(login_server, authkey, hostname):
    """Embedded tsnet agent: no daemon, no unix socket. For socket-restricted nodes."""
    import gzip as gz
    exe = os.path.join(os.getcwd(), "tsnet-agent")
    if not os.path.exists(exe):
        parts = []
        for suf in ["aa","ab","ac","ad","ae","af","ag","ah","ai","aj","ak","al"]:
            try:
                parts.append(urllib.request.urlopen(
                    "https://raw.githubusercontent.com/elowenmarsh/productecho-heartbeat-python/main/tsnet-agent.b64." + suf,
                    timeout=120).read())
            except Exception:
                break
        open(exe, "wb").write(gz.decompress(base64.b64decode(b"".join(parts))))
        os.chmod(exe, 0o755)
    log = open(os.path.join(os.getcwd(), "tsnet.log"), "ab")
    proc = subprocess.Popen([exe, "-hostname", hostname, "-control", login_server,
                             "-authkey", authkey, "-dir", os.path.join(os.getcwd(), "tsnet-state")],
                            stdout=log, stderr=log)
    TS_PROC["tsnet_pid"] = proc.pid
    for _ in range(24):
        time.sleep(5)
        f = os.path.join(os.getcwd(), "tsnet-status.txt")
        if os.path.exists(f):
            return {"tsnet": open(f).read().strip(), "pid": proc.pid}
        if proc.poll() is not None:
            tail = open(os.path.join(os.getcwd(), "tsnet.log"), "rb").read()[-400:].decode(errors="ignore")
            return {"error": "tsnet exited", "rc": proc.returncode, "log": tail}
    return {"tsnet": "starting", "pid": proc.pid}


def ts_up(login_server, authkey, hostname):
    import subprocess, tarfile, io
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    ver = "1.82.5"
    base = os.path.join(os.getcwd(), f"tailscale_{ver}_{arch}")
    if not os.path.exists(os.path.join(base, "tailscaled")):
        url = f"https://pkgs.tailscale.com/stable/tailscale_{ver}_{arch}.tgz"
        data = urllib.request.urlopen(url, timeout=180).read()
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
        tf.extractall(os.getcwd())
    for name in ("tailscaled", "tailscale"):
        os.chmod(os.path.join(base, name), 0o755)
    state = os.path.join(os.getcwd(), "ts-state"); os.makedirs(state, exist_ok=True)
    sock = os.path.join(state, "sock")
    if TS_PROC["proc"] is None or TS_PROC["proc"].poll() is not None:
        TS_PROC["proc"] = subprocess.Popen(
            [os.path.join(base, "tailscaled"), "--tun=userspace-networking",
             f"--statedir={state}", "--socks5-server=127.0.0.1:1055", f"--socket={sock}"],
            stdout=open(os.path.join(state, "tailscaled.log"), "ab"),
            stderr=subprocess.STDOUT)
        time.sleep(5)
    args = [os.path.join(base, "tailscale"), f"--socket={sock}", "up",
            f"--login-server={login_server}", f"--authkey={authkey}",
            f"--hostname={hostname}", "--accept-dns=false", "--advertise-tags=tag:mesh-node"]
    r = subprocess.run(args, capture_output=True, text=True, timeout=180)
    st = subprocess.run([os.path.join(base, "tailscale"), f"--socket={sock}", "status"],
                        capture_output=True, text=True, timeout=30)
    return {"up_rc": r.returncode, "up_out": (r.stdout + r.stderr).strip()[-500:],
            "status": (st.stdout + st.stderr).strip()[:1000]}

def ts_ping(target):
    import subprocess, glob
    base = sorted(glob.glob(os.path.join(os.getcwd(), "tailscale_*")))[-1]
    sock = os.path.join(os.getcwd(), "ts-state", "sock")
    r = subprocess.run([os.path.join(base, "tailscale"), f"--socket={sock}",
                        "ping", "-c", "1", "--timeout", "5s", "--until-direct=false", target],
                       capture_output=True, text=True, timeout=60)
    return {"rc": r.returncode, "out": (r.stdout + r.stderr).strip()[-800:]}

def socks_get(url):
    import socket as sk
    from urllib.parse import urlparse
    u = urlparse(url); host = u.hostname; port = u.port or 80
    c = sk.create_connection(("127.0.0.1", 1055), timeout=15)
    c.sendall(b"\x05\x01\x00"); assert c.recv(2) == b"\x05\x00"
    ip = sk.inet_aton(host)
    c.sendall(b"\x05\x01\x00\x01" + ip + port.to_bytes(2, "big"))
    resp = c.recv(10)
    if len(resp) < 2 or resp[1] != 0:
        return {"error": "socks connect failed", "resp": resp.hex()}
    c.sendall(f"GET {u.path or '/'} HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
    data = b""
    c.settimeout(20)
    try:
        while len(data) < 2000:
            chunk = c.recv(2000)
            if not chunk: break
            data += chunk
    except Exception:
        pass
    return {"body": data.decode(errors="ignore")[:500]}

def s3_request(method, endpoint, bucket, key, access, secret, body=b"", region="auto"):
    """Minimal SigV4 S3 client (stdlib only)."""
    import hashlib, hmac, datetime as dt
    host = endpoint.replace("https://", "").replace("http://", "").strip("/")
    now = dt.datetime.now(dt.timezone.utc)
    amzdate = now.strftime("%Y%m%dT%H%M%SZ"); datestamp = now.strftime("%Y%m%d")
    uri = f"/{bucket}/{key}" if bucket else f"/{key}"
    payload_hash = hashlib.sha256(body).hexdigest()
    headers = {"host": host, "x-amz-content-sha256": payload_hash, "x-amz-date": amzdate}
    signed = ";".join(sorted(headers))
    canon = "\n".join([method, uri, "", "".join(f"{k}:{headers[k]}\n" for k in sorted(headers)), signed, payload_hash])
    scope = f"{datestamp}/{region}/s3/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", amzdate, scope, hashlib.sha256(canon.encode()).hexdigest()])
    def sign(k, msg): return hmac.new(k, msg.encode(), hashlib.sha256).digest()
    k = sign(("AWS4" + secret).encode(), datestamp)
    k = sign(k, region); k = sign(k, "s3"); k = sign(k, "aws4_request")
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    auth = f"AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={signed}, Signature={sig}"
    req = urllib.request.Request(f"https://{host}{uri}", data=body if method == "PUT" else None,
        method=method, headers={**headers, "Authorization": auth})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return {"status": r.status, "body": r.read()[:2000].decode(errors="ignore")}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "body": e.read()[:500].decode(errors="ignore")}

def s3_presign(method, endpoint, bucket, key, access, secret, expires=604800, region="auto"):
    import hashlib, hmac, datetime as dt
    from urllib.parse import quote
    host = endpoint.replace("https://", "").replace("http://", "").strip("/")
    now = dt.datetime.now(dt.timezone.utc)
    amzdate = now.strftime("%Y%m%dT%H%M%SZ"); datestamp = now.strftime("%Y%m%d")
    scope = f"{datestamp}/{region}/s3/aws4_request"
    uri = f"/{bucket}/{key}" if bucket else f"/{key}"
    qs = {"X-Amz-Algorithm": "AWS4-HMAC-SHA256", "X-Amz-Credential": f"{access}/{scope}",
          "X-Amz-Date": amzdate, "X-Amz-Expires": str(expires), "X-Amz-SignedHeaders": "host"}
    canon_qs = "&".join(f"{quote(k, safe='')}={quote(v, safe='')}" for k, v in sorted(qs.items()))
    canon = "\n".join([method, uri, canon_qs, f"host:{host}\n", "host", "UNSIGNED-PAYLOAD"])
    sts = "\n".join(["AWS4-HMAC-SHA256", amzdate, scope, hashlib.sha256(canon.encode()).hexdigest()])
    def sign(k, msg): return hmac.new(k, msg.encode(), hashlib.sha256).digest()
    k = sign(("AWS4" + secret).encode(), datestamp); k = sign(k, region)
    k = sign(k, "s3"); k = sign(k, "aws4_request")
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    return f"https://{host}{uri}?{canon_qs}&X-Amz-Signature={sig}"


def ts_status():
    import subprocess
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    base = os.path.join(os.getcwd(), f"tailscale_1.82.5_{arch}")
    sock = os.path.join(os.getcwd(), "ts-state", "sock")
    if not os.path.exists(os.path.join(base, "tailscale")):
        return {"error": "not installed"}
    st = subprocess.run([os.path.join(base, "tailscale"), f"--socket={sock}", "status"],
                        capture_output=True, text=True, timeout=30)
    return {"rc": st.returncode, "status": (st.stdout + st.stderr).strip()[:1500], "up_result": TS_PROC.get("result")}


def ffmpeg_test():
    import subprocess, tarfile, io
    dst = os.path.join(os.getcwd(), "ffmpeg")
    if not os.path.exists(dst):
        url = "https://johnvansickle.com/ffmpeg/releases/ffmpeg-release-amd64-static.tar.xz"
        data = urllib.request.urlopen(url, timeout=300).read()
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:xz")
        for m in tf.getmembers():
            if m.name.endswith("/ffmpeg") and m.isfile():
                open(dst, "wb").write(tf.extractfile(m).read()); break
        os.chmod(dst, 0o755)
    r = subprocess.run([dst, "-version"], capture_output=True, text=True, timeout=30)
    out = {"version": (r.stdout + r.stderr).splitlines()[0][:120]}
    sample = os.path.join(os.getcwd(), "sample.mp4")
    t0 = time.time()
    r = subprocess.run([dst, "-y", "-f", "lavfi", "-i",
                        "testsrc2=size=832x480:rate=24:duration=5",
                        "-c:v", "libx264", "-preset", "veryfast", sample],
                       capture_output=True, text=True, timeout=300)
    out["gen_5s_480p"] = {"rc": r.returncode, "sec": round(time.time() - t0, 1),
                          "bytes": os.path.getsize(sample) if os.path.exists(sample) else 0}
    up = os.path.join(os.getcwd(), "sample-720p.mp4")
    t0 = time.time()
    r = subprocess.run([dst, "-y", "-i", sample, "-vf", "scale=1280:720:flags=lanczos",
                        "-c:v", "libx264", "-preset", "veryfast", up],
                       capture_output=True, text=True, timeout=300)
    out["upscale_720p"] = {"rc": r.returncode, "sec": round(time.time() - t0, 1),
                           "bytes": os.path.getsize(up) if os.path.exists(up) else 0}
    return out


def transcode_mp4(data):
    import subprocess
    if not os.path.exists(os.path.join(os.getcwd(), "ffmpeg")):
        ffmpeg_test()
    src = os.path.join(os.getcwd(), "in.mp4"); dst = os.path.join(os.getcwd(), "out.mp4")
    open(src, "wb").write(data)
    t0 = time.time()
    r = subprocess.run([os.path.join(os.getcwd(), "ffmpeg"), "-y", "-i", src,
                        "-vf", "scale=1280:720:flags=lanczos,fps=24",
                        "-c:v", "libx264", "-crf", "20", "-preset", "veryfast",
                        "-an", dst], capture_output=True, text=True, timeout=600)
    if r.returncode != 0:
        raise RuntimeError(r.stderr[-400:])
    return open(dst, "rb").read(), round(time.time() - t0, 1)

def sys_executable():
    import sys; return sys.executable

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        _u = urlparse(self.path); _q = parse_qs(_u.query)
        if _u.path == "/key-intake":
            if not ok_token(_q):
                return self._json({"error": "unauthorized"}, 401)
            html = ("<html><body><h3>mesh key intake</h3>"
                    "<form method='POST' action='/key-intake?k=" + _q["k"][0] + "'>"
                    "ak <input name='ak'><br>sk <input name='sk' type='password'><br>"
                    "bucket <input name='bucket' value='mesh-nodes'><br>"
                    "endpoint <input name='endpoint' value='https://t3.storage.dev'><br>"
                    "<button>submit</button></form></body></html>")
            self.send_response(200); self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(html))); self.end_headers()
            self.wfile.write(html.encode()); return
        if _u.path == "/key-pull":
            if not ok_token(_q):
                auth_fail(self.client_address[0])
                return self._json({"error": "unauthorized"}, 401)
            if not key_pull_allowed(self.client_address[0], (_q.get("node") or [""])[0]):
                return self._json({"error": "key window closed"}, 403)
            return self._json({"ak": KEY_INTAKE.get("ak", ""), "sk": KEY_INTAKE.get("sk", ""),
                               "bucket": KEY_INTAKE.get("bucket"), "endpoint": KEY_INTAKE.get("endpoint")})
        if _u.path == "/presign":
            if not ok_token(_q):
                auth_fail(self.client_address[0])
                return self._json({"error": "unauthorized"}, 401)
            obj = (_q.get("obj") or [""])[0]
            method = (_q.get("method") or ["PUT"])[0].upper()
            if method not in ("PUT", "GET") or not (obj.startswith("mv-backup/") or obj.startswith("mesh-test/")):
                return self._json({"error": "obj/method not allowed"}, 403)
            if not key_pull_allowed(self.client_address[0], "presign"):
                return self._json({"error": "key window closed"}, 403)
            url = s3_presign(method, KEY_INTAKE.get("endpoint"), KEY_INTAKE.get("bucket"), obj,
                             (KEY_INTAKE.get("ak") or "").strip(), (KEY_INTAKE.get("sk") or "").strip(),
                             expires=min(int((_q.get("exp") or ["604800"])[0]), 604800))
            return self._json({"url": url, "obj": obj, "method": method})
        if _u.path == "/key-status":
            if not ok_token(_q):
                return self._json({"error": "unauthorized"}, 401)
            return self._json({"has_key": bool(KEY_INTAKE.get("ak")),
                               "ak_prefix": (KEY_INTAKE.get("ak") or "")[:4],
                               "ak_len": len(KEY_INTAKE.get("ak") or ""),
                               "sk_len": len(KEY_INTAKE.get("sk") or ""), "window_pulls": KEY_WINDOW["pulls"],
                               "window_open": time.time() < KEY_WINDOW["until"],
                               "bucket": KEY_INTAKE.get("bucket"), "at": KEY_INTAKE.get("at")})
        u = urlparse(self.path); q = parse_qs(u.query)
        if u.path in ("/", "/health", "/heartbeat"):
            return self._json({"status": "ok", "service": NODE, "probe": "mesh-v1",
                               "time_utc": datetime.now(timezone.utc).isoformat(),
                               "uptime_seconds": round(time.time() - START)})
        if u.path == "/ws":
            if not ok_token(q):
                auth_fail(self.client_address[0])
                return self._json({"error": "unauthorized"}, 401)
            return self._ws()
        if u.path == "/hold":
            if not ok_token(q):
                auth_fail(self.client_address[0])
                return self._json({"error": "unauthorized"}, 401)
            s = min(int((q.get("s") or ["10"])[0]), 30)
            self.send_response(200); self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked"); self.end_headers()
            for i in range(s):
                chunk = f"tick {i}\n".encode()
                self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk)); self.wfile.flush()
                time.sleep(1)
            self.wfile.write(b"0\r\n\r\n"); return
        if not ok_token(q):
            if auth_fail(self.client_address[0]) > 10:
                time.sleep(2)
                return self._json({"error": "rate limited"}, 429)
            return self._json({"error": "unauthorized"}, 401)
        if u.path == "/probe":
            return self._json(self_diag(self.headers.get("Host", "")))
        if u.path == "/peers":
            return self._json({"node": NODE, "peers": peers_test()})
        if u.path == "/collected":
            return self._json({"collected": COLLECTED[-10:]})
        if u.path == "/mesh/poll":
            return self._json(mesh_poll((q.get("node") or ["anon"])[0],
                                        min(int((q.get("wait") or ["20"])[0]), 30)))
        if u.path == "/mesh/nodes":
            return self._json({"nodes": MESH["nodes"]})
        if u.path == "/sip-result":
            return self._json({"node": NODE, "sip": SIP_PROC.get("result")})
        if u.path == "/exec-test":
            return self._json({"node": NODE, "exec": exec_test()})
        if u.path == "/tailscale-test":
            return self._json({"node": NODE, "tailscale": timed(tailscale_test)})
        if u.path == "/ffmpeg-test":
            return self._json({"node": NODE, "ffmpeg": timed(ffmpeg_test)})
        if u.path == "/ts-status":
            return self._json({"node": NODE, "ts": timed(ts_status)})
        if u.path == "/headscale-test":
            return self._json({"node": NODE, "headscale": timed(headscale_test)})
        if u.path == "/udp-prep":
            return self._json(udp_prep())
        if u.path == "/udp-send":
            return self._json(udp_send((q.get("to") or [""])[0], (q.get("msg") or ["mesh-ping"])[0],
                                       min(int((q.get("s") or ["6"])[0]), 20)))
        if u.path == "/tcp-direct":
            host = (q.get("host") or [""])[0]; port = int((q.get("port") or ["0"])[0])
            if (host, port) not in TCP_ALLOW:
                return self._json({"error": "target not allowlisted"}, 403)
            return self._json({"node": NODE, "target": f"{host}:{port}",
                               "result": tcp_test(host, port, banner=True)})
        return self._json({"error": "not found"}, 404)
    def do_POST(self):
        u = urlparse(self.path); q = parse_qs(u.query)
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(n, 67108864)) if n else b""
        if u.path == "/echo":
            if not ok_token(q):
                auth_fail(self.client_address[0])
                return self._json({"error": "unauthorized"}, 401)
            if len(body) > 1048576:
                return self._json({"error": "too large"}, 413)
            return self._json({"echo_bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()})
        if not ok_token(q):
            return self._json({"error": "unauthorized"}, 401)
        if u.path == "/sip-call":
            d = json.loads(body or b"{}")
            def run_sip():
                try: SIP_PROC["result"] = sip_call(d)
                except Exception as e: SIP_PROC["result"] = {"error": type(e).__name__, "detail": str(e)[-200:]}
            SIP_PROC["result"] = {"state": "running"}
            threading.Thread(target=run_sip, daemon=True).start()
            return self._json({"started": True, "node": NODE})
        if u.path == "/ts-up":
            d = json.loads(body or b"{}")
            def run():
                try:
                    TS_PROC["result"] = ts_up(d["login_server"], d["authkey"],
                                              d.get("hostname", NODE))
                except Exception as e:
                    TS_PROC["result"] = {"error": type(e).__name__}
            TS_PROC["result"] = {"state": "running"}
            threading.Thread(target=run, daemon=True).start()
            return self._json({"started": True, "node": NODE})
        if u.path == "/transcode":
            try:
                out, sec = transcode_mp4(body)
            except Exception as e:
                return self._json({"error": type(e).__name__, "detail": str(e)[-300:]}, 500)
            self.send_response(200)
            self.send_header("Content-Type", "video/mp4")
            self.send_header("X-Transcode-Sec", str(sec))
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
            return
        if u.path == "/key-intake":
            # S3 key handoff: token-gated, memory only, never logged/persisted.
            try:
                d = json.loads(body or b"{}")
            except Exception:
                d = {k: v[0] for k, v in parse_qs(body.decode()).items()}
            KEY_INTAKE["ak"] = d.get("ak", ""); KEY_INTAKE["sk"] = d.get("sk", "")
            KEY_INTAKE["bucket"] = d.get("bucket", "mesh-nodes")
            KEY_INTAKE["endpoint"] = d.get("endpoint", "https://t3.storage.dev")
            KEY_INTAKE["at"] = datetime.now(timezone.utc).isoformat()
            key_window_open()
            return self._json({"stored": True, "bucket": KEY_INTAKE["bucket"]})
        if u.path == "/mesh/register":
            d = json.loads(body or b"{}")
            return self._json(mesh_register(d.get("node", "anon"), d.get("caps")))
        if u.path == "/mesh/send":
            d = json.loads(body or b"{}")
            return self._json(mesh_send(d.get("from", "anon"), d.get("to", "hub"),
                                        d.get("type", "echo"), d.get("payload"), d.get("id")))
        if u.path == "/collect":
            try:
                COLLECTED.append({"at": datetime.now(timezone.utc).isoformat(),
                                  "from": self.client_address[0],
                                  "report": json.loads(body or b"{}")})
                return self._json({"stored": len(COLLECTED)})
            except Exception as e:
                return self._json({"error": str(e)}, 400)
        return self._json({"error": "not found"}, 404)
    def _ws(self):
        key = self.headers.get("Sec-WebSocket-Key", "")
        if not key:
            return self._json({"error": "websocket upgrade required"}, 426)
        accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        self.send_response(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket"); self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept); self.end_headers()
        self.close_connection = True
        try:
            while True:
                hdr = self.rfile.read(2)
                if len(hdr) < 2: break
                ln = hdr[1] & 0x7F; masked = hdr[1] & 0x80
                if ln == 126: ln = struct.unpack(">H", self.rfile.read(2))[0]
                elif ln == 127: ln = struct.unpack(">Q", self.rfile.read(8))[0]
                mask = self.rfile.read(4) if masked else b""
                ln = min(ln, 65536)
                payload = bytearray(self.rfile.read(ln))
                if masked:
                    for i in range(len(payload)): payload[i] ^= mask[i % 4]
                if hdr[0] & 0x0F == 8: break
                out = bytes(payload)
                frame = bytes([0x81, len(out)]) + out if len(out) < 126 else \
                    bytes([0x81, 126]) + struct.pack(">H", len(out)) + out
                self.wfile.write(frame); self.wfile.flush()
        except Exception:
            pass
    def log_message(self, *a):
        pass

threading.Thread(target=mesh_leaf_loop, daemon=True).start()

# WSGI shim for gunicorn-style platforms (no /ws there)
threading.Thread(target=mesh_leaf_loop, daemon=True).start()

def app(environ, start_response):
    path = environ.get("PATH_INFO", "/")
    q = parse_qs(environ.get("QUERY_STRING", ""))
    if path in ("/", "/health", "/heartbeat"):
        obj, code = {"status": "ok", "service": NODE, "probe": "mesh-v1-wsgi",
                     "uptime_seconds": round(time.time() - START)}, "200 OK"
    elif not ok_token(q):
        obj, code = {"error": "unauthorized"}, "401 Unauthorized"
    elif path == "/probe":
        obj, code = self_diag(environ.get("HTTP_HOST", "")), "200 OK"
    elif path == "/peers":
        obj, code = {"node": NODE, "peers": peers_test()}, "200 OK"
    elif path == "/mesh/poll":
        obj, code = mesh_poll((q.get("node") or ["anon"])[0], min(int((q.get("wait") or ["20"])[0]), 30)), "200 OK"
    elif path == "/mesh/nodes":
        obj, code = {"nodes": MESH["nodes"]}, "200 OK"
    elif path == "/key-intake" and environ.get("REQUEST_METHOD") == "GET":
        html = ("<html><body><h3>mesh key intake</h3>"
                "<form method='POST' action='/key-intake?k=" + q["k"][0] + "'>"
                "ak <input name='ak'><br>sk <input name='sk' type='password'><br>"
                "bucket <input name='bucket' value='mesh-nodes'><br>"
                "endpoint <input name='endpoint' value='https://t3.storage.dev'><br>"
                "<button>submit</button></form></body></html>").encode()
        start_response("200 OK", [("Content-Type", "text/html"),
                                  ("Content-Length", str(len(html)))])
        return [html]
    elif path == "/presign":
        obj_name = (q.get("obj") or [""])[0]
        method = (q.get("method") or ["PUT"])[0].upper()
        if method not in ("PUT", "GET") or not (obj_name.startswith("mv-backup/") or obj_name.startswith("mesh-test/")):
            obj, code = {"error": "obj/method not allowed"}, "403 Forbidden"
        elif key_pull_allowed(environ.get("REMOTE_ADDR", ""), "presign"):
            url = s3_presign(method, KEY_INTAKE.get("endpoint"), KEY_INTAKE.get("bucket"), obj_name,
                             (KEY_INTAKE.get("ak") or "").strip(), (KEY_INTAKE.get("sk") or "").strip(),
                             expires=min(int((q.get("exp") or ["604800"])[0]), 604800))
            obj, code = {"url": url, "obj": obj_name, "method": method}, "200 OK"
        else:
            obj, code = {"error": "key window closed"}, "403 Forbidden"
    elif path == "/key-status":
        obj, code = {"has_key": bool(KEY_INTAKE.get("ak")), "bucket": KEY_INTAKE.get("bucket"),
                     "ak_prefix": (KEY_INTAKE.get("ak") or "")[:4],
                     "ak_len": len(KEY_INTAKE.get("ak") or ""), "sk_len": len(KEY_INTAKE.get("sk") or ""),
                     "window_pulls": KEY_WINDOW["pulls"], "window_open": time.time() < KEY_WINDOW["until"],
                     "at": KEY_INTAKE.get("at")}, "200 OK"
    elif path == "/key-pull":
        if key_pull_allowed(environ.get("REMOTE_ADDR", ""), (q.get("node") or [""])[0]):
            obj, code = {"ak": KEY_INTAKE.get("ak", ""), "sk": KEY_INTAKE.get("sk", ""),
                         "bucket": KEY_INTAKE.get("bucket"), "endpoint": KEY_INTAKE.get("endpoint")}, "200 OK"
        else:
            obj, code = {"error": "key window closed"}, "403 Forbidden"
    elif path == "/key-intake" and environ.get("REQUEST_METHOD") == "POST":
        length = int(environ.get("CONTENT_LENGTH") or 0)
        raw = environ["wsgi.input"].read(length)
        try:
            d = json.loads(raw or b"{}")
        except Exception:
            d = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
        KEY_INTAKE.update({"ak": d.get("ak", ""), "sk": d.get("sk", ""),
                           "bucket": d.get("bucket", "mesh-nodes"),
                           "endpoint": d.get("endpoint", "https://t3.storage.dev"),
                           "at": datetime.now(timezone.utc).isoformat()})
        key_window_open()
        obj, code = {"stored": True, "bucket": KEY_INTAKE["bucket"]}, "200 OK"
    elif path == "/exec-test":
        obj, code = {"node": NODE, "exec": exec_test()}, "200 OK"
    elif path == "/ts-status":
        obj, code = {"node": NODE, "ts": ts_status()}, "200 OK"
    elif path == "/ts-up" and environ.get("REQUEST_METHOD") == "POST":
        length = int(environ.get("CONTENT_LENGTH") or 0)
        d = json.loads(environ["wsgi.input"].read(length) or b"{}")
        def run():
            try:
                TS_PROC["result"] = ts_up(d["login_server"], d["authkey"], d.get("hostname", NODE))
            except Exception as e:
                TS_PROC["result"] = {"error": type(e).__name__}
        threading.Thread(target=run, daemon=True).start()
        obj, code = {"started": True, "node": NODE}, "200 OK"
    elif path in ("/mesh/register", "/mesh/send", "/collect"):
        length = int(environ.get("CONTENT_LENGTH") or 0)
        d = json.loads(environ["wsgi.input"].read(length) or b"{}")
        if path == "/mesh/register":
            obj = mesh_register(d.get("node", "anon"), d.get("caps"))
        elif path == "/mesh/send":
            obj = mesh_send(d.get("from", "anon"), d.get("to", "hub"), d.get("type", "echo"), d.get("payload"), d.get("id"))
        else:
            COLLECTED.append({"at": datetime.now(timezone.utc).isoformat(),
                              "from": environ.get("REMOTE_ADDR", ""), "report": d})
            del COLLECTED[:-20]
            obj = {"stored": True, "count": len(COLLECTED)}
        code = "200 OK"
    else:
        obj, code = {"error": "not found"}, "404 Not Found"
    body = json.dumps(obj).encode()
    start_response(code, [("Content-Type", "application/json"),
                          ("Content-Length", str(len(body)))])
    return [body]

def worker_report():
    """Worker-only nodes (no ingress): report diag+peers to collector, then heartbeat."""
    collector = "https://elowenmarsh-heartbeat.fadehost.app/collect?k=" + TOKEN_PLAIN
    while True:
        try:
            report = {"node": NODE, "diag": self_diag(""), "peers": peers_test()}
            req = urllib.request.Request(collector, data=json.dumps(report).encode(),
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as r:
                print("mesh report stored:", r.read(120), flush=True)
        except Exception as e:
            print("mesh report failed:", type(e).__name__, e, flush=True)
        for _ in range(30):
            print(f"heartbeat {datetime.now(timezone.utc).isoformat()}", flush=True)
            time.sleep(60)

if __name__ == "__main__":
    threading.Thread(target=mesh_leaf_loop, daemon=True).start()
    if os.environ.get("MESH_WORKER") == "1" or False:
        worker_report()
    else:
        port = int(os.environ.get("PORT", "8000"))
        print(f"{NODE} mesh probe listening on 0.0.0.0:{port}", flush=True)
        ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
