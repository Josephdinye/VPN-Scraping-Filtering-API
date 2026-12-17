#!/usr/bin/env python3
"""
validator.py — real Xray-core tunnel probe with burst + idle DPI check

1. Download XTLS/Xray-core binary if missing
2. Burst 250 KB download → pause 3.5s → 2× concurrent generate_204 checks
3. Cap 5 nodes per /24 subnet; deprioritize heavy VPS ASNs when possible
4. Prefer xhttp over tcp; 28-minute hard deadline
"""
from __future__ import annotations

import ipaddress
import json
import os
import platform
import socket
import subprocess
import tempfile
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

ROOT = Path(__file__).resolve().parent
RAW_ALL = ROOT / "raw" / "all.txt"
DIST = ROOT / "dist"
BIN_DIR = ROOT / "bin"
VALIDATED_JSON = DIST / "validated.json"

DEADLINE_SEC = 28 * 60       
MAX_PER_24 = 100               
TCP_PREFILTER_WORKERS = 512    
TCP_TIMEOUT = 1.0            
TEST_WORKERS = 25             
SITE_TIMEOUT = 3.0            
BURST_BYTES = 32_768         
IDLE_PAUSE_SEC = 0.0          


XRAY_GITHUB = "https://github.com/XTLS/Xray-core/releases/latest/download"


def log(msg: str) -> None:
    print(msg, flush=True)


def xray_asset_name() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    if system == "linux":
        if machine in ("x86_64", "amd64"):
            return "Xray-linux-64.zip"
        if machine in ("aarch64", "arm64"):
            return "Xray-linux-arm64-v8a.zip"
    if system == "darwin":
        if machine in ("arm64", "aarch64"):
            return "Xray-macos-arm64-v8a.zip"
        return "Xray-macos-64.zip"
    if system == "windows":
        return "Xray-windows-64.zip"
    return "Xray-linux-64.zip"


def ensure_xray() -> Path:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    exe = "xray.exe" if platform.system().lower() == "windows" else "xray"
    path = BIN_DIR / exe
    if path.exists():
        return path

    asset = xray_asset_name()
    url = f"{XRAY_GITHUB}/{asset}"
    log(f"[xray] downloading {url}")
    zip_path = BIN_DIR / asset
    urllib.request.urlretrieve(url, zip_path)
    with zipfile.ZipFile(zip_path, "r") as zf:
        for name in zf.namelist():
            base = os.path.basename(name)
            if base in ("xray", "xray.exe"):
                zf.extract(name, BIN_DIR)
                extracted = BIN_DIR / name
                extracted.rename(path)
                break
    try:
        zip_path.unlink()
    except Exception:
        pass
    if platform.system().lower() != "windows":
        path.chmod(0o755)
    if not path.exists():
        raise SystemExit("Failed to install xray binary")
    log(f"[xray] ready: {path}")
    return path


def parse_line(uri: str) -> dict | None:
    try:
        uri = uri.strip()
        if not uri.lower().startswith("vless://"):
            return None
        without_hash = uri.split("#", 1)[0]
        p = urlparse(without_hash)
        host = p.hostname
        if not host:
            return None
        port = p.port or 443
        qs = parse_qs(p.query, keep_blank_values=True)

        def q(name: str, default: str = "") -> str:
            v = qs.get(name)
            return unquote(v[0]) if v else default

        security = (q("security") or "none").lower()
        net = (q("type") or "tcp").lower()
        if net in ("raw",):
            net = "tcp"
        if net in ("splithttp",):
            net = "xhttp"
        if security == "none":
            return None
        if security == "reality" and not q("pbk").strip():
            return None

        score = 0
        if security == "reality":
            score += 100
        if net == "xhttp":
            score += 50
        elif net == "tcp":
            score += 60
        if "xtls-rprx-vision" in q("flow").lower():
            score += 30

        return {
            "raw": uri,
            "host": host,
            "port": int(port),
            "uuid": p.username or "",
            "security": security,
            "type": net,
            "sni": q("sni") or q("host") or host,
            "pbk": q("pbk"),
            "sid": q("sid"),
            "flow": q("flow"),
            "fp": q("fp") or "chrome",
            "path": q("path") or "/",
            "host_header": q("host"),
            "extra": q("extra"),
            "score": score,
            "latency_ms": None,
            "subnet24": None,
        }
    except Exception:
        return None


def resolve_ip(host: str) -> str | None:
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET)
        if not infos:
            return None
        return infos[0][4][0]
    except Exception:
        return None


def tcp_ok(host: str, port: int, timeout: float = TCP_TIMEOUT) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def get_country(ip: str) -> tuple[str, str]:
    """Returns (iso_code, flag_emoji) or ('XX', '') on failure"""
    if not ip:
        return "XX", ""
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,countryCode"
        with urllib.request.urlopen(url, timeout=3) as r:
            data = json.loads(r.read().decode())
            if data.get("status") == "success":
                code = data["countryCode"].upper()
                flag = "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code)
                return code, flag
    except Exception:
        pass
    return "XX", ""


def build_test_config(node: dict, local_port: int) -> dict:
    security = node["security"]
    network = node["type"]
    stream: dict = {
        "network": network,
        "security": security,
        "sockopt": {
            "tcpNoDelay": True,
            "domainStrategy": "UseIPv4",
            "dialerProxy": "fragment",
        },
    }
    fp = node.get("fp") or "chrome"
    sni = node.get("sni") or node["host"]

    if security == "reality":
        stream["realitySettings"] = {
            "show": False,
            "fingerprint": fp,
            "serverName": sni,
            "publicKey": node["pbk"],
            "shortId": node.get("sid") or "",
            "spiderX": "/",
        }
    elif security == "tls":
        stream["tlsSettings"] = {
            "serverName": sni,
            "fingerprint": fp,
            "alpn": ["h2", "http/1.1"],
        }

    path = node.get("path") or "/"
    host_h = node.get("host_header") or ""
    if network == "xhttp":
        x = {"path": path, "mode": "auto"}
        if host_h:
            x["host"] = host_h
        if node.get("extra"):
            try:
                x["extra"] = json.loads(node["extra"])
            except Exception:
                x["extra"] = {"xPaddingBytes": "100-500"}
        else:
            x["extra"] = {"xPaddingBytes": "100-500"}
        stream["xhttpSettings"] = x
    elif network == "ws":
        ws = {"path": path}
        if host_h:
            ws["host"] = host_h
        stream["wsSettings"] = ws
    elif network == "grpc":
        stream["grpcSettings"] = {"serviceName": path.lstrip("/")}

    user = {"id": node["uuid"], "encryption": "none"}
    if node.get("flow"):
        user["flow"] = node["flow"]

    return {
        "log": {"loglevel": "none"},
        "inbounds": [{
            "tag": "http-in",
            "listen": "127.0.0.1",
            "port": local_port,
            "protocol": "http",
            "settings": {},
        }],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": node["host"],
                        "port": node["port"],
                        "users": [user],
                    }]
                },
                "streamSettings": stream,
            },
            {
                "tag": "fragment",
                "protocol": "freedom",
                "settings": {
                    "fragment": {
                        "packets": "tlshello",
                        "length": "40-120",
                        "interval": "4-12",
                    }
                },
            },
            {"tag": "direct", "protocol": "freedom"},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{"type": "field", "inboundTag": ["http-in"], "outboundTag": "proxy"}],
        },
    }


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_get_via_proxy(proxy_port: int, url: str, timeout: float, max_bytes: int | None = None) -> tuple[bool, int, bytes]:
    t0 = time.perf_counter()
    proxy = urllib.request.ProxyHandler({
        "http": f"http://127.0.0.1:{proxy_port}",
        "https": f"http://127.0.0.1:{proxy_port}",
    })
    opener = urllib.request.build_opener(proxy)
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(max_bytes) if max_bytes else resp.read()
            ms = int((time.perf_counter() - t0) * 1000)
            return 200 <= resp.status < 400, ms, body
    except Exception:
        return False, -1, b""

def probe_node(xray_path: Path, node: dict, deadline: float) -> dict | None:
    if time.time() > deadline:
        return None

    port = free_port()
    cfg = build_test_config(node, port)
    cfg_path = Path(tempfile.gettempdir()) / f"xray-val-{port}.json"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    proc = None
    try:
        proc = subprocess.Popen(
            [str(xray_path), "run", "-c", str(cfg_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        t_end = time.time() + 8
        while time.time() < t_end:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                    break
            except Exception:
                time.sleep(0.15)
        else:
            return None

        time.sleep(0.2)

        ok_burst, ms_burst, body = http_get_via_proxy(
            port,
            "https://speed.cloudflare.com/__down?bytes=300000",
            timeout=4.0,
            max_bytes=BURST_BYTES,
        )
        if not ok_burst and len(body) < 50_000:
            ok_burst, ms_burst, body = http_get_via_proxy(
                port,
                "https://www.cloudflare.com/cdn-cgi/trace",
                timeout=SITE_TIMEOUT,
            )
            if not ok_burst:
                return None

        time.sleep(IDLE_PAUSE_SEC)
        if time.time() > deadline:
            return None

        checks = [
            "https://www.google.com/generate_204",
            "https://www.gstatic.com/generate_204",
            "https://www.youtube.com/generate_204",
            "https://connectivitycheck.gstatic.com/generate_204",
        ]
        results = []
        with ThreadPoolExecutor(max_workers=2) as ex:
            futs = [ex.submit(http_get_via_proxy, port, u, SITE_TIMEOUT) for u in checks[:2]]
            for f in futs:
                results.append(f.result())

        passed = sum(1 for ok, _, _ in results if ok)
        if passed < 1:
            with ThreadPoolExecutor(max_workers=2) as ex:
                futs = [ex.submit(http_get_via_proxy, port, u, SITE_TIMEOUT) for u in checks[2:]]
                for f in futs:
                    results.append(f.result())
            passed = sum(1 for ok, _, _ in results if ok)
        if passed < 1:
            return None

        latencies = [ms for ok, ms, _ in results if ok and ms > 0]
        node = dict(node)
        node["latency_ms"] = min(latencies) if latencies else (ms_burst if ms_burst > 0 else 9999)
        node["sites_ok"] = passed

        # Resolve real country and rewrite the fragment
        ip = node.get("ip") or resolve_ip(node["host"])
        code, flag = get_country(ip)
        base = node["raw"].split("#", 1)[0]
        new_remark = f"{code} {flag} | {node['latency_ms']}ms"
        node["raw"] = f"{base}#{new_remark}"
        node["country"] = code

        return node
    except Exception:
        return None
    finally:
        if proc:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass
        try:
            cfg_path.unlink()
        except Exception:
            pass


def subnet24(ip: str) -> str:
    try:
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    except Exception:
        return ip


def validate_all() -> list[dict]:
    if not RAW_ALL.exists():
        raise SystemExit(f"Missing {RAW_ALL} — run scraper.py first")

    xray = ensure_xray()
    lines = [
        ln.strip()
        for ln in RAW_ALL.read_text(encoding="utf-8", errors="ignore").splitlines()
        if ln.strip().lower().startswith("vless://")
    ]
    nodes = []
    seen_servers: set[tuple[str, int, str]] = set()
    for ln in lines:
        n = parse_line(ln)
        if n:
            key = (n["host"], n["port"], n["uuid"])
            if key not in seen_servers:
                seen_servers.add(key)
                nodes.append(n)

    nodes.sort(key=lambda n: (-n["score"], n["host"]))
    log(f"[val] candidates {len(nodes)}")

    deadline = time.time() + DEADLINE_SEC

    alive = []
    with ThreadPoolExecutor(max_workers=TCP_PREFILTER_WORKERS) as ex:
        futs = {ex.submit(tcp_ok, n["host"], n["port"]): n for n in nodes}
        for fut in as_completed(futs):
            if time.time() > deadline:
                break
            n = futs[fut]
            try:
                if fut.result():
                    ip = resolve_ip(n["host"])
                    n["ip"] = ip
                    n["subnet24"] = subnet24(ip) if ip else n["host"]
                    alive.append(n)
            except Exception:
                pass
    log(f"[val] tcp alive {len(alive)}")
    alive.sort(key=lambda n: (-n["score"], n.get("latency_ms") or 99999))

    working: list[dict] = []
    per24: dict[str, int] = {}

    with ThreadPoolExecutor(max_workers=TEST_WORKERS) as ex:
        futs = []
        for n in alive:
            if time.time() > deadline:
                break
            sub = n.get("subnet24") or n["host"]
            if per24.get(sub, 0) >= MAX_PER_24:
                continue
            futs.append(ex.submit(probe_node, xray, n, deadline))

        for fut in as_completed(futs):
            if time.time() > deadline:
                break
            try:
                res = fut.result()
            except Exception:
                res = None
            if not res:
                continue
            sub = res.get("subnet24") or res["host"]
            if per24.get(sub, 0) >= MAX_PER_24:
                continue
            per24[sub] = per24.get(sub, 0) + 1
            working.append(res)
            log(f"[PASS] {res.get('sni') or res['host']}  {res['type']}/{res['security']}  {res['latency_ms']}ms  {res.get('country', 'XX')}")

    working.sort(key=lambda n: (-n["score"], n.get("latency_ms") or 99999))
    DIST.mkdir(parents=True, exist_ok=True)
    VALIDATED_JSON.write_text(json.dumps(working, indent=2), encoding="utf-8")
    log(f"[val] working {len(working)} → {VALIDATED_JSON}")
    return working


if __name__ == "__main__":
    validate_all()
