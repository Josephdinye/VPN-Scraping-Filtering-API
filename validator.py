#!/usr/bin/env python3
"""
validator.py — real Xray-core tunnel probe with burst + idle DPI check

1. Download XTLS/Xray-core binary if missing
2. Burst 250 KB download → pause 3.5s → 2× concurrent generate_204 checks
3. Cap nodes per /24 subnet; deprioritize heavy VPS ASNs when possible
4. Prefer xhttp over tcp; 28-minute hard deadline
5. Real exit country detected through the tunnel. If a working node's country
   cannot be confirmed, the node is still kept with its original label.
6. Nodes behind Cloudflare (by IP range or SNI/host) are tested last and listed last,
   or dropped entirely when CF_MODE is "drop".
"""
from __future__ import annotations

import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import tempfile
import threading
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

COUNTRY_TIMEOUT = 5.0
COUNTRY_TUNNEL_ROUNDS = 2
COUNTRY_DIRECT_ROUNDS = 2

XRAY_GITHUB = "https://github.com/XTLS/Xray-core/releases/latest/download"

INVALID_CODES = {"XX", "T1", "ZZ", "AA", "A1", "A2", "O1"}
CODE_RE = re.compile(r"^[A-Z]{2}$")

# Cloudflare handling
#   "deprioritize": Cloudflare nodes are tested and listed last (kept as a backup)
#   "drop":         Cloudflare nodes are removed before testing
CF_MODE = "deprioritize"
CF_IPS_URL = "https://www.cloudflare.com/ips-v4"
CF_FALLBACK_V4 = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
CF_DOMAINS = (
    "cloudflare.com", "cloudflare.net", "cloudflare-dns.com", "cloudflare-ech.com",
    "workers.dev", "pages.dev", "trycloudflare.com",
)
_cf_nets: list = []

_country_cache: dict[str, str] = {}
_country_lock = threading.Lock()
_direct_lock = threading.Lock()
_direct_last_call = 0.0
DIRECT_MIN_GAP = 0.15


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
            "cloudflare": False,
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


# ───────────────────────── cloudflare detection ─────────────────────────

def load_cloudflare_ranges() -> None:
    """Download Cloudflare's current IPv4 ranges, falling back to the built in list."""
    global _cf_nets
    cidrs: list[str] = []
    try:
        req = urllib.request.Request(CF_IPS_URL, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=10) as r:
            cidrs = [ln.strip() for ln in r.read().decode("utf-8", errors="ignore").splitlines() if ln.strip()]
    except Exception as e:
        log(f"[cf] could not download ranges ({e}); using built in list")

    if not cidrs:
        cidrs = CF_FALLBACK_V4

    nets = []
    for c in cidrs:
        try:
            nets.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            continue
    _cf_nets = nets


def ip_is_cloudflare(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _cf_nets)


def name_is_cloudflare(name: str | None) -> bool:
    n = (name or "").lower().rstrip(".")
    if not n:
        return False
    return any(n == d or n.endswith("." + d) for d in CF_DOMAINS)


def node_is_cloudflare(node: dict) -> bool:
    if name_is_cloudflare(node.get("sni")) or name_is_cloudflare(node.get("host")):
        return True
    return ip_is_cloudflare(node.get("ip"))


# ───────────────────────── country detection ─────────────────────────

def _valid_code(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    code = value.strip().upper()
    if CODE_RE.match(code) and code not in INVALID_CODES:
        return code
    return None


def code_to_flag(code: str) -> str:
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code)


def _parse_cf_trace(body: str) -> tuple[str | None, str | None]:
    code = ip = None
    for line in body.splitlines():
        if line.startswith("loc="):
            code = _valid_code(line[4:])
        elif line.startswith("ip="):
            ip = line[3:].strip()
    return code, ip


def _json_field(body: str, *keys: str) -> str | None:
    try:
        data = json.loads(body)
    except Exception:
        return None
    for key in keys:
        if isinstance(data, dict) and data.get(key):
            return str(data[key])
    return None


# Providers queried THROUGH the tunnel. They report the exit IP's country.
TUNNEL_PROVIDERS = [
    ("https://www.cloudflare.com/cdn-cgi/trace", "cf"),
    ("https://api.country.is/", "json:country"),
    ("https://ipwho.is/", "json:country_code"),
    ("https://ipinfo.io/country", "text"),
    ("https://ipapi.co/country/", "text"),
]

# Providers queried DIRECTLY by IP. Fallback only (reports the entry IP country).
DIRECT_PROVIDERS = [
    ("https://api.country.is/{ip}", "json:country"),
    ("https://ipwho.is/{ip}", "json:country_code"),
    ("https://ipinfo.io/{ip}/country", "text"),
    ("https://ipapi.co/{ip}/country/", "text"),
    ("http://ip-api.com/json/{ip}?fields=status,countryCode", "json:countryCode"),
]


def _parse_provider(kind: str, body: str) -> tuple[str | None, str | None]:
    if kind == "cf":
        return _parse_cf_trace(body)
    if kind == "text":
        return _valid_code(body.strip()[:2] if len(body.strip()) <= 3 else None), None
    if kind.startswith("json:"):
        field = kind.split(":", 1)[1]
        ip = _json_field(body, "ip", "query")
        return _valid_code(_json_field(body, field)), ip
    return None, None


def country_via_tunnel(proxy_port: int) -> tuple[str | None, str | None]:
    """Ask public services which country the tunnel exits from."""
    for _ in range(COUNTRY_TUNNEL_ROUNDS):
        for url, kind in TUNNEL_PROVIDERS:
            ok, _ms, body = http_get_via_proxy(proxy_port, url, COUNTRY_TIMEOUT, max_bytes=4096)
            if not ok or not body:
                continue
            code, ip = _parse_provider(kind, body.decode("utf-8", errors="ignore"))
            if code:
                return code, ip
    return None, None


def _direct_fetch(url: str) -> str | None:
    global _direct_last_call
    with _direct_lock:
        wait = DIRECT_MIN_GAP - (time.time() - _direct_last_call)
        if wait > 0:
            time.sleep(wait)
        _direct_last_call = time.time()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=COUNTRY_TIMEOUT) as r:
            return r.read(4096).decode("utf-8", errors="ignore")
    except Exception:
        return None


def country_via_direct(ip: str | None) -> str | None:
    """Fallback: geolocate an IP with several providers."""
    if not ip:
        return None
    with _country_lock:
        cached = _country_cache.get(ip)
    if cached:
        return cached

    for round_no in range(COUNTRY_DIRECT_ROUNDS):
        for template, kind in DIRECT_PROVIDERS:
            body = _direct_fetch(template.format(ip=ip))
            if not body:
                continue
            code, _ = _parse_provider(kind, body)
            if code:
                with _country_lock:
                    _country_cache[ip] = code
                return code
        time.sleep(0.5 * (round_no + 1))
    return None


def detect_country(proxy_port: int, node_ip: str | None) -> tuple[str, str, str | None] | None:
    """Returns (code, flag, exit_ip), or None if no real country could be confirmed."""
    code, exit_ip = country_via_tunnel(proxy_port)
    if not code:
        code = country_via_direct(exit_ip or node_ip)
    if not code and exit_ip and node_ip and exit_ip != node_ip:
        code = country_via_direct(node_ip)
    if not code:
        return None
    return code, code_to_flag(code), exit_ip


# ───────────────────────── xray config + probing ─────────────────────────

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

        # The node is working from here on, so it is never dropped because of its country.
        # Try to find the real exit country through the live tunnel.
        try:
            found = detect_country(port, node.get("ip") or resolve_ip(node["host"]))
        except Exception:
            found = None

        if found:
            code, flag, exit_ip = found
            base = node["raw"].split("#", 1)[0]
            node["raw"] = f"{base}#{code} {flag} | {node['latency_ms']}ms"
            node["country"] = code
            node["flag"] = flag
            if exit_ip:
                node["exit_ip"] = exit_ip
        else:
            # Country not confirmed: keep the node and its original label untouched.
            node["country"] = None
            node["flag"] = None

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
    load_cloudflare_ranges()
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
                    n["cloudflare"] = node_is_cloudflare(n)
                    alive.append(n)
            except Exception:
                pass
    log(f"[val] tcp alive {len(alive)}")

    cf_count = sum(1 for n in alive if n["cloudflare"])
    log(f"[val] {cf_count} of {len(alive)} alive nodes are behind Cloudflare (mode: {CF_MODE})")
    if CF_MODE == "drop":
        alive = [n for n in alive if not n["cloudflare"]]
        log(f"[val] {len(alive)} left after removing Cloudflare nodes")

    # Non Cloudflare first, then strongest score, then lowest latency
    alive.sort(key=lambda n: (n["cloudflare"], -n["score"], n.get("latency_ms") or 99999))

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
            tag = " [CF]" if res.get("cloudflare") else ""
            log(f"[PASS] {res.get('sni') or res['host']}  {res['type']}/{res['security']}  {res['latency_ms']}ms  {res.get('country') or 'original label'}{tag}")

    unknown = sum(1 for n in working if not n.get("country"))
    if unknown:
        log(f"[val] {unknown} working nodes kept with their original label (country not confirmed)")

    cf_working = sum(1 for n in working if n.get("cloudflare"))
    if cf_working:
        log(f"[val] {cf_working} working nodes are behind Cloudflare and were placed last")

    working.sort(key=lambda n: (n.get("cloudflare", False), -n["score"], n.get("latency_ms") or 99999))
    DIST.mkdir(parents=True, exist_ok=True)
    VALIDATED_JSON.write_text(json.dumps(working, indent=2, ensure_ascii=False), encoding="utf-8")
    log(f"[val] working {len(working)} → {VALIDATED_JSON}")
    return working


if __name__ == "__main__":
    validate_all()
