#!/usr/bin/env python3
"""
scraper.py — collect, filter, and rank vless:// links into raw/all.txt
for VPN-Scraping-Filtering-API
"""
from __future__ import annotations

import asyncio
import html
import json
import re
import urllib.parse
from pathlib import Path

import aiohttp

FEED_URLS = [
    "https://githubusercontent.com",
    "https://githubusercontent.com",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/secure/configs.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/protocols/vless.txt",
    "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
    "https://raw.githubusercontent.com/indelingDanil/MyAppVPN/proxylist/output/filtered.txt",
    "https://raw.githubusercontent.com/ninjastrikers/Nexus-nodes/main/configs/all.txt",
    "https://githubusercontent.com",
]

VLESS_RE = re.compile(r"vless://[^\s<>\"']+", re.IGNORECASE)

ROOT = Path(__file__).resolve().parent
RAW_DIR = ROOT / "raw"
RAW_ALL = RAW_DIR / "all.txt"

HEADERS = {
    "User-Agent": "JosephFastVPN-Scraper/1.0",
    "Accept": "text/plain,*/*",
}


def evasion_score(uri: str) -> int:
    low = uri.lower()
    if "security=reality" not in low and "security=tls" not in low:
        return -1
    if "security=reality" in low and "pbk=" not in low:
        return -1

    score = 50 if "security=reality" in low else 15
    if "flow=xtls-rprx-vision" in low:
        score += 35
    if "type=tcp" in low or "type=raw" in low:
        score += 25
    elif "type=xhttp" in low or "type=splithttp" in low:
        score += 10
    elif "type=ws" in low:
        score -= 15
    elif "type=grpc" in low:
        score -= 20

    if "fp=chrome" in low or "fp=firefox" in low:
        score += 5
    return score


def clean_uri(raw: str) -> str:
    line = html.unescape(raw.strip()).rstrip("),]};\"'")
    if "  #" in line:
        line = line.split("  #", 1)[0].strip()
    if not line.lower().startswith("vless://"):
        return ""

    try:
        parts = urllib.parse.urlsplit(line)
        if not parts.hostname or not parts.username:
            return ""
        qs = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
        net = qs.get("type", [qs.get("net", ["tcp"])[0]])[0].lower()

        if net in ("xhttp", "splithttp"):
            if "extra" not in qs:
                qs["extra"] = [json.dumps({"xPaddingBytes": "100-500"}, separators=(",", ":"))]
            rebuilt_qs = urllib.parse.urlencode({k: v[0] for k, v in qs.items()})
            return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, rebuilt_qs, parts.fragment))

        return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, parts.fragment))
    except Exception:
        return ""


async def fetch(url: str, session: aiohttp.ClientSession) -> list[str]:
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=30)) as r:
            if r.status != 200:
                print(f"[FAIL] {url} -> HTTP {r.status}")
                return []
            txt = await r.text(errors="ignore")
            cleaned = []
            for line in txt.splitlines():
                line = line.strip()
                if not line.lower().startswith("vless://"):
                    continue
                fixed = clean_uri(line)
                if fixed and evasion_score(fixed) >= 0:
                    cleaned.append(fixed)
            print(f"[OK] {url} -> {len(cleaned)}")
            return cleaned
    except Exception as e:
        print(f"[FAIL] {url}: {e}")
        return []


async def scrape_all() -> list[str]:
    RAW_DIR.mkdir(parents=True, exist_ok=True)

    timeout = aiohttp.ClientTimeout(total=45)
    connector = aiohttp.TCPConnector(limit=20, ssl=False)
    async with aiohttp.ClientSession(headers=HEADERS, timeout=timeout, connector=connector) as session:
        results = await asyncio.gather(*[fetch(u, session) for u in FEED_URLS])

    all_nodes: list[str] = []
    for lst in results:
        all_nodes.extend(lst)

    all_nodes = list(dict.fromkeys(all_nodes))
    all_nodes.sort(key=evasion_score, reverse=True)
    print(f"TOTAL FILTERED & RANKED RAW: {len(all_nodes)}")

    if all_nodes:
        RAW_ALL.write_text("\n".join(all_nodes) + "\n", encoding="utf-8")
        print(f"Wrote {RAW_ALL}")
    else:
        print("0 nodes collected — keeping previous raw/all.txt")
    return all_nodes


if __name__ == "__main__":
    asyncio.run(scrape_all())
