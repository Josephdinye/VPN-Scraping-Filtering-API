#!/usr/bin/env python3
import os
import re
import json
import html
import asyncio
import aiohttp
import urllib.parse

SOURCES = [
    "https://raw.githubusercontent.com/Josephdinye/Joseph-fastVPN/refs/heads/main/config1.txt",
    "https://raw.githubusercontent.com/Josephdinye/Joseph-fastVPN/refs/heads/main/configs.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
    "https://raw.githubusercontent.com/slxkware/Vless-list/refs/heads/main/White%20Vless.txt",
]

URI_PATTERN = re.compile(r"vless://[^\s#]+(?:#[^\r\n]*)?")


def rank_evasion(uri: str) -> int:
    low = uri.lower()
    if "security=reality" not in low and "security=tls" not in low:
        return -1
    if "security=reality" in low and "pbk=" not in low:
        return -1

    score = 100 if "security=reality" in low else 20
    if "type=xhttp" in low or "type=splithttp" in low:
        score += 50
    elif "type=ws" in low:
        score += 10
    elif "type=grpc" in low:
        score += 5

    if "xtls-rprx-vision" in low:
        score += 30
    if "fp=chrome" in low:
        score += 5
    if "mode=stream-one" in low:
        score += 10
    return score


def sanitize_uri(raw_line: str) -> str:
    clean = html.unescape(raw_line.strip())
    if "  #" in clean:
        clean = clean.split("  #", 1)[0].strip()

    try:
        parts = urllib.parse.urlsplit(clean)
        if not parts.hostname or not parts.username:
            return ""
        query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
        transport = query.get("type", [query.get("net", ["tcp"])[0]])[0].lower()

        if transport in ("xhttp", "splithttp"):
            if "extra" not in query:
                query["extra"] = [json.dumps({"xPaddingBytes": "100-500"}, separators=(",", ":"))]
            if "xPaddingBytes" not in query:
                query["xPaddingBytes"] = ["100-500"]
            rebuilt_qs = urllib.parse.urlencode({k: v[0] for k, v in query.items()})
            return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, rebuilt_qs, parts.fragment))

        return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, parts.fragment))
    except Exception:
        return ""


async def pull_feed(session: aiohttp.ClientSession, url: str) -> list[str]:
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
            body = await resp.text(errors="ignore")
            matches = URI_PATTERN.findall(body)
            print(f"[OK] {url} -> {len(matches)}")
            return matches
    except Exception as exc:
        print(f"[FAIL] {url}: {exc}")
        return []


async def run_scraper() -> list[str]:
    headers = {"User-Agent": "Mozilla/5.0"}
    async with aiohttp.ClientSession(headers=headers) as session:
        batches = await asyncio.gather(*(pull_feed(session, u) for u in SOURCES))

    cleaned = []
    for batch in batches:
        for item in batch:
            fixed = sanitize_uri(item)
            if fixed and rank_evasion(fixed) >= 0:
                cleaned.append(fixed)

    unique_nodes = list(dict.fromkeys(cleaned))
    unique_nodes.sort(key=rank_evasion, reverse=True)

    os.makedirs("raw", exist_ok=True)
    with open("raw/all.txt", "w", encoding="utf-8") as out:
        out.write("\n".join(unique_nodes))

    print(f"TOTAL FILTERED & SORTED RAW: {len(unique_nodes)}")
    return unique_nodes


if __name__ == "__main__":
    asyncio.run(run_scraper())
