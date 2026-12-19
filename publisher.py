#!/usr/bin/env python3
"""
publisher.py — export validated nodes for apps + subscription clients
Nodes behind Cloudflare are always listed after the others.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
API = ROOT / "api"
VALIDATED = DIST / "validated.json"
WORKING_JSON = DIST / "working.json"
WORKING_TXT = DIST / "working.txt"
NODES_JSON = API / "nodes.json"

INVALID_CODES = {"XX", "T1", "ZZ", "AA", "A1", "A2", "O1"}
CODE_RE = re.compile(r"^[A-Z]{2}$")


def clean_country(node: dict) -> str | None:
    """Returns a valid 2 letter country code, or None when the country is unknown."""
    code = str(node.get("country") or "").strip().upper()
    if CODE_RE.match(code) and code not in INVALID_CODES:
        return code
    return None


def evasion_rank(raw: str) -> int:
    low = raw.lower()
    score = 0
    if "security=reality" in low:
        score += 50
    elif "security=tls" in low:
        score += 15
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
    return score


def publish() -> None:
    DIST.mkdir(parents=True, exist_ok=True)
    API.mkdir(parents=True, exist_ok=True)

    source_file = VALIDATED if VALIDATED.exists() else WORKING_JSON
    if not source_file.exists():
        raise SystemExit(f"Missing {VALIDATED} or {WORKING_JSON} — run validator.py first")

    nodes = json.loads(source_file.read_text(encoding="utf-8"))
    if not nodes:
        print("0 validated nodes — skipping overwrite to preserve existing dist/working.txt")
        return

    # Non Cloudflare first, then Reality + Vision + TCP, then lowest latency
    nodes.sort(key=lambda n: (
        bool(n.get("cloudflare")),
        -evasion_rank(n.get("raw", "")),
        n.get("latency_ms") or 9999,
    ))

    lines = []
    api_nodes = []
    unknown = 0
    cf_count = 0
    for n in nodes:
        raw = (n.get("raw") or "").strip()
        if not raw.lower().startswith("vless://"):
            continue
        # Keep full URI including #fragment display names with spaces
        clean_uri = raw.splitlines()[0].strip()
        code = clean_country(n)
        if not code:
            unknown += 1
        is_cf = bool(n.get("cloudflare"))
        if is_cf:
            cf_count += 1
        lines.append(clean_uri)
        api_nodes.append({
            "uri": clean_uri,
            "host": n.get("host"),
            "port": n.get("port"),
            "protocol": "vless",
            "security": n.get("security"),
            "transport": n.get("type"),
            "sni": n.get("sni"),
            "latency_ms": n.get("latency_ms"),
            "score": evasion_rank(clean_uri),
            "subnet24": n.get("subnet24"),
            "sites_ok": n.get("sites_ok"),
            "country": code,
            "flag": n.get("flag") if code else None,
            "exit_ip": n.get("exit_ip"),
            "cloudflare": is_cf,
        })

    if not lines:
        print("No valid vless:// lines — skipping overwrite")
        return

    if unknown:
        print(f"{unknown} nodes published with their original label (country not confirmed)")
    if cf_count:
        print(f"{cf_count} nodes are behind Cloudflare and were placed last")

    WORKING_TXT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    payload = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "count": len(api_nodes),
        "nodes": api_nodes,
    }
    NODES_JSON.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    (DIST / "all.txt").write_text(WORKING_TXT.read_text(encoding="utf-8"), encoding="utf-8")

    print(f"Published {len(lines)} nodes -> {WORKING_TXT} & {NODES_JSON}")


if __name__ == "__main__":
    publish()
