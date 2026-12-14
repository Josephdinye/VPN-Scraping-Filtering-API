#!/usr/bin/env python3
"""
publisher.py — export validated nodes for apps + subscription clients

1. Preserve URL params (including URL-encoded extra JSON padding)
2. Multi-format: dist/working.txt + api/nodes.json
3. Keep Reality/XHTTP-first sort order
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
API = ROOT / "api"
VALIDATED = DIST / "validated.json"
WORKING_TXT = DIST / "working.txt"
NODES_JSON = API / "nodes.json"


def publish() -> None:
    DIST.mkdir(parents=True, exist_ok=True)
    API.mkdir(parents=True, exist_ok=True)

    if not VALIDATED.exists():
        raise SystemExit(f"Missing {VALIDATED} — run validator.py first")

    nodes = json.loads(VALIDATED.read_text(encoding="utf-8"))
    # Already sorted by validator; keep order
    lines = []
    api_nodes = []
    for n in nodes:
        raw = n.get("raw") or ""
        if not raw.lower().startswith("vless://"):
            continue
        # Do not strip or re-encode — padding/extra must survive
        lines.append(raw.strip().split()[0])
        api_nodes.append({
            "uri": raw.strip().split()[0],
            "host": n.get("host"),
            "port": n.get("port"),
            "protocol": "vless",
            "security": n.get("security"),
            "transport": n.get("type"),
            "sni": n.get("sni"),
            "latency_ms": n.get("latency_ms"),
            "score": n.get("score"),
            "subnet24": n.get("subnet24"),
            "sites_ok": n.get("sites_ok"),
        })

    WORKING_TXT.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    payload = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "count": len(api_nodes),
        "nodes": api_nodes,
    }
    NODES_JSON.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    # Convenience copy for older clients
    (DIST / "all.txt").write_text(WORKING_TXT.read_text(encoding="utf-8"), encoding="utf-8")

    print(f"Published {len(lines)} nodes")
    print(f"  {WORKING_TXT}")
    print(f"  {NODES_JSON}")


if __name__ == "__main__":
    publish()
