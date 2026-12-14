import json
from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import PlainTextResponse

app = FastAPI(title="VPN Scraping Filtering API - Working Only")

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
API_DIR = ROOT / "api"


def load_nodes() -> list[dict]:
    for candidate in (DIST / "validated.json", DIST / "working.json"):
        if candidate.exists():
            return json.loads(candidate.read_text(encoding="utf-8"))
    if (API_DIR / "nodes.json").exists():
        payload = json.loads((API_DIR / "nodes.json").read_text(encoding="utf-8"))
        return payload.get("nodes", [])
    return []


@app.get("/")
def index():
    return {"service": "VPN-Scraping-Filtering-API", "mode": "working-only"}


@app.get("/api/working")
def working(limit: int = 200):
    data = load_nodes()
    if not data:
        return {"error": "not built yet"}
    uris = [d.get("raw") or d.get("uri") for d in data[:limit] if d.get("raw") or d.get("uri")]
    return {"count": len(uris), "nodes": uris}


@app.get("/api/working-full")
def working_full(limit: int = 200):
    data = load_nodes()
    if not data:
        return {"error": "not built yet"}
    return {"count": len(data[:limit]), "nodes": data[:limit]}


@app.get("/config.txt", response_class=PlainTextResponse)
def txt():
    working_txt = DIST / "working.txt"
    if working_txt.exists():
        return working_txt.read_text(encoding="utf-8")
    return ""
