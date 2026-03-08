"""Scan history storage and regression detection."""

import json
import os
from datetime import datetime, timezone
from pathlib import Path

HISTORY_DIR = Path.home() / ".bbscan" / "history"


def _ensure_dir():
    HISTORY_DIR.mkdir(parents=True, exist_ok=True)


def _target_slug(target: str) -> str:
    return target.replace("https://", "").replace("http://", "").replace("/", "_").replace(":", "_").strip("_")


def save_scan(target: str, findings: list[dict]) -> str:
    _ensure_dir()
    slug = _target_slug(target)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"{slug}_{timestamp}.json"
    filepath = HISTORY_DIR / filename

    record = {
        "target": target,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "findings": findings,
        "finding_count": len(findings),
    }

    filepath.write_text(json.dumps(record, indent=2, default=str))
    return str(filepath)


def get_previous_scan(target: str) -> dict | None:
    _ensure_dir()
    slug = _target_slug(target)
    files = sorted(HISTORY_DIR.glob(f"{slug}_*.json"), reverse=True)
    if not files:
        return None
    return json.loads(files[0].read_text())


def get_scan_history(target: str, limit: int = 10) -> list[dict]:
    _ensure_dir()
    slug = _target_slug(target)
    files = sorted(HISTORY_DIR.glob(f"{slug}_*.json"), reverse=True)[:limit]
    results = []
    for f in files:
        data = json.loads(f.read_text())
        results.append({
            "timestamp": data["timestamp"],
            "finding_count": data["finding_count"],
            "file": str(f),
        })
    return results


def compare_scans(current_findings: list[dict], previous_findings: list[dict]) -> dict:
    def _fingerprint(f: dict) -> str:
        return f"{f.get('type', '')}|{f.get('endpoint', '')}|{f.get('severity', '')}|{f.get('title', '')}"

    current_fps = {_fingerprint(f): f for f in current_findings}
    previous_fps = {_fingerprint(f): f for f in previous_findings}

    current_keys = set(current_fps.keys())
    previous_keys = set(previous_fps.keys())

    new_issues = [current_fps[k] for k in current_keys - previous_keys]
    resolved = [previous_fps[k] for k in previous_keys - current_keys]
    persistent = [current_fps[k] for k in current_keys & previous_keys]

    return {
        "new_issues": new_issues,
        "new_count": len(new_issues),
        "resolved": resolved,
        "resolved_count": len(resolved),
        "persistent": persistent,
        "persistent_count": len(persistent),
        "regression": len(new_issues) > 0,
    }
