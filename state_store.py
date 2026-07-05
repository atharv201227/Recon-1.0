"""
state_store.py — the shared brain all tools read from and write to.

This is what makes the tools "coordinate": httpx reads the subdomains
amass/subfinder/assetfinder found, nuclei scans the endpoints katana
crawled, etc. Everything funnels through here instead of separate
per-tool output files.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

FIELDS = [
    "subdomains", "live_hosts", "open_ports",
    "endpoints", "params", "vulns", "secrets",
]


class StateStore:
    def __init__(self, path):
        self.path = Path(path)
        self.data = {f: {} for f in FIELDS}
        self.data["meta"] = {"created": datetime.now(timezone.utc).isoformat()}
        if self.path.exists():
            self.load()

    def load(self):
        with open(self.path) as f:
            self.data = json.load(f)
        for f_name in FIELDS:
            self.data.setdefault(f_name, {})

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        with open(tmp, "w") as f:
            json.dump(self.data, f, indent=2, default=str)
        tmp.replace(self.path)  # atomic-ish write so a crash mid-save can't corrupt state

    def merge(self, field: str, items: dict) -> list:
        """
        items: {value: {"source": "amass", ...}}
        Returns the list of values that are brand new (not already in state).
        """
        bucket = self.data.setdefault(field, {})
        new_keys = []
        now = datetime.now(timezone.utc).isoformat()
        for key, meta in items.items():
            if not key:
                continue
            if key not in bucket:
                bucket[key] = {**meta, "found_at": now, "sources": [meta.get("source", "unknown")]}
                new_keys.append(key)
            else:
                src = meta.get("source")
                if src and src not in bucket[key].get("sources", []):
                    bucket[key].setdefault("sources", []).append(src)
        return new_keys

    def get_keys(self, field: str):
        return list(self.data.get(field, {}).keys())

    def remove(self, field: str, key: str):
        self.data.get(field, {}).pop(key, None)

    def summary(self):
        return {f: len(self.data.get(f, {})) for f in FIELDS}
