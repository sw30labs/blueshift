#!/usr/bin/env python3
"""Fetch MITRE ATT&CK Enterprise + Mobile STIX and build a compact v20 catalog.

Usage: .venv/bin/python scripts/fetch_mitre.py
Output: app/mitre/attack_v20.json
"""
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "app", "mitre", "attack_v20.json")
BASE = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master"
SOURCES = {
    "enterprise": f"{BASE}/enterprise-attack/enterprise-attack.json",
    "mobile": f"{BASE}/mobile-attack/mobile-attack.json",
}


def fetch(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "blueshift-mitre-fetch/1.0"})
    with urllib.request.urlopen(req, timeout=90) as r:
        return json.load(r)


def compact(bundle: dict, source: str, tactic_names: dict) -> tuple[dict, str, str]:
    techniques = {}
    version, modified = "", ""
    for o in bundle.get("objects", []):
        if o.get("type") == "x-mitre-collection":
            version = o.get("x_mitre_version") or ""
            modified = o.get("modified") or ""
        if o.get("type") != "attack-pattern":
            continue
        if o.get("revoked") or o.get("deprecated"):
            continue
        ext = None
        for ref in o.get("external_references") or []:
            if ref.get("source_name") in ("mitre-attack", "mitre-mobile-attack") and ref.get("external_id", "").startswith("T"):
                ext = ref
                break
        if not ext:
            continue
        tid = ext["external_id"]
        tactics = []
        for phase in o.get("kill_chain_phases") or []:
            if phase.get("kill_chain_name") in ("mitre-attack", "mitre-mobile-attack"):
                pn = phase.get("phase_name", "")
                tactics.append(tactic_names.get(pn, pn.replace("-", " ").title()))
        desc = " ".join((o.get("description") or "").split())
        if len(desc) > 420:
            desc = desc[:417].rsplit(" ", 1)[0] + "…"
        parent = None
        # parent technique is the prefix before the dot (subtechnique IDs are Txxxx.yyy)
        if o.get("x_mitre_is_subtechnique") or "." in tid:
            parent = tid.split(".")[0]
        techniques[tid] = {
            "id": tid,
            "name": o.get("name", ""),
            "tactics": tactics,
            "source": source,
            "is_subtechnique": bool(o.get("x_mitre_is_subtechnique") or "." in tid),
            "parent": parent,
            "platforms": o.get("x_mitre_platforms") or [],
            "description": desc,
            "url": ext.get("url") or f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
        }
    return techniques, version, modified


def main():
    all_techniques = {}
    meta = {}
    for source, url in SOURCES.items():
        print(f"fetching {source} …", flush=True)
        bundle = fetch(url)
        tactic_names = {}
        for o in bundle.get("objects", []):
            if o.get("type") == "x-mitre-tactic":
                ext_id = ""
                for ref in o.get("external_references") or []:
                    if ref.get("external_id", "").startswith("TA"):
                        ext_id = ref["external_id"]
                tactic_names[o.get("x_mitre_shortname", "")] = o.get("name", "")
        techs, version, modified = compact(bundle, source, tactic_names)
        for tid, t in techs.items():
            # prefer enterprise if an ID somehow exists in both, keep source-tagged copy otherwise
            if tid in all_techniques and all_techniques[tid]["source"] != source:
                all_techniques[f"{source}:{tid}"] = t
            else:
                all_techniques[tid] = t
        meta[source] = {"version": version, "modified": modified, "techniques": len(techs), "url": url}
        print(f"  {source}: {len(techs)} techniques/subtechniques, version {version}")
    versions = sorted({v["version"] for v in meta.values() if v["version"]})
    catalog = {
        "name": "MITRE ATT&CK",
        "version": versions[-1] if versions else "unknown",
        "sources": meta,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "techniques": dict(sorted(all_techniques.items())),
    }
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(catalog, f, ensure_ascii=False, indent=1)
    print(f"wrote {OUT}: {len(all_techniques)} techniques, version {catalog['version']}, {os.path.getsize(OUT)} bytes")


if __name__ == "__main__":
    main()
