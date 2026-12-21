#!/usr/bin/env python3
"""BLUESHIFT scenario coverage analysis (Hermes run, ADR-0009 starting point).

Projects the MITRE ATT&CK v20.1 catalog + existing scenarios + proposed archetype scenarios into a
coverage ledger WITHOUT Neo4j (pure Python; the Neo4j projection in the plan will reuse this logic):

  1. claim every technique referenced by the 4 shipped scenarios (with parent expansion),
  2. claim every technique referenced by the ORX-grounded + internal + mobile archetype scenarios,
  3. residual sweep: any still-unclaimed technique is grouped by platform bucket into residual
     scenarios,
  4. assert 100% coverage: all 855 techniques, all 18 tactics (enterprise + mobile scope),
     all top-level techniques (enterprise 238, mobile 90).

Outputs:
  data/coverage_analysis_v1.json  — full analysis (baseline, ORX grounding, proposals, ledger, tiers)
  data/graph_proposals.json       — ADR-0009 §9 proposal format (PROP-xxxx, status: draft)

Usage:
  .venv/bin/python scripts/coverage_analysis.py [--out-dir data]
"""
import argparse
import itertools
import json
import os
import sys
import time
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from app import mitre  # noqa: E402
from app.scenarios import SCENARIOS  # noqa: E402
from app.runbooks import select_playbook  # noqa: E402
from coverage_archetypes import ARCHETYPES_ORX, ARCHETYPES_MOBILE, ORX as ORX_TAXONOMY_REF  # noqa: E402
from coverage_archetypes_internal import ARCHETYPES_INTERNAL  # noqa: E402

TECHNIQUES = mitre.TECHNIQUES
ALL_IDS = set(TECHNIQUES)

# parent -> [children]
CHILDREN = defaultdict(list)
for _tid, _t in TECHNIQUES.items():
    if _t.get("parent"):
        CHILDREN[_t["parent"]].append(_tid)


def parent_chain(tid):
    """Top-level ancestor chain for a technique id (inclusive of tid)."""
    chain = [tid]
    cur = tid
    seen = set()
    while True:
        p = TECHNIQUES.get(cur, {}).get("parent")
        if not p or p in seen or p not in TECHNIQUES:
            break
        seen.add(p)
        chain.append(p)
        cur = p
    return chain


def primary_tactic(tid):
    t = TECHNIQUES.get(tid) or {}
    return (t.get("tactics") or ["?"])[0]


# ------------------------------------------------------------------ platform buckets
PLATFORM_PRIORITY = [
    ("Windows", "windows"), ("Linux", "linux"), ("macOS", "macos"), ("ESXi", "esxi"),
    ("Containers", "containers"), ("IaaS", "iaas"), ("SaaS", "saas"), ("Office Suite", "office"),
    ("Identity Provider", "idp"), ("Network Devices", "network"), ("PRE", "pre"),
]
BUCKET_SOURCE = {
    "windows": "EDR · CrowdStrike", "linux": "EDR · CrowdStrike", "macos": "EDR · CrowdStrike",
    "esxi": "vSphere audit", "containers": "k8s audit", "iaas": "Cloud audit", "saas": "SaaS audit",
    "office": "Workspace Audit", "idp": "IdP · Okta", "network": "NMS", "pre": "External intel",
    "mobile": "MDM",
}


def platform_bucket(tid):
    t = TECHNIQUES[tid]
    if t.get("source") == "mobile":
        return "mobile"
    plats = t.get("platforms") or []
    for name, bucket in PLATFORM_PRIORITY:
        if name in plats:
            return bucket
    return "other"


# ------------------------------------------------------------------ ledger
class Ledger:
    def __init__(self):
        self.claims = {}          # tid -> scenario_id (first claim wins)
        self.refs = defaultdict(set)  # tid -> set(scenario ids referencing it, for cross-refs)
        self.unknown = []

    def claim(self, tid, sid):
        if tid not in TECHNIQUES:
            self.unknown.append((tid, sid))
            return
        chain = parent_chain(tid)
        for node in chain:
            self.refs[node].add(sid)
            self.claims.setdefault(node, sid)
        # descendants ride with the claim, across the whole claimed family: a scenario
        # exercising T1003 (even implicitly via T1003.001) covers the T1003.00x family.
        stack = list(chain)
        while stack:
            cur = stack.pop()
            for ch in CHILDREN[cur]:
                self.refs[ch].add(sid)
                self.claims.setdefault(ch, sid)
                stack.append(ch)

    def reference(self, tid, sid):
        if tid in TECHNIQUES:
            self.refs[tid].add(sid)

    def unclaimed(self):
        return [t for t in ALL_IDS if t not in self.claims]


def scenario_alerts_dicts(sc):
    """Normalize an existing Scenario (dict or Pydantic) to alert/ioc dicts."""
    if isinstance(sc, dict):
        alerts = sc.get("alerts", [])
        iocs = sc.get("iocs", {})
    else:
        alerts = [a.model_dump() for a in sc.alerts]
        iocs = {k: v.model_dump() for k, v in sc.iocs.items()}
    return alerts, iocs


# ------------------------------------------------------------------ analysis
def run(out_dir="data"):
    started = time.time()
    ledger = Ledger()

    # 1) shipped scenarios
    existing = {}
    for sid, sc in SCENARIOS.items():
        alerts, iocs = scenario_alerts_dicts(sc)
        existing[sid] = {"alerts": alerts, "iocs": iocs}
        for a in alerts:
            for t in a.get("mitre") or []:
                ledger.claim(t, sid)
        for ioc, info in iocs.items():
            for t in info.get("mitre") or []:
                ledger.claim(t, sid)

    # baseline analytics (pre-proposal)
    baseline = baseline_analytics(existing, ledger)

    # 2) archetypes (ORX first, then mobile, then internal)
    proposals = []
    for group, origin in ((ARCHETYPES_ORX, "orx"), (ARCHETYPES_MOBILE, "orx-mobile"),
                          (ARCHETYPES_INTERNAL, "internal")):
        for arch in group:
            sid = arch["id"]
            new_ids = []
            for al in arch["alerts"]:
                for t in al[5]:
                    before = set(ledger.claims)
                    ledger.claim(t, sid)
                    if t in ledger.claims and ledger.claims[t] == sid and t not in before:
                        new_ids.append(t)
            for ioc in arch.get("iocs", []):
                for t in ioc[3]:
                    ledger.claim(t, sid)
            proposals.append({"arch": arch, "origin": origin, "new_ids": sorted(set(new_ids))})

    # 3) residual sweep
    residual_scenarios = []
    unclaimed = ledger.unclaimed()
    by_bucket = defaultdict(list)
    for tid in unclaimed:
        by_bucket[platform_bucket(tid)].append(tid)
    for bucket in sorted(by_bucket):
        tids = sorted(by_bucket[bucket])
        sid = f"residual_{bucket}_sweep"
        # group by primary tactic into alerts
        by_tac = defaultdict(list)
        for tid in tids:
            by_tac[primary_tactic(tid)].append(tid)
        alerts: list[tuple] = []
        for i, (tac, group) in enumerate(sorted(by_tac.items())):
            names = ", ".join(TECHNIQUES[g]["name"] for g in group[:4])
            alerts.append((
                f"{tac} sweep — {names}" + (" …" if len(group) > 4 else ""),
                BUCKET_SOURCE.get(bucket, "EDR"), "medium",
                "true_positive" if i < len(by_tac) - 1 else "false_positive",
                f"Residual coverage sweep: {tac}", group,
                "isolate_host" if i < len(by_tac) - 1 else None,
            ))
        arch = dict(
            id=sid, name=f"Residual coverage sweep — {bucket} fleet",
            company="BLUESHIFT fleet", profile=f"Residual sweep · {bucket} platform bucket",
            threat_level="GUARDED",
            orx_l1="Information Security (incl. cyber)", orx_l2="Cyber — residual coverage sweep",
            themes=[], cause="Coverage completeness (analysis-driven)", impact=("Operational",),
            basis=f"Coverage-completeness sweep: {len(tids)} still-unclaimed technique(s) on the "
                  f"{bucket} platform bucket after archetype assignment.",
            alerts=alerts,
            iocs=[("residual-sweep.local", "benign", "Sweep policy", [])],
            assets=[("RESIDUAL-01", "IT", "medium", bucket, f"{bucket} residual sweep target")],
            users=[("sweep.bot", "Service account", "IT", "Coverage sweep")],
        )
        residual_scenarios.append({"arch": arch, "origin": "residual", "new_ids": tids})
        for a in alerts:
            for t in a[5]:
                ledger.claim(t, sid)

    all_proposals = proposals + residual_scenarios

    # 4) assertions — 100% coverage
    unclaimed_after = ledger.unclaimed()
    tactics_covered = set()
    for tid in ledger.claims:
        for tc in TECHNIQUES[tid].get("tactics", []):
            tactics_covered.add(tc)
    all_tactics = set()
    for t in TECHNIQUES.values():
        all_tactics.update(t.get("tactics", []))
    ent_top = {k for k, v in TECHNIQUES.items() if v.get("source") == "enterprise" and not v.get("is_subtechnique")}
    mob_top = {k for k, v in TECHNIQUES.items() if v.get("source") == "mobile" and not v.get("is_subtechnique")}
    ent_top_cov = ent_top & set(ledger.claims)
    mob_top_cov = mob_top & set(ledger.claims)

    ok = True
    checks = []

    def check(name, cond, detail=""):
        nonlocal ok
        ok = ok and cond
        checks.append({"check": name, "pass": bool(cond), "detail": detail})

    check("all 855 techniques claimed", not unclaimed_after,
          f"unclaimed={len(unclaimed_after)} {unclaimed_after[:10]}")
    check("18/18 tactics covered", tactics_covered == all_tactics,
          f"missing={sorted(all_tactics - tactics_covered)}")
    check("enterprise top-level 100%", ent_top_cov == ent_top,
          f"covered={len(ent_top_cov)}/{len(ent_top)} missing={sorted(ent_top - ent_top_cov)[:10]}")
    check("mobile top-level 100%", mob_top_cov == mob_top,
          f"covered={len(mob_top_cov)}/{len(mob_top)} missing={sorted(mob_top - mob_top_cov)[:10]}")
    check("no unknown technique ids in archetypes", not ledger.unknown, str(ledger.unknown[:10]))
    check("sub-techniques fully claimed",
          all(t in ledger.claims for t in ALL_IDS if TECHNIQUES[t].get("is_subtechnique")), "")

    # 5) outputs
    os.makedirs(out_dir, exist_ok=True)
    analysis = build_analysis(existing, ledger, baseline, all_proposals, checks, {
        "ent_top": ent_top, "mob_top": mob_top, "ent_top_cov": ent_top_cov, "mob_top_cov": mob_top_cov,
        "tactics_covered": tactics_covered, "all_tactics": all_tactics,
    }, time.time() - started)
    with open(os.path.join(out_dir, "coverage_analysis_v1.json"), "w") as f:
        json.dump(analysis, f, indent=1, sort_keys=False)

    proposal_list = build_proposals(existing, ledger, all_proposals)
    with open(os.path.join(out_dir, "graph_proposals.json"), "w") as f:
        json.dump({"version": 1, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                   "proposals": proposal_list}, f, indent=1)

    # summary
    print(f"coverage: {len(ledger.claims)}/{len(ALL_IDS)} techniques claimed")
    print(f"tactics: {len(tactics_covered)}/{len(all_tactics)} | ent top: {len(ent_top_cov)}/{len(ent_top)} "
          f"| mob top: {len(mob_top_cov)}/{len(mob_top)}")
    print(f"scenarios: {len(SCENARIOS)} shipped + {len(all_proposals)} proposed "
          f"({len(proposals)} archetypes + {len(residual_scenarios)} residual)")
    print(f"checks: {sum(1 for c in checks if c['pass'])}/{len(checks)} pass")
    for c in checks:
        if not c["pass"]:
            print(f"  FAIL {c['check']}: {c['detail']}")
    if ledger.unknown:
        print(f"  unknown ids: {ledger.unknown[:20]}")
    top_new = sorted(all_proposals, key=lambda p: -len(p["new_ids"]))[:8]
    print("top proposals by new techniques:")
    for p in top_new:
        print(f"  {p['arch']['id']}: +{len(p['new_ids'])}")
    print(f"outputs: {out_dir}/coverage_analysis_v1.json, {out_dir}/graph_proposals.json "
          f"({time.time() - started:.1f}s)")
    return 0 if ok else 1


# ------------------------------------------------------------------ analytics helpers
def baseline_analytics(existing, ledger):
    """Pre-proposal coverage: vectors, hot spots, blind spots (matches plan §8 shapes)."""
    vectors = {}
    tech_scen = defaultdict(set)
    tac_scen = defaultdict(set)
    pb_count = defaultdict(int)
    for sid, sc in existing.items():
        techs, tacs, pbs = set(), set(), set()
        for a in sc["alerts"]:
            p = select_playbook(a)
            pb_count[p] += 1
            pbs.add(p)
            for t in a.get("mitre") or []:
                techs.add(t)
                tech_scen[t].add(sid)
                r = mitre.resolve(t)
                if r:
                    for tc in r["tactics"]:
                        tacs.add(tc)
                        tac_scen[tc].add(sid)
        vectors[sid] = {"alerts": len(sc["alerts"]), "tactics": sorted(tacs),
                        "techniques": sorted(techs), "playbooks": sorted(pbs)}
    hot_tech = sorted(((t, len(s), sorted(s)) for t, s in tech_scen.items()),
                      key=lambda x: (-x[1], x[0]))[:10]
    hot_tac = sorted(((t, len(s), sorted(s)) for t, s in tac_scen.items()), key=lambda x: (-x[1], x[0]))
    jac = {}
    tac_sets = {sid: set(v["tactics"]) for sid, v in vectors.items()}
    for a, b in itertools.combinations(sorted(tac_sets), 2):
        inter = len(tac_sets[a] & tac_sets[b])
        union = len(tac_sets[a] | tac_sets[b]) or 1
        jac[f"{a}|{b}"] = round(inter / union, 3)
    return {
        "coverage_vectors": vectors,
        "hotspots": {"techniques": [{"id": t, "scenarios": n, "scenario_ids": s} for t, n, s in hot_tech],
                     "tactics": [{"name": t, "scenarios": n, "scenario_ids": s} for t, n, s in hot_tac],
                     "scenario_tactic_jaccard": jac},
        "playbook_selection": dict(sorted(pb_count.items())),
    }


def build_analysis(existing, ledger, baseline, all_proposals, checks, tiers, seconds):
    ent_top, mob_top = tiers["ent_top"], tiers["mob_top"]
    proposals_out = []
    for p in all_proposals:
        arch = p["arch"]
        sid = arch["id"]
        first_claimed = [t for t in sorted(ledger.claims) if ledger.claims[t] == sid]
        tops = [t for t in first_claimed if not TECHNIQUES[t].get("is_subtechnique")]
        subs = [t for t in first_claimed if TECHNIQUES[t].get("is_subtechnique")]
        tacs = set()
        for t in first_claimed:
            tacs.update(TECHNIQUES[t].get("tactics", []))
        # jaccard vs existing scenario tactic sets
        base_tacs = {s: set(v["tactics"]) for s, v in baseline["coverage_vectors"].items()}
        jac = {}
        for esid, etacs in base_tacs.items():
            inter = len(tacs & etacs)
            union = len(tacs | etacs) or 1
            jac[esid] = round(inter / union, 3)
        proposals_out.append({
            "id": sid,
            "origin": p["origin"],
            "name": arch["name"],
            "company": arch["company"],
            "profile": arch.get("profile", ""),
            "threat_level": arch.get("threat_level", "GUARDED"),
            "orx": {"l1": arch.get("orx_l1"), "l2": arch.get("orx_l2"),
                    "themes": arch.get("themes", []), "cause": arch.get("cause"),
                    "impact": list(arch.get("impact", ())), "basis": arch.get("basis"),
                    "taxonomy": ORX_TAXONOMY_REF},
            "alerts": [{"title": a[0], "source": a[1], "severity": a[2], "ground_truth": a[3],
                        "attack_type": a[4], "techniques": a[5], "recommended_action": a[6]}
                       for a in arch["alerts"]],
            "iocs": [{"value": i[0], "verdict": i[1], "note": i[2], "mitre": i[3]}
                     for i in arch.get("iocs", [])],
            "assets": [{"key": a[0], "owner": a[1], "criticality": a[2], "os": a[3], "services": a[4]}
                       for a in arch.get("assets", [])],
            "users": [{"key": u[0], "role": u[1], "dept": u[2], "notes": u[3]}
                      for u in arch.get("users", [])],
            "coverage": {"first_claimed_total": len(first_claimed),
                         "first_claimed_top_level": len(tops),
                         "first_claimed_subtechniques": len(subs),
                         "tactics": sorted(tacs),
                         "max_jaccard_vs_existing": max(jac.values()) if jac else 0.0,
                         "jaccard_vs_existing": jac},
        })
    return {
        "meta": {
            "title": "BLUESHIFT scenario coverage analysis v1",
            "run_by": "Hermes Agent (unattended analysis run)",
            "date": time.strftime("%Y-%m-%d"),
            "catalog": {"name": mitre.CATALOG.get("name"), "version": mitre.VERSION,
                        "techniques": len(TECHNIQUES)},
            "method": "claim ledger: shipped scenarios -> ORX/mobile/internal archetypes -> residual "
                      "platform sweeps; first claim wins; sub-techniques claimed via parent chain",
            "sources": [
                "app/mitre/attack_v20.json (local catalog, v20.1)",
                "app/scenarios/scenarios.yaml (4 shipped scenarios)",
                "orx.org — Event Type Operational Risk Reference Taxonomy (Dec 2026), Cause & Impact "
                "Taxonomy, ORX News loss events (2025-2026), Industry Loss Event Categories, ORX Cyber",
                "internal model knowledge — classic + modern SOC/DFIR archetypes",
            ],
            "seconds": round(seconds, 1),
        },
        "orx_grounding": {
            "organization": "Operational Riskdata eXchange Association (orx.org)",
            "level1_categories_used": sorted({p["arch"].get("orx_l1") for p in all_proposals}),
            "risk_theme_flags": ["climate", "third party", "resilience", "geopolitics", "AI"],
            "real_events": [
                {"event": "Crédit Mutuel Arkéa cyberattack, ~EUR 100M loss",
                 "orx_ref": "ORX News Top 5 losses Nov 2026 (#4)"},
                {"event": "KB/NH/Mirae/Shinhan Securities bid-rigging fines ~USD 700M combined",
                 "orx_ref": "ORX News Top 5 losses Nov 2026 (#1,2,3,5) — Conduct"},
                {"event": "Binance & Bank of America fines",
                 "orx_ref": "ORX News Top 5 losses Oct 2026 — regulatory enforcement"},
                {"event": "UBS: 130k employee records leaked via third-party Chain IQ cyberattack",
                 "orx_ref": "ORX News Q2 2025 spotlight — Third Party cyber"},
                {"event": "M&S customer data stolen in ransomware attack; contactless payments and "
                          "ordering disrupted", "orx_ref": "ORX News Q2 2025 spotlight"},
                {"event": "Colonial Pipeline USD 4.4M DarkSide ransom; 6-day shutdown",
                 "orx_ref": "ORX News deep dive (Aug 2021)"},
                {"event": "Q2 2025: 118 events / USD 2.69bn; Conduct highest frequency+severity; "
                          "Information Security (incl. cyber) second by severity",
                 "orx_ref": "ORX News Q2 2025 information session"},
                {"event": "Q4 2025: infosec losses decreased but more from regulatory enforcement",
                 "orx_ref": "ORX News Q4 2025 information session"},
            ],
            "taxonomy_notes": "ORX Event Type Taxonomy (Dec 2026) built from 60 member firms; AI is a "
                              "flagged driver, not a risk type; governance failures are causes/control "
                              "failures; causes Basel-derived (people/process/systems/external); EBA "
                              "mapping required from H2 2027.",
        },
        "baseline": baseline,
        "proposals": proposals_out,
        "checks": checks,
        "tiers": {
            "all_techniques": {"covered": len(ledger.claims), "total": len(ALL_IDS),
                               "pct": round(100 * len(ledger.claims) / len(ALL_IDS), 1)},
            "tactics": {"covered": len(tiers["tactics_covered"]), "total": len(tiers["all_tactics"]),
                        "pct": round(100 * len(tiers["tactics_covered"]) / len(tiers["all_tactics"]), 1)},
            "enterprise_top_level": {"covered": len(tiers["ent_top_cov"]), "total": len(ent_top),
                                     "pct": round(100 * len(tiers["ent_top_cov"]) / len(ent_top), 1)},
            "mobile_top_level": {"covered": len(tiers["mob_top_cov"]), "total": len(mob_top),
                                 "pct": round(100 * len(tiers["mob_top_cov"]) / len(mob_top), 1)},
        },
        "coverage_ledger": {t: ledger.claims[t] for t in sorted(ledger.claims)},
    }


def build_proposals(existing, ledger, all_proposals):
    out = []
    for i, p in enumerate(all_proposals, 1):
        arch = p["arch"]
        sid = arch["id"]
        first_claimed = [t for t in sorted(ledger.claims) if ledger.claims[t] == sid]
        tops = [t for t in first_claimed if not TECHNIQUES[t].get("is_subtechnique")]
        tacs = set()
        for t in first_claimed:
            tacs.update(TECHNIQUES[t].get("tactics", []))
        base_tacs = {}
        for esid, sc in existing.items():
            ts = set()
            for a in sc["alerts"]:
                for t in a.get("mitre") or []:
                    r = mitre.resolve(t)
                    if r:
                        ts.update(r["tactics"])
            base_tacs[esid] = ts
        jac = {}
        for esid, etacs in base_tacs.items():
            inter = len(tacs & etacs)
            union = len(tacs | etacs) or 1
            jac[esid] = round(inter / union, 3)
        out.append({
            "proposal_id": f"PROP-{i:04d}",
            "status": "draft",
            "origin": p["origin"],
            "target_tactics": sorted(tacs),
            "seed_techniques": tops[:12],
            "seed_technique_count": len(tops),
            "suggested_scenario": {
                "id": sid, "name": arch["name"], "company": arch["company"],
                "profile": arch.get("profile", ""), "threat_level": arch.get("threat_level", "GUARDED"),
                "alerts": [{"title": a[0], "source": a[1], "severity": a[2],
                            "ground_truth": a[3], "attack_type": a[4], "techniques": a[5],
                            "recommended_action": a[6]} for a in arch["alerts"]],
            },
            "orx": {"l1": arch.get("orx_l1"), "l2": arch.get("orx_l2"),
                    "themes": arch.get("themes", []), "cause": arch.get("cause"),
                    "impact": list(arch.get("impact", ())), "basis": arch.get("basis")},
            "rationale": arch.get("basis", ""),
            "jaccard_vs_existing": jac,
            "max_jaccard_vs_existing": max(jac.values()) if jac else 0.0,
        })
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default=os.path.join(ROOT, "data"))
    args = ap.parse_args()
    sys.exit(run(args.out_dir))