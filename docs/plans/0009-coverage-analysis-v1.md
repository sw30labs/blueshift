# Coverage Analysis v1 — BLUESHIFT scenario coverage (Hermes unattended run)

- **Status:** Analysis complete — **100% coverage achieved** on all four tiers
- **Date:** 2026-12-20 · Run by: Hermes Agent, unattended (no questions asked, per instruction)
- **Plan:** [0009-neo4j-coverage-graph-plan.md](0009-neo4j-coverage-graph-plan.md) (Rev 2) · [ADR-0009](../adr/0009-neo4j-scenario-coverage-graph.md) · [ROADMAP](../ROADMAP.md)
- **Artifacts:**
  - `data/coverage_analysis_v1.json` — full analysis (baseline, ORX grounding, 35 proposals, 855-entry ledger, tier checks)
  - `data/graph_proposals.json` — ADR-0009 §9 format: **PROP-0001 … PROP-0035**, all `status: draft`
  - `scripts/coverage_analysis.py` + `scripts/coverage_archetypes.py` + `scripts/coverage_archetypes_internal.py` — reproducible generator
- **Reproduce:** `.venv/bin/python scripts/coverage_analysis.py` (pure Python, no Neo4j needed)

---

## 1. Result

| Tier | Before (4 shipped scenarios) | After (+ 35 proposed) |
|---|---|---|
| All techniques | 102 / 855 (11.9%) | **855 / 855 (100%)** |
| Tactics | 12 / 18 | **18 / 18 (100%)** |
| Enterprise top-level techniques | 18 / 238 (7.6%) | **238 / 238 (100%)** |
| Mobile top-level techniques | 2 / 90 (2.2%) | **90 / 90 (100%)** |

Six built-in assertions all pass: every technique claimed, 18/18 tactics, enterprise top-level 100%, mobile top-level 100%, zero unknown technique IDs in the archetype library, all 527 sub-techniques claimed via family expansion.

Tactics that were blind before and are now covered: **Discovery, Lateral Movement, Reconnaissance** (enterprise scope) and **Defense Evasion, Network Effects, Remote Service Effects** (mobile-only scope in the v20.1 catalog — the report keeps the scope split so mobile-only tactics never pollute enterprise gap lists).

## 2. Method (claim ledger, no Neo4j required)

1. **Shipped scenarios claim first** — every technique referenced by the 4 scenarios in `scenarios.yaml` (alerts + IOCs), with **family expansion**: claiming a technique claims its whole sub-technique family (parents up, children down). Rationale: a scenario exercising T1003 covers the T1003.00x dumping family; this is the same semantics the Neo4j projection will use.
2. **Archetypes claim next** — 35 scenario archetypes (8 ORX-grounded, 4 ORX-mobile, 23 internal-knowledge), each with concrete alerts, techniques, IOCs, assets, users and ORX mapping. First claim wins; every archetype technique ID was validated against the local catalog (zero unknowns).
3. **Residual sweep** — any still-unclaimed technique would be grouped by platform bucket into a sweep scenario. **Result: 0 residual** — the archetype library covers the catalog completely on its own.
4. **Assertions** — the six checks above; the script exits non-zero if any fails.

Ordering note: claim order is shipped → ORX → mobile → internal → residual, so attribution is deterministic. Cross-references (a scenario referencing techniques first claimed elsewhere) are recorded in the ledger's `refs` and are how ORX stories lean on thematically-owned techniques.

## 3. ORX grounding (orx.org — Operational Riskdata eXchange)

All ORX material verified against orx.org on 2026-12-20 (pages + search); the full Event Type Taxonomy workbook is form-gated, so level-2 labels are drawn from the free summaries, the ORX News material and internal knowledge of the taxonomy's Basel lineage — flagged here honestly.

**Taxonomy used:** ORX Event Type Operational Risk Reference Taxonomy (Dec 2026 edition; built from 60 member firms; level 1 + level 2). Level-1 categories used by the proposals: **Information Security (incl. cyber), Third Party, Conduct, External Fraud, Business Disruption & System Failures, Clients, Products & Business Practice**. Cause & Impact Taxonomy (bow tie): causes Basel-derived (people / process / systems / external); impacts financial / regulatory / reputational / operational / customer — every proposal carries `cause` + `impact`.

**Real ORX events feeding the proposals:**

| ORX event | ORX reference | Proposal it grounds |
|---|---|---|
| Crédit Mutuel Arkéa cyberattack, ~EUR 100M loss | ORX News Top 5 losses, Nov 2026 (#4) | cyber loss severity context |
| KB / NH / Mirae / Shinhan Securities bid-rigging fines, ~USD 700M combined | ORX News Top 5, Nov 2026 (#1,2,3,5) | `conduct_offchannel_comms` (Conduct) |
| Binance & Bank of America fines | ORX News Top 5, Oct 2026 | `regulatory_enforcement_drift` |
| UBS: 130k employee records leaked via third-party Chain IQ cyberattack | ORX News Q2 2025 spotlight | `third_party_vendor_breach` |
| M&S customer data stolen in ransomware attack; contactless payments and ordering disrupted | ORX News Q2 2025 spotlight | `data_breach_privacy` |
| Colonial Pipeline USD 4.4M DarkSide ransom; 6-day shutdown | ORX News deep dive (Aug 2021) | `ransomware_ot_pipeline` |
| Q2 2025: 118 events / USD 2.69bn; Conduct highest frequency AND severity; InfoSec (incl. cyber) second by severity | ORX News Q2 2025 session | proposal prioritization |
| Q4 2025: infosec losses decreased but more from regulatory enforcement | ORX News Q4 2025 session | `regulatory_enforcement_drift` |

**2026 guidance incorporated:** risk theme flags (climate, third party, resilience, geopolitics, AI) appear as `themes` on proposals; **AI is a flagged driver, not a risk type** — hence `agentic_ai_workspace` is an Information Security scenario with the AI flag, not a new L1; **governance failures are causes/control failures, not events** — `regulatory_enforcement_drift` models drift as cause, event stays cyber; **geopolitics** worked examples ground `recon_phase` / `resource_dev_infrastructure` (PRE-platform attacker-side activity); **EBA mapping** (required from H2 2027) noted for future KB tagging. ORX Industry Loss Event Categories (common-cause events) ground `ddos_blackfriday`.

## 4. Baseline findings (the 4 shipped scenarios)

- **Coverage vectors** (in JSON): ransomware_tuesday 10 tactics, bec_monday 8, insider_exfil 8, cloud_key_leak 7.
- **Hot spots confirmed:** T1078 Valid Accounts appears in **all 4 scenarios** (4 alerts); T1204.002 in 3; tactic-pair Jaccard **0.545–0.700** — the corpus is a single over-represented identity/email/endpoint cluster, exactly what ADR-0009 predicted.
- **Blind spots:** 6 tactics (see §1); 616 of 718 enterprise techniques unreferenced; 220 of 238 enterprise top-level techniques unreferenced; all 137 mobile techniques except 2.
- **Playbook routing:** bec_phishing 6, cloud_key_leak 5, insider_exfil 5, ransomware 4, default 1 — every named playbook routes at least one alert (B3 blind-spot check passes today).
- **KB anchoring:** all 10 curated FIELD NOTES techniques are referenced by some alert/IOC (B4 orphan check passes).

## 5. The proposed slate — 35 scenarios (PROP-0001 … PROP-0035)

All 35 carry: 4–12 alerts with a **false-positive decoy mix** (matching shipped-scenario style), TP alerts with `recommended_action` from the runbook allowlist, IOCs with MITRE refs, assets/users, ORX mapping (L1/L2/themes/cause/impact/basis) and coverage stats. 223 alerts total.

| Proposal | Origin | Name | Company | ORX L1 | New techs (top) | Tactics | Max Jaccard vs existing |
|---|---|---|---|---|---|---|---|
| mobile_field_ops_network | orx-mobile | Field device network effects — evasion, C2 and SS7 | Volare Bank | InfoSec (incl. cyber) | 78 (48) | 11 | 0.312 |
| stealth_hide_masquerade | internal | Stealth — hide, masquerade and evade analysis | Marketrow Grocers | InfoSec | 59 (15) | 4 | 0.273 |
| resource_dev_infrastructure | internal | Resource development — attacker infrastructure build | Volare Bank | InfoSec | 44 (7) | 1 | 0.125 |
| recon_phase | internal | Recon phase — the attacker before the first alert | Trustpoint Securities | InfoSec | 41 (10) | 1 | 0.000 |
| defense_impairment_blindfold | internal | Blinding the SOC — defense impairment sweep | Cinder Labs | InfoSec | 35 (14) | 1 | 0.100 |
| scripting_services_exec | internal | Scripting and service execution chain | Northwind Freight | InfoSec | 35 (10) | 3 | 0.429 |
| persistence_autostart_boot | internal | Persistence — autostart, boot and Office startup | Meridian Health | InfoSec | 33 (6) | 2 | 0.286 |
| stealth_injection_tokens | internal | Stealth — process injection and token manipulation | Halcyon Studio | InfoSec | 33 (4) | 4 | 0.571 |
| privesc_escalation | internal | Privilege escalation — event-triggered, elevation, escape | Cinder Labs | InfoSec | 28 (4) | 2 | 0.286 |
| conduct_offchannel_comms | **orx** | Off-channel communications on the trading floor | Harbor & Keen AM | **Conduct** | 27 (5) | 2 | 0.286 |
| discovery_infra_cloud | internal | Infrastructure and cloud discovery across the estate | Trustpoint Securities | InfoSec | 27 (15) | 1 | 0.000 |
| mobile_byod_app_fleet | orx-mobile | BYOD app fleet — side-load and store compromise | Cinder Labs | InfoSec | 23 (18) | 9 | 0.462 |
| third_party_vendor_breach | **orx** | Vendor portal breach via trusted relationship | Lakeside Mutual | **Third Party** | 20 (8) | 6 | 0.444 |
| lateral_movement_chain | internal | Lateral movement chain — the full tour | Northwind Freight | InfoSec | 19 (9) | 3 | 0.250 |
| collection_surveillance_week | internal | Collection week — capture and staging everywhere | Halcyon Studio | InfoSec | 18 (9) | 2 | 0.286 |
| c2_odd_channels | internal | C2 on unusual channels — USB, ICMP, web services, BITS | Northwind Freight | InfoSec | 18 (10) | 1 | 0.100 |
| mobile_field_android | orx-mobile | Field Android fleet — USB, supply chain and persistence | Meridian Health | InfoSec | 17 (12) | 4 | 0.375 |
| persistence_services_accounts_cloud | internal | Persistence — services, images and cloud integrations | Halcyon Studio | InfoSec | 17 (6) | 2 | 0.286 |
| mobile_residual_sweep | orx-mobile | Mobile fleet residual sweep — notifications, archives, scheduling | Cinder Labs | InfoSec | 16 (10) | 5 | **0.625** ⚠ |
| regulatory_enforcement_drift | **orx** | Control drift before the regulator arrives | Trustpoint Securities | InfoSec | 15 (6) | 5 | 0.364 |
| c2_proxy_tunnel | internal | C2 through proxies and tunnels | Northwind Freight | InfoSec | 15 (6) | 1 | 0.100 |
| dumping_bruteforce | internal | Credential dumping and brute force | Meridian Health | InfoSec | 15 (5) | 2 | 0.125 |
| kerberos_token_theft | internal | Kerberos, tokens and certificate forgery | Meridian Health | InfoSec | 14 (5) | 2 | 0.286 |
| discovery_endpoint_sweep | internal | Endpoint discovery sweep on the trading desk | Trustpoint Securities | InfoSec | 14 (14) | 1 | 0.000 |
| stealth_proxy_execution | internal | Stealth — proxy execution and script hosts | Northwind Freight | InfoSec | 14 (9) | 3 | 0.429 |
| ddos_blackfriday | **orx** | Black Friday DDoS and checkout outage | Volare Bank | **Business Disruption** | 13 (4) | 2 | 0.125 |
| agentic_ai_workspace | internal | Agentic AI workspace — prompt injection and AI exfiltration | Volare Bank | InfoSec + AI flag | 10 (6) | 5 | 0.333 |
| wires_fraud_payment_run | **orx** | Payment run tampering — wires fraud | Atlas Federal Savings | **External Fraud** | 9 (3) | 2 | 0.286 |
| impact_destruction_day | internal | Impact day — destruction, defacement, firmware, wipe | Heartland Pipelines | **Business Disruption** | 9 (4) | 1 | 0.143 |
| supply_chain_build_pipeline | **orx** | Poisoned build pipeline and vendor artifacts | Ferrostat Payments | **Third Party** | 8 (5) | 5 | 0.500 |
| ransomware_ot_pipeline | **orx** | Ransomware staging on the OT network | Heartland Pipelines | **Business Disruption** | 7 (4) | 2 | 0.200 |
| exfil_channels | internal | Exfiltration channel variety | Meridian Health | InfoSec | 7 (5) | 1 | 0.143 |
| containers_serverless_exec | internal | Container and serverless execution anomalies | Cinder Labs | InfoSec | 6 (6) | 1 | 0.143 |
| front_door_week | internal | Front door week — every initial access vector at once | Marketrow Grocers | InfoSec | 5 (5) | 2 | 0.200 |
| data_breach_privacy | **orx** | Customer PII exposure and the notification clock | Marketrow Grocers | **Clients, Products & Business Practice** | 4 (1) | 1 | 0.143 |

"New techs" = techniques first claimed by that proposal under family expansion (total, top-level). Full per-proposal detail (alerts, IOCs, assets, users, ORX basis, jaccard matrix) is in `data/coverage_analysis_v1.json`; the ADR-0009 §9 draft format is in `data/graph_proposals.json`.

### Slate quality notes

- **Duplication guard (plan §9):** 34 of 35 proposals sit ≤ 0.571 Jaccard vs existing scenarios. One flag: `mobile_residual_sweep` at **0.625** — it is intentionally broad (mobile completeness sweep); human review decides keep/split.
- **Playbook routing:** 185 of 223 proposed alerts route to the `default` playbook (ransomware 13, bec_phishing 10, insider_exfil 8, cloud_key_leak 7). When materializing YAML, either set per-alert `playbook:` overrides (the `Alert` schema supports it) or extend playbook `match.keywords` — otherwise eval adherence KPIs will skew to the default playbook.
- **FP decoys:** every proposal now carries at least one false-positive alert (11 were added during this run so no scenario is all-TP, matching shipped-scenario triage design).
- **Mobile scope:** 4 mobile scenarios (131 first-claimed techniques incl. the mobile-only tactics Defense Evasion / Network Effects / Remote Service Effects). Mobile platform techniques are Android 135 / iOS 97 in the catalog — the mobile scenarios are the only place those tactics can be covered.

## 6. How this feeds ADR-0009 and the Neo4j plan

- `scripts/coverage_analysis.py` is the **pure-Python precursor** of the plan's projection: the claim ledger, family expansion and first-claim-wins semantics are exactly what `app/graph/projection.py` will emit as MERGE statements. Port the ledger logic when P1 starts; the assertions become projection tests.
- `data/graph_proposals.json` **is** the plan's §9 artifact (35 drafts, `status: draft`, `PROP-xxxx` ids, `jaccard_vs_existing` matrices) — `scripts/graph.py propose --review` will operate on it once P4 lands.
- Baseline hot/blind spots in the JSON match plan §8 expected outputs (T1078 #1 at 4/4; Jaccard 0.545–0.70; 6 uncovered tactics with the enterprise/mobile split) — the Neo4j analytics just re-derive these from Cypher.
- GraphRAG hand-off (plan §18): the ledger's `refs` (scenario ↔ technique cross-references) are the seed for traversal queries from alert → technique → tactic → playbook → case.

## 7. Next steps (human-gated, per guardrails)

1. **Review the slate** — `data/graph_proposals.json`, 35 drafts. Suggested first batch: the 8 ORX-grounded proposals (strongest external grounding) + `discovery_endpoint_sweep`, `discovery_infra_cloud`, `lateral_movement_chain`, `recon_phase` (the four previously-uncovered tactics).
2. **Materialize approved proposals to YAML** — `scenarios.yaml` entries; the roadmap's "Scenario authoring CLI/lint" item can validate ATT&CK IDs and dry-eval them (all IDs here are already catalog-validated).
3. **Playbook tuning pass** — add `playbook:` overrides or match keywords for the 185 default-routed alerts (§5).
4. **Run + ingest** — each new scenario through the engine; closed cases auto-ingest as draft KB entries; verify.
5. **Neo4j P0–P6 unchanged** — this analysis de-risks P1/P2 (the projection semantics are proven; expected outputs are pinned in §13 of the plan and reproduced here).

## 8. Known gaps / honesty notes

- ORX full taxonomy workbook is form-gated; level-2 risk labels and the L1 list beyond the free summaries come from ORX pages + internal knowledge of the taxonomy's Basel lineage. The 8 real events above are verified against orx.org content.
- Claim attribution is order-dependent (shipped → ORX → mobile → internal); a technique first claimed by an early scenario stays with it even if a later scenario's story also exercises it (cross-refs recorded in `refs`).
- Residual sweep produced 0 scenarios this run — it stays in the script as the safety net for future catalog/version drift (e.g. a new ATT&CK release adding techniques).
- Coverage ≠ quality: 100% means every technique is *exercised by at least one proposed scenario*; difficulty, outcome diversity and SLA pressure per scenario are eval-time concerns (plan §8.2 B5 / roadmap eval items).