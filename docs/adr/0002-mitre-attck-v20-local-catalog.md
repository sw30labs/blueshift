# ADR-0002: Local MITRE ATT&CK v20.1 catalog for Enterprise and Mobile

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** BLUESHIFT project

## Context

Scenario alerts, IOCs and knowledge notes need credible ATT&CK technique IDs, and agents need technique context
during triage and investigation. Fetching MITRE at runtime would add network latency and a failure mode to every
shift. Mobile techniques matter for BEC scenarios (phishing, token theft) and should not be ignored.

## Decision

`app/mitre/attack_v20.json` is a compact local catalog built by `scripts/fetch_mitre.py` from the MITRE ATT&CK
STIX bundles, version 20.1: 718 Enterprise + 137 Mobile = 855 techniques/subtechniques with name, tactics, parent,
description and URL. `app/mitre/__init__.py` loads it and exposes `lookup`, `resolve`, `validate_ids`.

- Scenario alerts and IOCs are validated against the catalog at load; unknown IDs raise `ValueError`.
- Curated knowledge notes are validated the same way.
- Agents get a `lookup_mitre` tool; the case brief lists suspected techniques; the dossier renders Enterprise and
  Mobile chips; the footer and snapshot report the catalog version.

## Consequences

### Positive
- Fully offline and deterministic; no external dependency during a shift.
- Mobile techniques are first-class (e.g. T1660 Phishing, T1635 Steal Application Access Token in BEC).
- Invalid ATT&CK IDs are caught before a scenario runs.

### Negative / trade-offs
- Catalog updates are manual: re-run `scripts/fetch_mitre.py` when MITRE releases a new version.
- Catalog stores technique metadata, not full STIX relationships (groups, software, mitigations).
- Mobile coverage is limited to what the Mobile ATT&CK bundle publishes.

## Alternatives considered

- **Live MITRE TAXII/API** — rejected for latency and availability; the local catalog is enough for simulation.
- **Hardcoded ID lists** — rejected; drifts and does not validate.
- **Enterprise-only catalog** — rejected; would drop the mobile token-theft story in BEC.

## References

- `scripts/fetch_mitre.py`, `app/mitre/__init__.py`, `app/mitre/attack_v20.json`
- `app/scenarios/scenarios.yaml`
