# ADR-0007: Documentation diagrams with diagram-design and a project profile

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** BLUESHIFT project

## Context

The project needs documentation that explains the architecture, case lifecycle and approval handshake. The
`diagram-design` skill produces editorial, self-contained HTML/SVG diagrams with automated checks, but its first
run in a new project must choose a skin.

## Decision

- Use the `diagram-design` skill for the documentation set in `docs/`.
- Create a named profile `blueshift` (`~/.diagram-design/profiles/blueshift.md`) with BLUESHIFT dark tokens
  (`#060a0c` paper, `#e8f0ec` ink, `#5ff2c8` accent, `#6db8ff` link) and bind this project with
  `.diagram-design` → `profile: blueshift`.
- Ship three diagrams plus a hub: `docs/index.html`, `architecture.html`, `incident-lifecycle.html`,
  `approval-sequence.html`; serve `docs/` at `/docs/` from FastAPI.
- Each diagram was validated during authoring with the diagram-design toolchain's geometry checks (not vendored in
  this repo); previews are rendered to a scratch directory for visual review, not stored beside deliverables.
- Typography stays the skill's three roles (Instrument Serif / Geist / Geist Mono).

## Consequences

### Positive
- Consistent dark documentation matching the dashboard; diagrams are self-contained and verifiable.
- The project marker makes future diagram runs pick up the BLUESHIFT skin automatically.
- `/docs/` is one click from the dashboard footer.

### Negative / trade-offs
- The profile lives in the user's home directory (`~/.diagram-design/profiles/`), not in the repo; another machine
  must recreate it (the marker alone will not resolve).
- HTML/SVG diagrams are not exported to PNG/PDF by default; Playwright is not installed in the skill environment,
  so previews use the browser harness instead of `export_png.py`.
- Hand-authored SVG coordinates require reruns of the geometry checker after edits.

## Alternatives considered

- **Mermaid/Graphviz** — rejected; less editorial and no built-in geometry checks.
- **Default light editorial skin** — rejected by the project owner; docs should match the dark war-room UI.
- **Embedding diagrams in README as images** — rejected for now; standalone HTML keeps interactions and fonts.

## References

- `docs/index.html`, `docs/architecture.html`, `docs/incident-lifecycle.html`, `docs/approval-sequence.html`
- `.diagram-design`, `~/.diagram-design/profiles/blueshift.md`
