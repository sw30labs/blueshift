"""Neo4j client wrapper for the BLUESHIFT coverage graph (ADR-0009).

Only module in app.graph that imports the neo4j driver. Everything degrades
through GraphStore.available: when Neo4j is down or disabled, analytics fall
back to app.graph.fallback (same JSON shapes) and the simulator is unaffected.

Env:
  BLUESHIFT_GRAPH_ENABLED   1/0; default auto (probe the URI once)
  BLUESHIFT_NEO4J_URI       default bolt://localhost:7687
  BLUESHIFT_NEO4J_USER      default neo4j
  BLUESHIFT_NEO4J_PASSWORD  default 'blueshift' (dev default; set in .env)
  BLUESHIFT_GRAPH_DATABASE  default neo4j
"""
from __future__ import annotations

import os

DEFAULT_URI = os.environ.get("BLUESHIFT_NEO4J_URI", "bolt://localhost:7687")
DEFAULT_USER = os.environ.get("BLUESHIFT_NEO4J_USER", "neo4j")
_getenv = os.environ.get
DEFAULT_PASSWORD = _getenv("BLUESHIFT_NEO4J_PASSWORD", "blueshift")
DEFAULT_DATABASE = os.environ.get("BLUESHIFT_GRAPH_DATABASE", "neo4j")


def graph_enabled() -> bool:
    v = os.environ.get("BLUESHIFT_GRAPH_ENABLED", "").strip()
    if v in ("0", "false", "no"):
        return False
    if v in ("1", "true", "yes"):
        return True
    return True  # auto: probe on first use


class GraphStore:
    """Lazy, failure-tolerant Neo4j session holder."""

    def __init__(self, uri: str | None = None, user: str | None = None,
                 password: str | None = None, database: str | None = None):
        self.uri = uri or DEFAULT_URI
        self.user = user or DEFAULT_USER
        self.password = password or DEFAULT_PASSWORD
        self.database = database or DEFAULT_DATABASE
        self._driver = None
        self._available: bool | None = None
        self._reason = ""

    # ------------------------------------------------------------------ connectivity
    @property
    def available(self) -> bool:
        if self._available is None:
            try:
                from neo4j import GraphDatabase
                self._driver = GraphDatabase.driver(self.uri, auth=(self.user, self.password))
                self._driver.verify_connectivity()
                self._available = True
            except Exception as e:  # pragma: no cover - env dependent
                self._available = False
                self._reason = f"{type(e).__name__}: {e}"[:200]
        return self._available

    @property
    def reason(self) -> str:
        self.available
        return self._reason

    def close(self):
        if self._driver is not None:
            try:
                self._driver.close()
            except Exception:
                pass
            self._driver = None
        self._available = None

    # ------------------------------------------------------------------ queries
    def query(self, cypher: str, **params) -> list[dict]:
        if not self.available:
            raise RuntimeError(f"neo4j unavailable: {self.reason}")
        with self._driver.session(database=self.database) as session:
            result = session.run(cypher, **params)
            return [r.data() for r in result]

    def run_statements(self, statements: list[tuple[str, dict]]) -> int:
        """Execute (cypher, params) statements sequentially. Returns statement count."""
        if not self.available:
            raise RuntimeError(f"neo4j unavailable: {self.reason}")
        with self._driver.session(database=self.database) as session:
            for cypher, params in statements:
                session.run(cypher, **params)
        return len(statements)

    def counts(self) -> dict:
        labels = ["Scenario", "Alert", "Entity", "IOC", "Technique", "Tactic", "Playbook",
                  "Outcome", "Run", "Case", "KBEntry"]
        out = {}
        for lab in labels:
            rows = self.query(f"MATCH (n:{lab}) RETURN count(n) AS c")
            out[lab.lower()] = rows[0]["c"] if rows else 0
        rels = ["CONTAINS", "USES", "MAPS_TO", "SELECTS", "ON_ENTITY", "HAS_IOC", "MENTIONS",
                "EXERCISES", "HAS_CASE", "ABOUT", "RESOLVED_AS", "EXERCISED", "FOR", "FOR_SCENARIO"]
        for rel in rels:
            rows = self.query(f"MATCH ()-[r:{rel}]->() RETURN count(r) AS c")
            out["edges." + rel.lower()] = rows[0]["c"] if rows else 0
        rows = self.query("MATCH (m:Meta {key: 'coverage'}) RETURN m.graph_version AS v, m.built_at AS b, m.batch AS batch")
        out["meta"] = rows[0] if rows else None
        return out


_store: GraphStore | None = None


def store() -> GraphStore:
    global _store
    if _store is None:
        _store = GraphStore()
    return _store