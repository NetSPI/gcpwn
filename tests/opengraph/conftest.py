from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

FIXTURES_DIR = Path(__file__).parent / "fixtures"


class FakeSession:
    """In-memory session for OpenGraph pipeline tests (no live GCP or DB required).

    ``get_data(table_name)`` returns rows from the ``tables`` dict.  All other
    methods return empty lists so the pipeline runs without credentials.
    """

    def __init__(self, tables: dict, *, actions=None, session_rows=None):
        self._tables = tables
        self._actions = actions or []
        self._session_rows = session_rows or []

    def get_data(self, table_name, columns="*", conditions=None, *, where=None, params=None):
        return [dict(row) for row in self._tables.get(str(table_name), [])]

    def get_actions(self):
        return [dict(a) for a in self._actions]

    def get_session_data(self, table=None, columns=None, **kwargs):
        return [dict(r) for r in self._session_rows]


def load_fixture(name: str) -> dict:
    """Load a fixture JSON file from tests/opengraph/fixtures/."""
    path = FIXTURES_DIR / name
    with open(path) as fh:
        data = json.load(fh)
    # strip _note / _context metadata keys before passing to FakeSession
    return {k: v for k, v in data.items() if not k.startswith("_")}


def _edges(context) -> set[tuple[str, str, str]]:
    return {(e.source_id, e.edge_type, e.destination_id) for e in context.builder.edge_map.values()}


def _edges_of_type(context, edge_type: str) -> set[tuple[str, str, str]]:
    return {e for e in _edges(context) if e[1] == edge_type}
