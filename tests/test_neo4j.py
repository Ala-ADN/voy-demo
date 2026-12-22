"""Run only against a disposable server with VOY_TEST_DB=1."""

import asyncio
import os
from copy import deepcopy
from unittest.mock import Mock

import pytest
from google.adk.cli.utils.agent_loader import AgentLoader
from google.adk.runners import InMemoryRunner
from google.genai import types

from scripts.review import main as review
from scripts.run_ingest import build, options
from src.agent import tools
from src.config import connect
from src.embed import embedder
from src.embed.context_builder import CONTEXT_QUERY, context
from src.graph.schema import apply_schema
from src.graph.store import decide, publish, report, rollback

pytestmark = pytest.mark.skipif(
    os.getenv("VOY_TEST_DB") != "1", reason="requires disposable Neo4j"
)


@pytest.fixture(scope="module")
def db():
    with connect() as driver:
        apply_schema(driver)
        yield driver


@pytest.fixture(scope="module")
def data():
    return build(options(["--include-case-studies"]))


def test_live_evidence_and_adk(db, data):
    def identities():
        rows = tools.rows("""MATCH (n:VoyLive)
            OPTIONAL MATCH (n)-[r]->(m)
            RETURN n.id AS id, n.revision AS revision, r.id AS edge,
                   r.revision AS source, m.id AS target
            ORDER BY id, edge""")
        assert len({r["id"] for r in rows}) == 460
        edges = [r["edge"] for r in rows if r["edge"]]
        assert len(edges) == len(set(edges)) == 1180
        return rows

    first = publish(db, data)
    initial = identities()
    second = publish(db, data)
    assert initial == identities()
    assert first["nodes"] == second["nodes"] and first["edges"] == second["edges"]
    assert second["changes"] == dict(added=0, removed=0, changed=0)
    d = tools.lookup("AML.T0051")
    assert len(d["mitigations"]) == 6 and len(d["children"]) == 3
    assert len(d["cases"]["items"]) == 1 and d["cases"]["items"][0]["date"]
    assert "embedding" not in d["node"]
    assert tools.lookup("LLM01")["node"]["claims"]
    graph = tools.get_subgraph("AML.T0051", hops=2)
    assert 0 < len(graph["edges"]) <= 50
    ids = {n["id"] for n in graph["nodes"]}
    assert all({r["start"], r["end"]} <= ids for r in graph["edges"])
    assert report(db)["snapshot"] == second["snapshot"]

    async def ask():
        loader = AgentLoader("agents")
        assert loader.list_agents() == ["voy"]
        runner = InMemoryRunner(agent=loader.load_agent("voy"), app_name="voy")
        try:
            session = await runner.session_service.create_session(
                app_name="voy", user_id="tester"
            )
            message = types.Content(
                role="user",
                parts=[types.Part(text="What mitigations apply to AML.T0051?")],
            )
            return [
                event.content.parts[0].text
                async for event in runner.run_async(
                    user_id="tester", session_id=session.id, new_message=message
                )
                if event.is_final_response()
            ]
        finally:
            await runner.close()

    assert "AML.M0020" in asyncio.run(ask())[-1]
    texts = {
        r["id"]: context(r)
        for r in tools.rows(CONTEXT_QUERY, snapshot=second["snapshot"])
    }
    assert texts["AML.T0051"].count("Mitigation: ") == 6
    assert texts["AML.T0051"].count("Child: ") == 3
    assert "Tactic: AML.TA0005" in texts["AML.T0051"]
    assert "Technique: AML.T0051" in texts["AML.M0020"]
    assert (
        tools.search_techniques("prompt injection", "combined")["mode"]
        == "lexical_fallback"
    )
    assert tools.get_techniques_by_tactic("AML.TA0005")


def test_review_and_rollback(db, data):
    publish(db, data)
    claim = next(c for c in tools.review_queue() if c["proposal"])
    p = claim["proposal"]
    review(
        [
            "decide",
            p["id"],
            p["evidence"],
            "uncertain",
            "--note",
            "Temporary integration test",
        ]
    )

    def status():
        return next(
            c["proposal"]["status"]
            for c in tools.review_queue()
            if c["proposal"] and c["proposal"]["id"] == p["id"]
        )

    snapshot = publish(db, {"owasp": data["owasp"]})
    assert status() == "uncertain"
    changed = deepcopy(data["owasp"])
    ref = next(n for n in changed["nodes"] if n["id"] == claim["reference"]["id"])
    ref["caveat"] = "Changed source"
    dead = next(n for n in changed["nodes"] if n["label"] == "OWASPControl")
    changed["nodes"].remove(dead)
    changed["edges"] = [e for e in changed["edges"] if e["end"] != dead["id"]]
    publish(db, {"owasp": changed})
    assert tools.detail(dead["id"]) is None and status() == "changed"
    with pytest.raises(ValueError):
        decide(db, p["id"], p["evidence"], "accepted", "Stale")
    assert rollback(db) == snapshot["snapshot"]
    assert tools.detail(dead["id"]) and status() == "uncertain"


def test_embeddings_atomic_and_cached(db, data, monkeypatch):
    previous = publish(db, data)
    fake = Mock(side_effect=RuntimeError("unavailable"))
    monkeypatch.setattr(embedder, "get_embedding", fake)
    with pytest.raises(RuntimeError, match="No vectors published"):
        publish(db, data, embeddings=True)
    assert report(db)["snapshot"] == previous["snapshot"]
    vector = [0.1] * 768
    fake.side_effect = None
    fake.return_value = vector
    result = publish(db, data, embeddings=True)
    assert result["vectors"]["eligible"] == 215
    fake.reset_mock()
    assert embedder.embed_nodes(db)["provider_calls"] == 0
    fake.assert_not_called()
    monkeypatch.setattr(tools, "get_embedding", lambda text: vector)
    result = tools.search_techniques("prompt injection", "combined")
    assert result["mode"] == "combined" and result["items"]
    assert len({r["id"] for r in result["items"]}) == len(result["items"])
    monkeypatch.setattr(tools, "get_embedding", Mock(side_effect=ValueError))
    assert (
        tools.search_techniques("prompt injection", "combined")["mode"]
        == "lexical_fallback"
    )
