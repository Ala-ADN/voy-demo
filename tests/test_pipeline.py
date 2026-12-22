"""Source contracts and failure paths. No quality labels or external services."""

import json
from unittest.mock import Mock

import pytest

from scripts.run_ingest import MAPPINGS, build, options
from src.agent import tools
from src.embed import client
from src.graph.store import prepare
from src.ingest.unstructured._llm_extractor import apply_tags
from src.ingest.unstructured._markdown_parser import parse_mapping_file


@pytest.fixture(scope="module")
def parts():
    return build(options(["--include-case-studies", "--no-llm", "--no-embeddings"]))


def test_no_provider_even_with_key(monkeypatch):
    monkeypatch.setenv("GOOGLE_API_KEY", "unused-stub")

    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected provider request")

    monkeypatch.setattr("google.genai.Client", forbidden)
    monkeypatch.setattr("httpx.get", forbidden)
    controls = build(options(["--skip-atlas", "--no-llm", "--no-embeddings"]))["owasp"][
        "nodes"
    ]
    assert sum(n.get("owner") == "UNKNOWN" for n in controls) == 60


def test_missing_input(tmp_path):
    with pytest.raises(FileNotFoundError):
        build(options(["--owasp-attack-mapping", str(tmp_path / "missing.md")]))


def test_tactics_and_singular_controls():
    risks = parse_mapping_file((MAPPINGS / "MITREATT&CK.md").read_text())
    assert sum(len(v.mitigation_bullets) for v in risks) == 20
    first = risks[0].refs[0]
    assert (first.id, first.original_id) == ("TA0002", "T1059")
    assert first.warning
    assert len(risks[8].refs) == 2 and not risks[8].refs[0].id


def test_identity_and_evidence(parts):
    nodes, edges, _ = prepare(parts)
    assert sum(n["label"] == "Technique" for n in nodes) == 170
    assert sum(n["label"] == "CaseStudy" and bool(n["date"]) for n in nodes) == 57
    assert len({e["id"] for e in edges}) == len(edges)
    steps = [
        e["step_id"]
        for e in edges
        if e["start"] == "AML.T0016.001" and e["end"] == "AML.CS0030"
    ]
    assert steps == ["S03", "S05"]
    assert (
        sum(e["type"] == "MITIGATES" and bool(e["description"]) for e in edges) == 246
    )
    assert all(e["status"] == "pending" for e in edges if e["type"] == "SUGGESTS")
    assert all(n["revision"] and n["locator"] for n in nodes)


def test_enrichment_does_not_rewrite_claims(parts, tmp_path):
    file = tmp_path / "stix.json"
    file.write_text(
        json.dumps(
            {
                "objects": [
                    {
                        "name": "Sample",
                        "external_references": [
                            {"source_name": "mitre-attack", "external_id": "T1059"}
                        ],
                    }
                ]
            }
        )
    )
    enriched = build(options(["--attack-stix", str(file), "--include-case-studies"]))

    def suggestions(p):
        return [r for r in prepare(p)[1] if r["type"] == "SUGGESTS"]

    assert suggestions(parts) == suggestions(enriched)


def test_bad_model_output_preserves_source():
    controls = [{"id": "one", "text": "original"}, {"id": "two", "text": "next"}]
    with pytest.raises(ValueError):
        apply_tags(controls, {})
    tag = {"owner": "OPERATOR", "control_type": "AUDIT"}
    apply_tags(
        controls,
        {"controls": [dict(id="two", **tag), dict(id="one", text="rewritten", **tag)]},
    )
    assert [c["text"] for c in controls] == ["original", "next"]


def test_vector_format_and_validation(monkeypatch):
    api = Mock()
    monkeypatch.setattr(client, "client", lambda: api)
    api.models.embed_content.return_value.embeddings = [Mock(values=[1.0] * 768)]
    client.get_embedding("example")
    kwargs = api.models.embed_content.call_args.kwargs
    assert kwargs["contents"] == "task: search result | query: example"
    assert "task_type" not in kwargs["config"]
    api.models.embed_content.return_value.embeddings = [Mock(values=[1.0])]
    with pytest.raises(ValueError):
        client.get_embedding("example", "RETRIEVAL_DOCUMENT")


def test_unknown_graph(monkeypatch):
    monkeypatch.setattr(tools, "rows", lambda *a, **kw: [])
    assert tools.get_subgraph("unknown") == {
        "status": "not_found",
        "nodes": [],
        "edges": [],
    }
    assert tools.search_techniques("AML.T9999")["items"] == []


def test_guarded_types_and_endpoints():
    with pytest.raises(ValueError, match="unmatched endpoint"):
        prepare(
            {
                "fixture": {
                    "nodes": [{"label": "Technique", "id": "a"}],
                    "edges": [
                        {"type": "ACHIEVES", "id": "e", "start": "a", "end": "b"}
                    ],
                }
            }
        )


def test_assisted_search_cannot_create_new_ids(monkeypatch):
    from src.agent import prompts

    api = Mock()
    monkeypatch.setattr(prompts, "client", lambda: api)
    monkeypatch.setenv("VOY_ASSISTED_SEARCH", "1")
    api.models.generate_content.return_value.text = '{"id":"outside"}'
    assert (
        prompts.select_technique("example", [{"id": "known", "name": "Example"}])
        is None
    )
    api.models.generate_content.return_value.text = '{"id":"known"}'
    assert (
        prompts.select_technique("example", [{"id": "known", "name": "Example"}])
        == "known"
    )


def test_prompt_displays_reviewed_claims_only(monkeypatch):
    from src.agent import prompts

    risk = dict(
        id="LLM00@sample",
        name="Sample risk",
        label="OWASPVuln",
        edition="sample",
        controls=[],
        reviewed=[],
        claims=[{"proposal": {"status": "pending"}, "candidate": {"id": "example"}}],
    )
    monkeypatch.setattr(
        prompts,
        "lookup",
        lambda _: dict(status="ok", node=risk, independent_search={"items": []}),
    )
    response = prompts.answer("LLM00")
    assert "No reviewed ATLAS link" in response and "example" not in response
