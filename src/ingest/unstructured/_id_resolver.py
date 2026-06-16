"""Pass 2: multi-strategy identifier resolution for OWASP → graph node mapping.

Resolution cascade (in order):
  1. Programmatic ID match — exact id lookup against existing graph nodes
  2. Text match           — case-insensitive name property match
  3. Cosine similarity    — embed the reference name and vector ANN search
  4. LLM evaluation       — Gemini picks the best candidate or rejects all

All technique IDs in MITREATLAS.md are actually ATT&CK IDs (Txxx format)
despite being hosted on atlas.mitre.org URLs.  They resolve to ExternalRef
nodes, not Technique nodes.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, LiteralString, cast

import neo4j

from src.embed.client import get_embedding
from src.ingest.unstructured._markdown_parser import TechniqueRef, TacticRef

LOGGER = logging.getLogger(__name__)

# Labels to attempt ID match against, in priority order
_CANDIDATE_LABELS = ("Technique", "SubTechnique", "Mitigation", "Tactic", "ExternalRef")


@dataclass(slots=True)
class ResolvedMapping:
    """Result of resolving a single technique/tactic reference."""

    source_id: str          # Original ID from the markdown (e.g. "T1193")
    source_name: str        # Original name from markdown link text
    source_url: str         # Original URL from markdown
    target_node_id: str     # The graph node id this resolved to (or source_id if unresolved)
    target_label: str       # The label of the resolved node (e.g. "Technique", "ExternalRef")
    edge_type: str          # "MAPS_TO" or "REFERENCES"
    confidence: str         # "exact_id" | "name_match" | "semantic" | "llm" | "unresolved"
    resolved: bool = True
    llm_reasoning: str = ""


@dataclass(slots=True)
class ResolutionResult:
    """Full resolution output for one OWASPVuln."""

    vuln_id: str
    mappings: list[ResolvedMapping] = field(default_factory=list)
    new_external_refs: list[dict[str, Any]] = field(default_factory=list)


def _try_exact_id(driver: neo4j.Driver, ref_id: str) -> dict[str, Any] | None:
    """Strategy 1: exact id match against any label in the graph."""
    query = """
    MATCH (n)
    WHERE n.id = $id AND any(lbl IN labels(n) WHERE lbl IN $labels)
    RETURN n.id AS id, n.name AS name, labels(n) AS labels
    LIMIT 1
    """
    records, _, _ = driver.execute_query(
        cast(LiteralString, query),
        id=ref_id,
        labels=list(_CANDIDATE_LABELS),
    )
    if records:
        return {"id": records[0]["id"], "name": records[0]["name"], "label": records[0]["labels"][0]}
    return None


def _try_name_match(driver: neo4j.Driver, name: str) -> dict[str, Any] | None:
    """Strategy 2: case-insensitive name match on Technique/SubTechnique/Mitigation nodes."""
    query = """
    MATCH (n)
    WHERE (n:Technique OR n:SubTechnique OR n:Mitigation)
      AND toLower(n.name) = toLower($name)
    RETURN n.id AS id, n.name AS name, labels(n) AS labels
    LIMIT 1
    """
    records, _, _ = driver.execute_query(cast(LiteralString, query), name=name)
    if records:
        return {"id": records[0]["id"], "name": records[0]["name"], "label": records[0]["labels"][0]}
    return None


def _try_fulltext_search(driver: neo4j.Driver, name: str) -> list[dict[str, Any]]:
    """Strategy 2b: fulltext index search for partial/fuzzy name matching."""
    # Escape Lucene special chars and search the technique_text index
    escaped = name.replace('"', '\\"')
    query = """
    CALL db.index.fulltext.queryNodes('technique_text', $query)
    YIELD node, score
    WHERE score > 0.5
    RETURN node.id AS id, node.name AS name, labels(node) AS labels, score
    ORDER BY score DESC
    LIMIT 5
    """
    records, _, _ = driver.execute_query(
        cast(LiteralString, query),
        query=f'"{escaped}"',
    )
    return [
        {"id": r["id"], "name": r["name"], "label": r["labels"][0], "score": r["score"]}
        for r in records
    ]


def _try_semantic_search(
    driver: neo4j.Driver, name: str, top_k: int = 5
) -> list[dict[str, Any]]:
    """Strategy 3: embed the reference name and find nearest technique nodes."""
    try:
        query_vec = get_embedding(name, task_type="RETRIEVAL_QUERY")
    except Exception:
        LOGGER.warning("Embedding API call failed for '%s', skipping semantic search", name)
        return []

    query = """
    CALL db.index.vector.queryNodes('technique_embedding', $k, $vec)
    YIELD node AS n, score
    RETURN n.id AS id, n.name AS name, labels(n) AS labels, score
    ORDER BY score DESC
    """
    records, _, _ = driver.execute_query(
        cast(LiteralString, query), k=top_k, vec=query_vec
    )
    return [
        {"id": r["id"], "name": r["name"], "label": r["labels"][0], "score": r["score"]}
        for r in records
    ]


def _try_llm_evaluation(
    ref_name: str, candidates: list[dict[str, Any]]
) -> dict[str, Any] | None:
    """Strategy 4: ask Gemini to pick the best candidate or reject all.

    Returns the chosen candidate dict with added 'reasoning' key, or None.
    """
    if not candidates:
        return None

    try:
        from google import genai
        import os, json

        api_key = os.getenv("GOOGLE_API_KEY")
        if not api_key:
            LOGGER.warning("GOOGLE_API_KEY not set, skipping LLM evaluation")
            return None

        client = genai.Client(api_key=api_key)

        candidate_lines = "\n".join(
            f"  {i+1}. [{c['id']}] {c['name']} (label: {c['label']}, score: {c.get('score', 'N/A')})"
            for i, c in enumerate(candidates)
        )

        prompt = f"""You are resolving a mapping from an OWASP LLM Top 10 vulnerability to a MITRE ATLAS knowledge graph.

The OWASP document references a technique called: "{ref_name}"

Here are candidate nodes from the ATLAS graph:
{candidate_lines}

Pick the candidate that best matches the referenced technique's security concept.
If none are a reasonable match, respond with "NONE".

Respond in JSON only:
{{"choice": <1-based index or 0 for none>, "reasoning": "<brief explanation>"}}"""

        response = client.models.generate_content(
            model="gemini-2.0-flash",
            contents=prompt,
        )
        text = response.text.strip()
        # Strip markdown code fences if present
        if text.startswith("```"):
            text = text.split("\n", 1)[1] if "\n" in text else text[3:]
            if text.endswith("```"):
                text = text[:-3]
            text = text.strip()

        result = json.loads(text)
        choice = int(result.get("choice", 0))
        reasoning = result.get("reasoning", "")

        if choice == 0 or choice > len(candidates):
            LOGGER.info("LLM rejected all candidates for '%s': %s", ref_name, reasoning)
            return None

        chosen = candidates[choice - 1].copy()
        chosen["reasoning"] = reasoning
        return chosen

    except Exception:
        LOGGER.exception("LLM evaluation failed for '%s'", ref_name)
        return None


def _build_external_ref_node(
    ref_id: str, ref_name: str, ref_url: str
) -> dict[str, Any]:
    """Build an ExternalRef node dict consistent with mitre_atlas.py's pattern."""
    # Determine source from the URL
    if "attack.mitre.org" in ref_url or "atlas.mitre.org" not in ref_url:
        source = "ATT&CK"
    else:
        source = "ATT&CK"  # MITREATLAS.md IDs are all ATT&CK despite atlas.mitre.org URLs

    return {
        "id": ref_id,
        "label": "ExternalRef",
        "name": ref_name,
        "source": source,
        "url": ref_url,
        "description": ref_name,
        "resolved": False,
        "aux_source_url": None,
    }


def resolve_technique_ref(
    driver: neo4j.Driver,
    ref: TechniqueRef,
    *,
    use_embeddings: bool = True,
    use_llm: bool = True,
) -> ResolvedMapping:
    """Run the full resolution cascade for a single technique reference.

    The ref.id values from MITREATLAS.md are ATT&CK IDs (e.g. T1193) despite
    being labelled as ATLAS.  They should resolve to ExternalRef nodes.
    """
    # Strategy 1: exact id match
    hit = _try_exact_id(driver, ref.id)
    if hit:
        LOGGER.info("✓ Exact ID match: %s → %s (%s)", ref.id, hit["id"], hit["label"])
        edge_type = "MAPS_TO" if hit["label"] in ("Technique", "SubTechnique") else "REFERENCES"
        return ResolvedMapping(
            source_id=ref.id, source_name=ref.name, source_url=ref.url,
            target_node_id=hit["id"], target_label=hit["label"],
            edge_type=edge_type, confidence="exact_id",
        )

    # Strategy 2: name match
    hit = _try_name_match(driver, ref.name)
    if hit:
        LOGGER.info("✓ Name match: '%s' → %s (%s)", ref.name, hit["id"], hit["label"])
        edge_type = "MAPS_TO" if hit["label"] in ("Technique", "SubTechnique") else "REFERENCES"
        return ResolvedMapping(
            source_id=ref.id, source_name=ref.name, source_url=ref.url,
            target_node_id=hit["id"], target_label=hit["label"],
            edge_type=edge_type, confidence="name_match",
        )

    # Strategy 2b: fulltext search
    ft_candidates = _try_fulltext_search(driver, ref.name)

    # Strategy 3: semantic search (if embeddings exist)
    sem_candidates: list[dict[str, Any]] = []
    if use_embeddings:
        sem_candidates = _try_semantic_search(driver, ref.name)

    # Merge and deduplicate candidates
    all_candidates: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for c in ft_candidates + sem_candidates:
        if c["id"] not in seen_ids:
            all_candidates.append(c)
            seen_ids.add(c["id"])

    # If we have a high-confidence semantic match (score > 0.85), use it directly
    if sem_candidates and sem_candidates[0].get("score", 0) > 0.85:
        best = sem_candidates[0]
        LOGGER.info(
            "✓ High-confidence semantic match: '%s' → %s (%s, score=%.3f)",
            ref.name, best["id"], best["label"], best["score"],
        )
        edge_type = "MAPS_TO" if best["label"] in ("Technique", "SubTechnique") else "REFERENCES"
        return ResolvedMapping(
            source_id=ref.id, source_name=ref.name, source_url=ref.url,
            target_node_id=best["id"], target_label=best["label"],
            edge_type=edge_type, confidence="semantic",
        )

    # Strategy 4: LLM evaluation
    if use_llm and all_candidates:
        chosen = _try_llm_evaluation(ref.name, all_candidates[:5])
        if chosen:
            LOGGER.info(
                "✓ LLM chose: '%s' → %s (%s): %s",
                ref.name, chosen["id"], chosen["label"], chosen.get("reasoning", ""),
            )
            edge_type = "MAPS_TO" if chosen["label"] in ("Technique", "SubTechnique") else "REFERENCES"
            return ResolvedMapping(
                source_id=ref.id, source_name=ref.name, source_url=ref.url,
                target_node_id=chosen["id"], target_label=chosen["label"],
                edge_type=edge_type, confidence="llm",
                llm_reasoning=chosen.get("reasoning", ""),
            )

    # Unresolved — will create an ExternalRef node
    LOGGER.info("✗ Unresolved: %s ('%s') — will create ExternalRef", ref.id, ref.name)
    return ResolvedMapping(
        source_id=ref.id, source_name=ref.name, source_url=ref.url,
        target_node_id=ref.id, target_label="ExternalRef",
        edge_type="REFERENCES", confidence="unresolved",
        resolved=False,
    )


def resolve_tactic_ref(
    driver: neo4j.Driver, ref: TacticRef
) -> ResolvedMapping:
    """Resolve an ATT&CK tactic reference — typically creates ExternalRef nodes.

    ATT&CK tactics use TA-prefixed IDs (e.g. TA0002).
    """
    # Try exact ID match first
    hit = _try_exact_id(driver, ref.id)
    if hit:
        LOGGER.info("✓ Tactic exact ID match: %s → %s (%s)", ref.id, hit["id"], hit["label"])
        return ResolvedMapping(
            source_id=ref.id, source_name=ref.name, source_url=ref.url,
            target_node_id=hit["id"], target_label=hit["label"],
            edge_type="REFERENCES", confidence="exact_id",
        )

    # Try name match against Tactic nodes
    query = """
    MATCH (n:Tactic)
    WHERE toLower(n.name) = toLower($name)
    RETURN n.id AS id, n.name AS name, labels(n) AS labels
    LIMIT 1
    """
    records, _, _ = driver.execute_query(cast(LiteralString, query), name=ref.name)
    if records:
        LOGGER.info("✓ Tactic name match: '%s' → %s", ref.name, records[0]["id"])
        return ResolvedMapping(
            source_id=ref.id, source_name=ref.name, source_url=ref.url,
            target_node_id=records[0]["id"], target_label="Tactic",
            edge_type="REFERENCES", confidence="name_match",
        )

    # Unresolved — create ExternalRef
    LOGGER.info("✗ Tactic unresolved: %s ('%s') — will create ExternalRef", ref.id, ref.name)
    return ResolvedMapping(
        source_id=ref.id, source_name=ref.name, source_url=ref.url,
        target_node_id=ref.id, target_label="ExternalRef",
        edge_type="REFERENCES", confidence="unresolved",
        resolved=False,
    )


def resolve_vulnerability(
    driver: neo4j.Driver,
    vuln_id: str,
    technique_refs: list[TechniqueRef],
    tactic_refs: list[TacticRef],
    *,
    use_embeddings: bool = True,
    use_llm: bool = True,
) -> ResolutionResult:
    """Resolve all references for a single OWASP vulnerability."""
    result = ResolutionResult(vuln_id=vuln_id)

    for ref in technique_refs:
        mapping = resolve_technique_ref(
            driver, ref, use_embeddings=use_embeddings, use_llm=use_llm
        )
        result.mappings.append(mapping)

        # If unresolved, we need to create an ExternalRef node
        if not mapping.resolved:
            ext_node = _build_external_ref_node(ref.id, ref.name, ref.url)
            result.new_external_refs.append(ext_node)

    for ref in tactic_refs:
        mapping = resolve_tactic_ref(driver, ref)
        result.mappings.append(mapping)

        if not mapping.resolved:
            ext_node = _build_external_ref_node(ref.id, ref.name, ref.url)
            ext_node["source"] = "ATT&CK"
            result.new_external_refs.append(ext_node)

    return result