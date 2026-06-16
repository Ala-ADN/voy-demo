"""Three-pass OWASP LLM Top 10 ingestor.

Parses both MITREATLAS.md and MITREATT&CK.md mapping files, resolves
technique/tactic references to existing graph nodes (or creates ExternalRef
nodes for unresolved ATT&CK IDs), and tags mitigation text as structured
OWASPControl nodes via Gemini.

Usage:
    ingestor = OWASPLLMIngestor(driver)
    raw = ingestor.load_source({
        "atlas_mapping": "path/to/MITREATLAS.md",
        "attack_mapping": "path/to/MITREATT&CK.md",
    })
    graph_data = ingestor.transform(raw)
    ingestor.flush_to_graph(graph_data, provenance_meta)
"""

from __future__ import annotations

import logging
from typing import Any, LiteralString, cast

import neo4j

from src.ingest.base import GenericStructuredIngestor
from src.ingest.unstructured._markdown_parser import (
    ParsedVulnerability,
    parse_mapping_file,
)
from src.ingest.unstructured._id_resolver import (
    resolve_vulnerability,
    ResolutionResult,
)
from src.ingest.unstructured._llm_extractor import extract_controls

LOGGER = logging.getLogger(__name__)


class OWASPLLMIngestor(GenericStructuredIngestor):
    """Full implementation of the three-pass OWASP unstructured ingestion pipeline.

    Pass 1: Markdown parsing (deterministic, no LLM)
    Pass 2: ID resolution cascade (exact → name → semantic → LLM)
    Pass 3: Control tagging (one Gemini call per vulnerability)
    """

    def __init__(
        self,
        driver: neo4j.Driver | None = None,
        *,
        use_embeddings: bool = True,
        use_llm: bool = True,
    ) -> None:
        self.driver = driver
        self.use_embeddings = use_embeddings
        self.use_llm = use_llm

    def load_source(self, file_paths: dict[str, str] | str) -> dict[str, list[ParsedVulnerability]]:
        """Load and parse one or both OWASP mapping markdown files.

        Accepts either:
          - A dict with keys 'atlas_mapping' and/or 'attack_mapping'
          - A single file path string (backward compat)
        """
        if isinstance(file_paths, str):
            with open(file_paths, "r", encoding="utf-8") as f:
                text = f.read()
            return {"atlas_mapping": parse_mapping_file(text, source_file=file_paths)}

        result: dict[str, list[ParsedVulnerability]] = {}

        for key in ("atlas_mapping", "attack_mapping"):
            path = file_paths.get(key)
            if path:
                with open(path, "r", encoding="utf-8") as f:
                    text = f.read()
                result[key] = parse_mapping_file(text, source_file=path)
                LOGGER.info(
                    "Parsed %d vulnerabilities from %s (%s)",
                    len(result[key]), key, path,
                )

        return result

    def transform(
        self, raw_data: dict[str, list[ParsedVulnerability]]
    ) -> dict[str, list[dict[str, Any]]]:
        """Run the three-pass pipeline and produce nodes + edges for flush_to_graph.

        Merges data from both mapping files into unified OWASPVuln nodes.
        """
        if self.driver is None:
            raise RuntimeError(
                "A Neo4j driver is required for transform — resolution queries the live graph."
            )

        # Merge parsed vulns by ID across both source files
        merged: dict[str, ParsedVulnerability] = {}
        for source_key, vulns in raw_data.items():
            for vuln in vulns:
                if vuln.id in merged:
                    existing = merged[vuln.id]
                    # Merge technique refs (dedup by id)
                    existing_tech_ids = {r.id for r in existing.technique_refs}
                    for ref in vuln.technique_refs:
                        if ref.id not in existing_tech_ids:
                            existing.technique_refs.append(ref)
                            existing_tech_ids.add(ref.id)
                    # Merge tactic refs
                    existing_tactic_ids = {r.id for r in existing.tactic_refs}
                    for ref in vuln.tactic_refs:
                        if ref.id not in existing_tactic_ids:
                            existing.tactic_refs.append(ref)
                            existing_tactic_ids.add(ref.id)
                    # Merge mitigation bullets (dedup)
                    existing_mits = set(existing.mitigation_bullets)
                    for m in vuln.mitigation_bullets:
                        if m not in existing_mits:
                            existing.mitigation_bullets.append(m)
                            existing_mits.add(m)
                else:
                    merged[vuln.id] = vuln

        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []

        for vuln_id in sorted(merged.keys()):
            vuln = merged[vuln_id]
            LOGGER.info("═══ Processing %s: %s ═══", vuln.id, vuln.name)

            # --- OWASPVuln node ---
            vuln_node = {
                "id": vuln.id,
                "label": "OWASPVuln",
                "name": vuln.name,
                "description": vuln.description,
                "source_version": "2023.1",
                "source_file": vuln.source_file,
            }
            nodes.append(vuln_node)

            # --- Pass 2: resolve technique/tactic references ---
            resolution = resolve_vulnerability(
                self.driver,
                vuln.id,
                vuln.technique_refs,
                vuln.tactic_refs,
                use_embeddings=self.use_embeddings,
                use_llm=self.use_llm,
            )

            # Add ExternalRef nodes for unresolved references
            seen_ext_ids: set[str] = set()
            for ext_node in resolution.new_external_refs:
                if ext_node["id"] not in seen_ext_ids:
                    nodes.append(ext_node)
                    seen_ext_ids.add(ext_node["id"])

            # Add edges from resolution
            for mapping in resolution.mappings:
                edge = {
                    "id": f"rel-{vuln.id}-{mapping.edge_type}-{mapping.target_node_id}",
                    "source_ref": vuln.id,
                    "target_ref": mapping.target_node_id,
                    "type": mapping.edge_type,
                    "confidence": mapping.confidence,
                }
                if mapping.llm_reasoning:
                    edge["llm_reasoning"] = mapping.llm_reasoning
                edges.append(edge)

                LOGGER.info(
                    "  %s -[%s {%s}]-> %s (%s)",
                    vuln.id, mapping.edge_type, mapping.confidence,
                    mapping.target_node_id, mapping.target_label,
                )

            # --- Pass 3: extract controls from mitigation bullets ---
            if vuln.mitigation_bullets:
                control_result = extract_controls(
                    vuln.mitigation_bullets,
                    vuln_context=f"{vuln.id}: {vuln.name}",
                )

                for i, ctrl in enumerate(control_result.get("controls", [])):
                    ctrl_id = f"{vuln.id}-CTRL-{i+1:02d}"
                    ctrl_node = {
                        "id": ctrl_id,
                        "label": "OWASPControl",
                        "text": ctrl["text"],
                        "owner": ctrl["owner"],
                        "control_type": ctrl["control_type"],
                    }
                    nodes.append(ctrl_node)

                    edges.append({
                        "id": f"rel-{vuln.id}-HAS_CONTROL-{ctrl_id}",
                        "source_ref": vuln.id,
                        "target_ref": ctrl_id,
                        "type": "HAS_CONTROL",
                    })

                    LOGGER.info(
                        "  %s -[HAS_CONTROL]-> %s (owner=%s, type=%s)",
                        vuln.id, ctrl_id, ctrl["owner"], ctrl["control_type"],
                    )

        LOGGER.info(
            "Transform complete: %d nodes, %d edges",
            len(nodes), len(edges),
        )
        return {"nodes": nodes, "edges": edges}

    def flush_to_graph(
        self,
        target_data: dict[str, list[dict[str, Any]]],
        provenance_meta: dict[str, Any],
    ) -> None:
        """Write OWASP nodes and edges to Neo4j.

        Uses the same MERGE+APOC pattern as AtlasNativeIngestor.flush_to_graph
        for consistency.
        """
        if self.driver is None:
            raise RuntimeError("A Neo4j driver is required to flush OWASP data to the graph.")

        # Group nodes by label and MERGE each group
        labels = sorted({node["label"] for node in target_data["nodes"]})

        for label in labels:
            subset = [n for n in target_data["nodes"] if n["label"] == label]
            if not subset:
                continue

            node_query = f"""
            UNWIND $nodes AS node
            MERGE (n:{label} {{id: node.id}})
            SET n += node,
                n.source_commit = $meta.commit,
                n.ingested_at = $meta.timestamp
            """
            self.driver.execute_query(
                cast(LiteralString, node_query),
                nodes=subset,
                meta=provenance_meta,
            )
            LOGGER.info("Flushed %d %s nodes", len(subset), label)

        # Create edges using APOC for dynamic relationship types
        edge_query = """
        UNWIND $edges AS edge
        MATCH (source {id: edge.source_ref})
        MATCH (target {id: edge.target_ref})
        CALL apoc.create.relationship(source, edge.type, {
            id: edge.id,
            confidence: edge.confidence,
            source_commit: $meta.commit,
            ingested_at: $meta.timestamp
        }, target) YIELD rel
        RETURN count(rel)
        """

        # Split edges into those with confidence and those without
        edges_with_conf = [e for e in target_data["edges"] if "confidence" in e]
        edges_without_conf = [e for e in target_data["edges"] if "confidence" not in e]

        if edges_with_conf:
            self.driver.execute_query(
                cast(LiteralString, edge_query),
                edges=edges_with_conf,
                meta=provenance_meta,
            )
            LOGGER.info("Flushed %d edges (with confidence)", len(edges_with_conf))

        if edges_without_conf:
            # HAS_CONTROL edges don't have confidence
            simple_edge_query = """
            UNWIND $edges AS edge
            MATCH (source {id: edge.source_ref})
            MATCH (target {id: edge.target_ref})
            CALL apoc.create.relationship(source, edge.type, {
                id: edge.id,
                source_commit: $meta.commit,
                ingested_at: $meta.timestamp
            }, target) YIELD rel
            RETURN count(rel)
            """
            self.driver.execute_query(
                cast(LiteralString, simple_edge_query),
                edges=edges_without_conf,
                meta=provenance_meta,
            )
            LOGGER.info("Flushed %d edges (controls)", len(edges_without_conf))

        total_nodes = len(target_data["nodes"])
        total_edges = len(target_data["edges"])
        LOGGER.info("✅ OWASP ingestion complete: %d nodes, %d edges", total_nodes, total_edges)