import logging
import yaml
from typing import Any, Dict, List, LiteralString, cast

import requests
import neo4j
from src.ingest.base import GenericStructuredIngestor
from atlas import schemas


LOGGER = logging.getLogger(__name__)


def _slug(value: str) -> str:
    return value.lower().replace(" ", "-")


def get_latest_attack_stix_json(domain: str = "enterprise-attack") -> dict:
    resp = requests.get(
        f"https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/{domain}/{domain}.json",
        timeout=30,
    )
    resp.raise_for_status()
    return resp.json()


def _attack_lookup_from_stix(stix_json: dict) -> Dict[str, Dict[str, str]]:
    lookup: Dict[str, Dict[str, str]] = {}
    for obj in stix_json.get("objects", []):
        obj_type = obj.get("type")
        if obj_type not in {"attack-pattern", "x-mitre-tactic", "x-mitre-matrix"}:
            continue

        name = obj.get("name") or obj.get("id")
        description = obj.get("description", "")
        for ref in obj.get("external_references", []):
            external_id = ref.get("external_id")
            if not external_id:
                continue
            lookup[external_id] = {
                "title": name,
                "description": description,
                "url": ref.get("url") or "",
                "type": obj_type,
            }
    return lookup

class AtlasNativeIngestor(GenericStructuredIngestor):
    def __init__(self, driver: neo4j.Driver, include_attack: bool = False, include_case_studies: bool = False):
        self.driver = driver
        self.include_attack = include_attack
        self.include_case_studies = include_case_studies

    @staticmethod
    def _upsert_node(nodes_by_key: Dict[tuple[str, str], Dict[str, Any]], node: Dict[str, Any]) -> None:
        nodes_by_key[(node["label"], node["id"])] = node

    def load_source(self, file_path: str) -> schemas.AtlasExport:
        """Loads the YAML and validates it directly against MITRE's Pydantic schemas."""
        with open(file_path, "r", encoding="utf-8") as f:
            payload = yaml.safe_load(f)
            
        return schemas.AtlasExport(**payload)

    def transform(self, raw_data: schemas.AtlasExport) -> Dict[str, List[Dict[str, Any]]]:
        """Maps raw format into normalized dictionaries for nodes and edges.
        
        Matches the GenericStructuredIngestor contract exactly.
        """
        nodes_by_key: Dict[tuple[str, str], Dict[str, Any]] = {}
        edges: List[Dict[str, Any]] = []
        case_study_ids = set(raw_data.case_studies.keys())
        attack_lookup: Dict[str, Dict[str, str]] = {}

        if self.include_attack:
            try:
                attack_lookup = _attack_lookup_from_stix(get_latest_attack_stix_json())
                LOGGER.info(
                    "Loaded ATT&CK STIX lookup with %d external references",
                    len(attack_lookup),
                )
            except Exception:
                LOGGER.exception(
                    "Failed to fetch ATT&CK STIX bundle; continuing with ATLAS-only metadata"
                )

        # Resolve ExternalRef IDs using the ATLAS export first, then ATT&CK
        # STIX if include_attack is enabled. No local STIX file reads.

        def add_attack_reference(source_node: Dict[str, Any], attack_reference: Any) -> None:
            # Base node
            external_ref_node: Dict[str, Any] = {
                "id": attack_reference.id,
                "label": "ExternalRef",
                "name": attack_reference.id,
                "source": "ATT&CK",
                "url": str(attack_reference.url),
                "description": "",
                "resolved": False,
                "aux_title": None,
                "aux_description": None,
                "aux_source_url": None,
            }

            # First, resolve against the ATLAS export itself: some ExternalRef ids
            # refer to ATLAS tactics/techniques already present in `raw_data`.
            if attack_reference.id in raw_data.tactics:
                t = raw_data.tactics[attack_reference.id]
                external_ref_node["resolved"] = True
                external_ref_node["aux_title"] = t.name
                external_ref_node["aux_description"] = t.description or ""
                external_ref_node["aux_source_url"] = str(getattr(t, "url", "")) or external_ref_node["url"]
            elif attack_reference.id in raw_data.techniques:
                tx = raw_data.techniques[attack_reference.id]
                external_ref_node["resolved"] = True
                external_ref_node["aux_title"] = tx.name
                external_ref_node["aux_description"] = tx.description or ""
                external_ref_node["aux_source_url"] = str(getattr(tx, "url", "")) or external_ref_node["url"]
            elif attack_reference.id in raw_data.mitigations:
                m = raw_data.mitigations[attack_reference.id]
                external_ref_node["resolved"] = True
                external_ref_node["aux_title"] = m.name
                external_ref_node["aux_description"] = m.description or ""
                external_ref_node["aux_source_url"] = str(getattr(m, "url", "")) or external_ref_node["url"]
            else:
                lookup = attack_lookup.get(attack_reference.id)
                if lookup:
                    external_ref_node["resolved"] = True
                    external_ref_node["aux_title"] = lookup.get("title")
                    external_ref_node["aux_description"] = lookup.get("description") or ""
                    external_ref_node["aux_source_url"] = lookup.get("url") or external_ref_node["url"]
            self._upsert_node(nodes_by_key, external_ref_node)
            edges.append({
                "id": f"rel-{source_node['id']}-REFERENCES-{attack_reference.id}",
                "source_ref": source_node["id"],
                "target_ref": attack_reference.id,
                "type": "REFERENCES",
            })
            LOGGER.info(
                "Included ATT&CK reference %s for %s %s",
                attack_reference.id,
                source_node["label"],
                source_node["id"],
            )

        def add_domain_node(label: str, obj: Any) -> None:
            node = {
                "id": obj.id,
                "label": label,
                "name": obj.name,
                "description": obj.description or "",
                "aux_title": obj.name,
                "aux_description": obj.description or "",
                "shortname": _slug(obj.name),
            }
            self._upsert_node(nodes_by_key, node)

            attack_reference = getattr(obj, "attack_reference", None)
            if attack_reference is not None:
                if self.include_attack:
                    add_attack_reference(node, attack_reference)
                else:
                    LOGGER.info(
                        "Dropped ATT&CK reference %s for %s %s because include_attack is disabled",
                        attack_reference.id,
                        label,
                        obj.id,
                    )

        # NODE PARSING
        add_domain_node("Matrix", raw_data.matrix)

        for tactic_id, tactic in raw_data.tactics.items():
            add_domain_node("Tactic", tactic)

        for tech_id, tech in raw_data.techniques.items():
            add_domain_node("Technique", tech)

        for mit_id, mit in raw_data.mitigations.items():
            add_domain_node("Mitigation", mit)

        for cs_id, cs in raw_data.case_studies.items():
            if not self.include_case_studies:
                LOGGER.info(
                    "Dropped CaseStudy %s because include_case_studies is disabled",
                    cs.id,
                )
                continue
            add_domain_node("CaseStudy", cs)

        # EDGE PARSING
        available_node_ids = {node["id"] for node in nodes_by_key.values()}
        for _, rels_by_type in raw_data.relationships.items():
            for rel_type, rel_list in rels_by_type.items():
                for rel in rel_list:
                    if rel.source in case_study_ids or rel.target in case_study_ids:
                        if not self.include_case_studies:
                            LOGGER.info(
                                "Dropped %s edge %s -> %s because case studies are disabled",
                                rel_type.name.upper(),
                                rel.source,
                                rel.target,
                            )
                            continue

                    if rel.source not in available_node_ids or rel.target not in available_node_ids:
                        LOGGER.warning(
                            "Dropped %s edge %s -> %s because one endpoint is missing from the filtered graph",
                            rel_type.name.upper(),
                            rel.source,
                            rel.target,
                        )
                        continue

                    edge_label = rel_type.name.upper()
                    source_ref = rel.source
                    target_ref = rel.target

                    if rel_type.name.upper() == "EMPLOYS" and rel.source in case_study_ids:
                        edge_label = "DEMONSTRATED_BY"
                        source_ref = rel.target
                        target_ref = rel.source

                    edges.append({
                        "id": f"rel-{source_ref}-{edge_label}-{target_ref}",
                        "source_ref": source_ref,
                        "target_ref": target_ref,
                        "type": edge_label
                    })

        return {"nodes": list(nodes_by_key.values()), "edges": edges}

    def flush_to_graph(self, target_data: Dict[str, List[Dict[str, Any]]], provenance_meta: Dict[str, Any]) -> None:
        """Executes Cypher batches using the native Neo4j driver."""
        labels = sorted({node["label"] for node in target_data["nodes"]})
        
        for label in labels:
            subset = [n for n in target_data["nodes"] if n["label"] == label]
            if not subset:
                continue
            
            # Merge and set all node properties supplied by the transform. Using
            # `SET n += node` writes all keys from the node dict into the
            # Neo4j node, which preserves auxiliary metadata we add above.
            node_query = f"""
            UNWIND $nodes AS node
            MERGE (n:{label} {{id: node.id}})
            SET n += node,
                n.source_commit = $meta.commit,
                n.ingested_at = $meta.timestamp
            """
            # hacky cast to suppress Pylance overzealous warning, slight security risk from untrusted input tho
            self.driver.execute_query(cast(LiteralString, node_query), nodes=subset, meta=provenance_meta)

        edge_query = """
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
        self.driver.execute_query(cast(LiteralString, edge_query), edges=target_data["edges"], meta=provenance_meta)